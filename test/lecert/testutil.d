/* Copyright (C) 2026 Beangle
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

module test.lecert.testutil;

import lecert.config : Config;
import lecert.proc : CommandResult, runCommand;

import core.time : seconds;
import std.array : join, split;
import std.algorithm : startsWith;
import std.conv : to;
import std.file : exists, mkdirRecurse, rmdirRecurse, tempDir, write;
import std.path : buildPath, dirName;
import std.process : environment;
import std.stdio : writeln;
import std.string : replace, strip;
import std.uuid : randomUUID;

version (Posix) {
  import core.sys.posix.sys.stat : chmod, mode_t;
  import std.string : toStringz;
}

/**
 * 测试环境依赖的探测。
 *
 * 证书相关用例需要 OpenSSL 3.0+（生产代码使用 `x509 -dateopt iso_8601`）。
 * 找不到时用例会打印 SKIP 并跳过；设置 `LECERT_TEST_STRICT=1` 可把跳过
 * 变成失败，CI 用它在缺少依赖时暴露问题。Windows 上还需要 Git for Windows
 * 提供的 `sh`/`true`/`false`/`sleep`，其 `usr\bin` 会被加入 PATH。
 */
private string cachedOpenssl;
private bool opensslProbed;
private string cachedShell;
private bool shellProbed;
private bool toolsPrepared;

/// 把开发机上可用的类 Unix 工具加入 PATH（仅 Windows 需要）。
void prepareTools() {
  if (toolsPrepared)
    return;
  toolsPrepared = true;
  version (Windows) {
    auto bin = gitUsrBin();
    if (bin.length) {
      auto current = environment.get("PATH");
      environment["PATH"] = bin ~ ";" ~ current;
    }
  }
}

private string gitUsrBin() {
  version (Windows) {
    foreach (dir; [`C:\Program Files\Git\usr\bin`, `C:\Program Files (x86)\Git\usr\bin`])
      if (exists(buildPath(dir, "sh.exe")))
        return dir;
  }
  return "";
}

/// 返回可用的 OpenSSL 3.x 路径；找不到时返回空串。
string findOpenssl() {
  if (opensslProbed)
    return cachedOpenssl;
  opensslProbed = true;
  prepareTools();
  foreach (candidate; opensslCandidates())
    if (isOpenSsl3(candidate)) {
      cachedOpenssl = candidate;
      break;
    }
  return cachedOpenssl;
}

private string[] opensslCandidates() {
  string[] result;
  auto fromEnv = environment.get("LECERT_OPENSSL");
  if (fromEnv.length)
    result ~= fromEnv;
  result ~= "openssl";
  version (Windows) {
    result ~= [`C:\Program Files\Git\usr\bin\openssl.exe`,
        `C:\Program Files\Git\mingw64\bin\openssl.exe`,
        `C:\Program Files\OpenSSL-Win64\bin\openssl.exe`];
  } else {
    result ~= ["/usr/bin/openssl", "/usr/local/bin/openssl", "/opt/homebrew/bin/openssl"];
  }
  return result;
}

private bool isOpenSsl3(string path) {
  CommandResult result;
  try
    result = runCommand([path, "version"], 20.seconds);
  catch (Exception)
    return false;
  if (result.timedOut || result.status != 0)
    return false;
  auto words = strip(result.output).split;
  return words.length >= 2 && words[0] == "OpenSSL" && words[1].startsWith("3.");
}

/// 返回可用的 POSIX shell 路径；找不到时返回空串。
string findShell() {
  if (shellProbed)
    return cachedShell;
  shellProbed = true;
  prepareTools();
  foreach (candidate; shellCandidates())
    if (runsShell(candidate)) {
      cachedShell = candidate;
      break;
    }
  return cachedShell;
}

private string[] shellCandidates() {
  string[] result;
  auto fromEnv = environment.get("LECERT_TEST_SHELL");
  if (fromEnv.length)
    result ~= fromEnv;
  result ~= "sh";
  version (Windows) {
    auto bin = gitUsrBin();
    if (bin.length)
      result ~= buildPath(bin, "sh.exe");
  } else {
    result ~= "/bin/sh";
  }
  return result;
}

private bool runsShell(string path) {
  CommandResult result;
  try
    result = runCommand([path, "-c", "exit 0"], 20.seconds);
  catch (Exception)
    return false;
  return !result.timedOut && result.status == 0;
}

/**
 * 需要 OpenSSL 3.0+ 的用例入口：可用返回 true，否则打印 SKIP 并返回 false。
 */
bool requireOpenssl(string testName) {
  if (findOpenssl().length)
    return true;
  auto message = "SKIP " ~ testName
      ~ ": OpenSSL 3.0+ not found (install openssl 3.x or set LECERT_OPENSSL)";
  if (environment.get("LECERT_TEST_STRICT") == "1")
    assert(false, message);
  writeln(message);
  return false;
}

/// 需要 POSIX shell 的用例入口（reload/health 命令走 shell）。
bool requireShell(string testName) {
  if (findShell().length)
    return true;
  auto message = "SKIP " ~ testName
      ~ ": no POSIX shell found (install Git for Windows or set LECERT_TEST_SHELL)";
  if (environment.get("LECERT_TEST_STRICT") == "1")
    assert(false, message);
  writeln(message);
  return false;
}

/// 把路径转换成 shell 命令里可用的形式（Windows 上用正斜杠）。
string shellPath(string path) {
  version (Windows)
    return path.replace("\\", "/");
  else
    return path;
}

/// 测试用的临时工作目录与配置。
struct TestEnv {
  string root;
  string keyFile;
  string certFile;
  string haproxyConfig;
  string haproxyCert;
  string reloadStateFile;
  string statusFile;
  string lockFile;
  Config cfg;

  this(string[] domains, int days = 60) {
    prepareTools();
    root = buildPath(tempDir, "lecert-test-" ~ randomUUID().toString());
    mkdirRecurse(root);
    keyFile = buildPath(root, "lego", "certificates", "example.com.key");
    certFile = buildPath(root, "lego", "certificates", "example.com.crt");
    mkdirRecurse(dirName(keyFile));
    if (findOpenssl().length)
      makeCert(keyFile, certFile, domains, days);

    haproxyConfig = buildPath(root, "haproxy.cfg");
    write(haproxyConfig, "global\n");
    haproxyCert = buildPath(root, "certs", "example.com.pem");
    reloadStateFile = buildPath(root, "state", "reload.sha256");
    statusFile = buildPath(root, "state", "status.txt");
    lockFile = buildPath(root, "state", "lecert.lock");
    mkdirRecurse(dirName(statusFile));

    cfg.domain = "example.com";
    cfg.email = "admin@example.com";
    cfg.provider = "alidns";
    cfg.lego = "/usr/local/bin/lego";
    cfg.legoPath = buildPath(root, "lego");
    cfg.openssl = findOpenssl();
    cfg.shell = findShell();
    cfg.keyFile = keyFile;
    cfg.certFile = certFile;
    cfg.haproxy = "true";
    cfg.haproxyConfigs = [haproxyConfig];
    cfg.haproxyCert = haproxyCert;
    cfg.reloadCommand = "true";
    cfg.healthCommand = "true";
    cfg.renewDays = 30;
    cfg.legoTimeout = 30;
    cfg.checkTimeout = 10;
    cfg.reloadTimeout = 10;
    cfg.certMode = 0x180;
    cfg.statusMode = 0x180;
    cfg.reloadStateFile = reloadStateFile;
    cfg.statusFile = statusFile;
    cfg.lockFile = lockFile;
    cfg.configFile = buildPath(root, "lecert.conf");
    write(cfg.configFile, "domain = example.com\n");
  }

  void cleanup() {
    if (exists(root))
      rmdirRecurse(root);
  }
}

/// 生成自签证书用于预检、SAN 与有效期测试。
void makeCert(string keyFile, string certFile, const string[] domains, int days = 60) {
  auto openssl = findOpenssl();
  assert(openssl.length, "makeCert requires OpenSSL 3.0+");
  mkdirRecurse(dirName(keyFile));
  mkdirRecurse(dirName(certFile));
  auto san = "DNS:" ~ domains.join(",DNS:");
  auto result = runCommand([openssl, "req", "-x509", "-newkey", "ec",
      "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
      "-keyout", keyFile, "-out", certFile,
      "-days", days.to!string, "-subj", "/CN=" ~ domains[0],
      "-addext", "subjectAltName=" ~ san], 20.seconds);
  assert(result.status == 0, "openssl req failed: " ~ result.output);
}

version (Posix) {
  /// 写入一个可执行的 shell 脚本并返回其绝对路径（Windows 无法直接执行脚本）。
  string writeScript(string dir, string name, string body) {
    auto path = buildPath(dir, name);
    write(path, "#!/usr/bin/env bash\n" ~ body ~ "\n");
    chmod(toStringz(path), cast(mode_t) 0x1C0);
    return path;
  }
}

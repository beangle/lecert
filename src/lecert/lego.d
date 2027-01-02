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

module lecert.lego;

import lecert.config : Config;
import lecert.proc : CommandResult, ProcessRunnerException, isRoot, runCommand;

import core.time : seconds;
import std.algorithm : canFind, startsWith;
import std.array : split;
import std.conv : to;
import std.file : exists, mkdirRecurse;
import std.process : environment;
import std.string : strip;

version (Posix) {
  import core.sys.posix.fcntl : O_CLOEXEC, O_RDONLY, open;
  import core.sys.posix.sys.stat : S_ISDIR, fchmod, lstat, mode_t, stat_t;
  import core.sys.posix.unistd : close;
  import std.string : toStringz;
}

/// PATH 中的 lego 命令名；安装位置由 PATH 决定，不再作为配置项。
enum legoCommand = "lego";

/// lego 执行失败：保留 lego 的退出码，便于 systemd 和调用方判断。
class LegoException : Exception {
  int code;

  this(string message, int code = 1) {
    super(message);
    this.code = code;
  }
}

/// 确保 lego 状态目录存在且权限为 0700（私钥与账户密钥所在目录）。
void ensureLegoPath(const Config cfg) {
  if (!exists(cfg.legoPath))
    mkdirRecurse(cfg.legoPath);

  version (Posix) {
    stat_t st;
    if (lstat(toStringz(cfg.legoPath), &st) != 0)
      throw new LegoException("cannot stat the lego state directory: " ~ cfg.legoPath);
    if (!S_ISDIR(st.st_mode))
      throw new LegoException("lego state path is not a real directory: " ~ cfg.legoPath);
    if (isRoot() && st.st_uid != 0)
      throw new LegoException("the lego state directory must be owned by root: " ~ cfg.legoPath);
    auto fd = open(toStringz(cfg.legoPath), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
      throw new LegoException("cannot open the lego state directory: " ~ cfg.legoPath);
    scope (exit) close(fd);
    if (fchmod(fd, cast(mode_t) 0x1C0) != 0)
      throw new LegoException("cannot set the lego state directory to 0700: " ~ cfg.legoPath);
  }
}

/**
 * 校验证书签发依赖的 lego：先确认 PATH 中存在 `lego`，再确认主版本为 4.x
 * （lego 5.x 的命令行不兼容）。返回版本号，供 `doctor` 展示。
 */
string checkLegoVersion(const Config cfg) {
  CommandResult result;
  try
    result = runCommand([legoCommand, "--version"], cfg.legoTimeout.seconds);
  catch (ProcessRunnerException e)
    throw new LegoException("lego not found in PATH: " ~ e.msg
        ~ "; install lego 4.x (https://go-acme.github.io/lego/)");
  if (result.timedOut)
    throw new LegoException("lego --version timed out after "
        ~ cfg.legoTimeout.to!string ~ "s");
  if (result.status != 0)
    throw new LegoException("lego --version failed: " ~ result.output.strip
        ~ "; install lego 4.x");
  return checkLegoVersionText(result.output);
}

/// 校验 `lego --version` 输出对应的主版本（纯函数，便于各平台测试）。
string checkLegoVersionText(string output) {
  auto versionText = legoVersion(output);
  auto major = versionText.split(".")[0];
  if (major != "4")
    throw new LegoException("lego 4.x required, found " ~ versionText
        ~ " (lego 5.x changed the CLI); install lego 4.x and make sure it comes "
        ~ "first in PATH");
  return versionText;
}

/**
 * 从 `lego --version` 输出中提取版本号。
 *
 * 发行版二进制可能输出 `lego version 4.35.2 linux/amd64`，也可能因 goreleaser
 * 传入 tag 而输出 `lego version v4.35.2 ...`，因此容忍可选的 `v` 前缀。
 * 独立成纯函数便于在各平台单元测试。
 */
string legoVersion(string output) {
  auto words = strip(output).split;
  int at = -1;
  foreach (i, word; words)
    if (word == "version")
      at = cast(int) i + 1;
  if (at <= 0 || at >= words.length)
    throw new LegoException("cannot parse lego version: " ~ output);
  auto text = words[at].strip;
  if (text.startsWith("v"))
    text = text[1 .. $];
  if (text.length < 3 || text[0] < '0' || text[0] > '9')
    throw new LegoException("cannot parse lego version: " ~ output);
  return text;
}

/**
 * 调用 lego。证书和账户状态都保存在 `--path` 下；
 * lego 的 `renew` 仍需要域名和 challenge 参数来定位已有证书并完成 DNS-01。
 */
int runLego(const Config cfg, bool renew, bool forceCertDomains = false) {
  ensureLegoPath(cfg);
  auto args = buildLegoArgs(cfg, renew, forceCertDomains);

  auto result = runCommand(args, cfg.legoTimeout.seconds, false, legoEnvironment(cfg));
  if (result.timedOut)
    throw new LegoException("lego timed out after " ~ cfg.legoTimeout.to!string ~ "s", 124);
  if (result.status != 0)
    throw new LegoException("lego exited with code " ~ result.status.to!string, result.status);
  return result.status;
}

/**
 * lego 子进程的环境：继承当前进程（systemd 注入的部分照常生效），
 * 再用 `<实例>.env` 里的 DNS 凭证覆盖，因此换 provider 不用改 unit。
 */
string[string] legoEnvironment(const Config cfg) {
  auto env = environment.toAA;
  foreach (key, value; cfg.dnsEnv)
    env[key] = value;
  return env;
}

/// 构造 lego 命令行；独立成函数以便测试续期参数不会漏掉域名和 challenge。
string[] buildLegoArgs(const Config cfg, bool renew, bool forceCertDomains = false) {
  string[] args = [legoCommand, "--path", cfg.legoPath,
      "--email", cfg.email, "--dns", cfg.provider, "--accept-tos"];
  if (cfg.legoServer.length)
    args ~= ["--server", cfg.legoServer];
  args ~= ["-d", cfg.primaryDomain];
  if (cfg.wildcard)
    args ~= ["-d", cfg.wildcardDomain];
  if (renew) {
    args ~= ["renew", "--days", cfg.renewDays.to!string, "--no-random-sleep"];
    if (forceCertDomains)
      args ~= "--force-cert-domains";
  } else {
    args ~= "run";
  }
  return args;
}

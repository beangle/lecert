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

module lecert.cert;

import lecert.config : Config;
import lecert.proc : CommandResult, ProcessRunnerException, runCommand;

import core.time : Duration, seconds;
import std.algorithm : canFind, sort, startsWith;
import std.algorithm.iteration : map;
import std.array : join, replace;
import std.conv : to;
import std.datetime : Clock, UTC;
import std.datetime.systime : SysTime;
import std.file : exists;
import std.string : indexOf, split, splitLines, strip, toLower;

/// 证书预检失败（openssl 缺失/版本过低、证书不可解析等）。
class CertException : Exception {
  this(string message) {
    super(message);
  }
}

/// 证书检查结果。problems 非空即表示不可部署。
struct CertInfo {
  bool valid;
  bool expired;
  string[] sans;
  string notBefore;
  string notAfter;
  long daysLeft;     /// 剩余天数，不足一天为 0，仅供展示
  long secondsLeft;  /// 剩余秒数，用于到期与续期窗口判断
  bool keyPairMatch;
  string[] problems;
}

/// PATH 中的 OpenSSL 命令名；安装位置由 PATH 决定，不再作为配置项。
enum opensslCommand = "openssl";

/**
 * 校验证书预检依赖的 OpenSSL：先确认 PATH 中存在 `openssl`，再确认
 * `x509 -dateopt iso_8601` 所需的 3.0+。返回 `openssl version` 输出，
 * 供 `doctor` 展示。
 *
 * 每次命令入口调用一次即可；不满足时给出可操作的错误，而不是在解析证书时
 * 报出难以理解的 openssl 用法错误。
 */
string ensureOpenssl(const Config cfg) {
  CommandResult result;
  try
    result = runCommand([opensslCommand, "version"], cfg.checkTimeout.seconds);
  catch (ProcessRunnerException e)
    throw new CertException("openssl not found in PATH: " ~ e.msg
        ~ "; install OpenSSL 3.0+ (lecert parses 'openssl x509 -dateopt iso_8601')");
  if (result.timedOut)
    throw new CertException("openssl version timed out after "
        ~ cfg.checkTimeout.to!string ~ "s");
  if (result.status != 0)
    throw new CertException("cannot run openssl from PATH: "
        ~ result.output.strip ~ "; install OpenSSL 3.0+");
  auto output = strip(result.output);
  if (output.startsWith("LibreSSL"))
    throw new CertException("LibreSSL is not supported (found '" ~ output
        ~ "'); lecert needs OpenSSL 3.0+ for 'x509 -dateopt iso_8601'");
  auto major = opensslMajor(output);
  if (major < 3)
    throw new CertException("OpenSSL 3.0 or newer is required (found '" ~ output
        ~ "'); lecert parses 'openssl x509 -dateopt iso_8601' - install OpenSSL 3.0+ "
        ~ "and make sure it comes first in PATH");
  return output;
}

private int opensslMajor(string output) {
  auto words = output.split;
  if (words.length < 2 || words[0] != "OpenSSL")
    throw new CertException("unexpected 'openssl version' output: " ~ output
        ~ "; OpenSSL 3.0+ is required");
  auto versionText = words[1];
  auto dot = versionText.indexOf('.');
  auto majorText = dot < 0 ? versionText : versionText[0 .. dot];
  try
    return majorText.to!int;
  catch (Exception)
    throw new CertException("cannot parse OpenSSL version: " ~ output);
}

/// 使用 PATH 中的 openssl 解析证书、校验私钥配对、SAN 与有效期。
CertInfo inspectCertificate(const Config cfg) {
  return inspectCertificate(opensslCommand, cfg.certFile, cfg.keyFile,
      cfg.expectedDomains(), cfg.checkTimeout.seconds);
}

/// 低层入口：显式指定 openssl 与证书路径，便于测试。
CertInfo inspectCertificate(string openssl, string certFile, string keyFile,
    const string[] expectedDomains, Duration timeout = 10.seconds) {
  CertInfo info;

  if (!exists(certFile)) {
    info.problems ~= "certificate not found: " ~ certFile;
    return info;
  }
  if (!exists(keyFile)) {
    info.problems ~= "private key not found: " ~ keyFile;
    return info;
  }

  auto certDates = runCommand([openssl, "x509", "-in", certFile, "-noout",
      "-dates", "-dateopt", "iso_8601"], timeout);
  if (certDates.timedOut) {
    info.problems ~= "openssl x509 timed out";
    return info;
  }
  if (certDates.status != 0) {
    info.problems ~= "cannot parse certificate: " ~ certDates.output.strip;
    return info;
  }

  string notBeforeRaw, notAfterRaw;
  foreach (line; certDates.output.splitLines) {
    auto trimmed = strip(line);
    if (trimmed.startsWith("notBefore="))
      notBeforeRaw = trimmed["notBefore=".length .. $];
    else if (trimmed.startsWith("notAfter="))
      notAfterRaw = trimmed["notAfter=".length .. $];
  }
  try {
    auto before = parseIsoUtc(notBeforeRaw);
    auto after = parseIsoUtc(notAfterRaw);
    auto now = Clock.currTime(UTC());
    info.notBefore = before.toISOExtString;
    info.notAfter = after.toISOExtString;
    info.secondsLeft = (after - now).total!"seconds";
    // 整数除法会把不足一天截成 0，因此过期判断只看 secondsLeft。
    info.daysLeft = info.secondsLeft / 86400;
    info.expired = after <= now;
    if (info.expired)
      info.problems ~= "certificate expired at " ~ info.notAfter;
    else if (before > now)
      info.problems ~= "certificate is not valid before " ~ info.notBefore;
  } catch (Exception e) {
    info.problems ~= "cannot parse certificate validity: " ~ e.msg;
    return info;
  }

  auto sanOut = runCommand([openssl, "x509", "-in", certFile, "-noout",
      "-ext", "subjectAltName"], timeout);
  if (sanOut.status != 0 || sanOut.timedOut)
    info.problems ~= "cannot read subjectAltName: " ~ sanOut.output.strip;
  else
    info.sans = parseSans(sanOut.output);

  auto keyPub = runCommand([openssl, "pkey", "-in", keyFile, "-pubout", "-outform", "PEM"], timeout);
  auto certPub = runCommand([openssl, "x509", "-in", certFile, "-pubkey", "-noout"], timeout);
  if (keyPub.timedOut || certPub.timedOut) {
    info.problems ~= "openssl key pair check timed out";
  } else if (keyPub.status != 0) {
    info.problems ~= "cannot parse private key: " ~ keyPub.output.strip;
  } else if (certPub.status != 0) {
    info.problems ~= "cannot read certificate public key: " ~ certPub.output.strip;
  } else {
    info.keyPairMatch = normalizePem(keyPub.output) == normalizePem(certPub.output);
    if (!info.keyPairMatch)
      info.problems ~= "private key does not match certificate";
  }

  foreach (domain; expectedDomains)
    if (!hasDomain(info.sans, domain))
      info.problems ~= "missing SAN: " ~ domain;

  info.valid = info.problems.length == 0;
  return info;
}

/**
 * 是否已进入续期窗口。
 *
 * 这里只用于提示与 renew 决策，永远不阻断部署：证书在到期前都是可用的，
 * 续期失败时运维仍需要能重新部署当前证书。
 */
bool isDueForRenewal(const ref CertInfo info, int renewDays) {
  return info.secondsLeft <= cast(long) renewDays * 86400;
}

private bool hasDomain(const string[] sans, string domain) {
  auto wanted = domain.toLower;
  foreach (san; sans)
    if (san.toLower == wanted)
      return true;
  return false;
}

/**
 * 解析 `openssl x509 -ext subjectAltName` 输出中的 DNS 名称。
 *
 * openssl 输出形如 `X509v3 Subject Alternative Name:\n    DNS:a.com, DNS:b.com`，
 * 条目带 `DNS:` 前缀，且长列表会折行；因此按逗号与空白切分后逐个去前缀，
 * 忽略 `IP Address:` 等其它类型。
 */
private string[] parseSans(string output) {
  auto at = output.indexOf("Subject Alternative Name:");
  if (at < 0)
    return [];
  string[] result;
  foreach (chunk; output[at + "Subject Alternative Name:".length .. $].split(","))
    foreach (token; chunk.split) {
      if (!token.startsWith("DNS:"))
        continue;
      auto name = strip(token["DNS:".length .. $]);
      if (name.length && !result.canFind(name))
        result ~= name;
    }
  sort(result);
  return result;
}

private string normalizePem(string raw) {
  return strip(raw).splitLines.map!(l => strip(l)).join("\n");
}

private SysTime parseIsoUtc(string raw) {
  auto value = strip(raw);
  if (value.length < 20 || value[$ - 1] != 'Z')
    throw new CertException("invalid ISO UTC timestamp: " ~ value);
  auto compact = value[0 .. 10].replace("-", "") ~ "T"
      ~ value[11 .. 19].replace(":", "") ~ "Z";
  return SysTime.fromISOString(compact);
}

// 测试辅助别名：不依赖 version(unittest)，以便 `dub test --build=release` 也能编译。
alias parseSansForTest = parseSans;
alias parseIsoUtcForTest = parseIsoUtc;

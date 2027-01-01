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

module lecert.state;

import lecert.config : Config;
import lecert.io : readFileIfExists, secureWrite;
import lecert.proc : lookupGid, lookupUid;

import std.array : join;
import std.conv : to;
import std.datetime : Clock, UTC;
import std.digest : toHexString;
import std.digest.sha : sha256Of;
import std.string : indexOf, split, splitLines, strip;

/// 持续状态：供监控读取上次成功部署、证书剩余天数和最近失败。
struct StatusRecord {
  long lastSuccessUnix;
  long lastFailureUnix;
  long lastResultUnix;
  string lastError;
  bool lastResultOk;
  long certDaysLeft;
  bool certValid;
  bool reloadDigestMatch;
  string notAfter;
  string[] sans;
}

/// 内容 SHA-256 十六进制摘要。
string digestOf(string content) {
  auto hash = sha256Of(cast(const(ubyte)[]) content);
  auto hex = toHexString(hash);
  foreach (ref c; hex)
    if (c >= 'A' && c <= 'F')
      c += 32;
  return hex.idup;
}

/// 最近一次成功 reload 对应的 PEM 摘要；不存在时为空串。
string readReloadDigest(const Config cfg) {
  auto lines = readFileIfExists(cfg.reloadStateFile).splitLines;
  return lines.length ? strip(lines[0]) : "";
}

/// 记录已成功加载的 PEM 摘要。
void writeReloadDigest(const Config cfg, string digest) {
  secureWrite(cfg.reloadStateFile, digest ~ "\n", -1, -1, 0x180);
}

/// 读取状态文件；不存在或格式错误时返回空记录。
StatusRecord readStatus(const Config cfg) {
  StatusRecord rec;
  auto text = readFileIfExists(cfg.statusFile);
  foreach (line; text.splitLines) {
    auto at = line.indexOf('=');
    if (at <= 0)
      continue;
    auto key = strip(line[0 .. at]);
    auto value = strip(line[at + 1 .. $]);
    switch (key) {
    case "last_success_unix": rec.lastSuccessUnix = parseLong(value); break;
    case "last_failure_unix": rec.lastFailureUnix = parseLong(value); break;
    case "last_result_unix": rec.lastResultUnix = parseLong(value); break;
    case "last_error": rec.lastError = value; break;
    case "last_result_ok": rec.lastResultOk = value == "true"; break;
    case "cert_days_left": rec.certDaysLeft = parseLong(value); break;
    case "cert_valid": rec.certValid = value == "true"; break;
    case "reload_digest_match": rec.reloadDigestMatch = value == "true"; break;
    case "not_after": rec.notAfter = value; break;
    case "sans":
      if (value.length)
        rec.sans = value.split(",");
      break;
    default: break;
    }
  }
  return rec;
}

/// 原子写入状态文件（默认 0600，可用 status_owner/status_group/status_mode 调整）。
void writeStatus(const Config cfg, const ref StatusRecord rec) {
  auto text = "last_success_unix=" ~ rec.lastSuccessUnix.to!string ~ "\n"
      ~ "last_failure_unix=" ~ rec.lastFailureUnix.to!string ~ "\n"
      ~ "last_result_unix=" ~ rec.lastResultUnix.to!string ~ "\n"
      ~ "last_result_ok=" ~ (rec.lastResultOk ? "true" : "false") ~ "\n"
      ~ "last_error=" ~ sanitize(rec.lastError) ~ "\n"
      ~ "cert_days_left=" ~ rec.certDaysLeft.to!string ~ "\n"
      ~ "cert_valid=" ~ (rec.certValid ? "true" : "false") ~ "\n"
      ~ "reload_digest_match=" ~ (rec.reloadDigestMatch ? "true" : "false") ~ "\n"
      ~ "not_after=" ~ rec.notAfter ~ "\n"
      ~ "sans=" ~ rec.sans.join(",") ~ "\n";
  auto uid = cfg.statusOwner.length ? lookupUid(cfg.statusOwner, "status_owner") : -1;
  auto gid = cfg.statusGroup.length ? lookupGid(cfg.statusGroup, "status_group") : -1;
  secureWrite(cfg.statusFile, text, uid, gid, cfg.statusMode);
}

/// 当前 Unix 秒（UTC）。
long nowUnix() {
  return Clock.currTime(UTC()).toUnixTime();
}

private long parseLong(string value) {
  try
    return value.to!long;
  catch (Exception)
    return 0;
}

private string sanitize(string value) {
  string result;
  foreach (c; value)
    result ~= (c == '\n' || c == '\r') ? ' ' : c;
  return result;
}

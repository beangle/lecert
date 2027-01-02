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

module lecert.deploy;

import lecert.cert : inspectCertificate;
import lecert.config : Config;
import lecert.io : IoException, ensureFileMode, readFileIfExists, secureWrite;
import lecert.proc : runCommand;
import lecert.state : digestOf, readDeployDigest, writeDeployDigest;

import core.time : seconds;
import std.algorithm : canFind, sort;
import std.array : join;
import std.conv : to;
import std.file : SpanMode, dirEntries, exists;
import std.path : baseName;
import std.process : environment;
import std.stdio : writeln;
import std.string : strip;

/// 部署失败：合并 PEM、预检或执行部署钩子任一环节失败。
class DeployException : Exception {
  this(string message) {
    super(message);
  }
}

struct DeployResult {
  bool changed;   /// 合并 PEM 的内容发生变化
  size_t hooks;   /// 实际执行的部署钩子数量
  string digest;
}

/**
 * 合并 lego 的私钥和证书链，原子替换固定位置的部署 PEM，然后执行部署钩子。
 *
 * 内容未变化时不写文件；但会比对最近一次成功执行钩子的 PEM 摘要，若进程
 * 在 rename 与钩子之间退出，则自动补跑钩子。钩子失败时不记录摘要，下一
 * 次运行会重试全部钩子，且不会回滚 PEM：钩子可能已经把新证书分发出去，
 * 回滚本地文件只会让磁盘与实际服务不一致。
 *
 * 证书进入续期窗口不算部署失败：只要证书仍然有效，就必须允许重新部署。
 */
DeployResult deploy(const Config cfg) {
  if (!exists(cfg.keyFile))
    throw new DeployException("private key not found: " ~ cfg.keyFile);
  if (!exists(cfg.certFile))
    throw new DeployException("certificate chain not found: " ~ cfg.certFile);

  auto key = readFileIfExists(cfg.keyFile).strip;
  auto cert = readFileIfExists(cfg.certFile).strip;
  if (!key.canFind("-----BEGIN") || !key.canFind("PRIVATE KEY-----"))
    throw new DeployException("private key is not PEM: " ~ cfg.keyFile);
  if (!cert.canFind("-----BEGIN CERTIFICATE-----"))
    throw new DeployException("certificate chain is not PEM: " ~ cfg.certFile);

  auto info = inspectCertificate(cfg);
  if (info.problems.length)
    throw new DeployException("certificate preflight failed: " ~ info.problems.join("; "));

  auto combined = key ~ "\n" ~ cert ~ "\n";
  auto digest = digestOf(combined);
  bool changed = combined != readFileIfExists(cfg.pemFile);

  if (changed)
    writePem(cfg, combined);
  else if (exists(cfg.pemFile))
    fixPem(cfg);

  if (readDeployDigest(cfg) == digest)
    return DeployResult(changed, 0, digest);

  auto hooks = deployHooks(cfg);
  if (hooks.length == 0) {
    // 没有钩子也要记录摘要：lecert 此时只负责把 PEM 放到固定位置。
    recordDigest(cfg, digest);
    return DeployResult(changed, 0, digest);
  }

  runDeployHooks(cfg, hooks);
  // 只有全部钩子成功才记录摘要；失败时不写，保证下次重试。
  recordDigest(cfg, digest);
  return DeployResult(changed, hooks.length, digest);
}

/// 按文件名顺序列出 `renewal-hooks/*.sh`；目录不存在时返回空列表。
string[] deployHooks(const Config cfg) {
  if (!exists(cfg.hooksDir))
    return [];
  string[] hooks;
  foreach (entry; dirEntries(cfg.hooksDir, "*.sh", SpanMode.shallow))
    if (!entry.isDir)
      hooks ~= entry.name;
  sort(hooks);
  return hooks;
}

/**
 * 依次执行部署钩子，并通过环境变量告知证书位置，钩子自行决定如何分发和
 * reload（haproxy、nginx、同步到其它主机……lecert 不再内置任何集成）。
 */
private void runDeployHooks(const Config cfg, const string[] hooks) {
  auto env = environment.toAA;
  env["LECERT_CONFIG"] = cfg.configFile;
  env["LECERT_DOMAIN"] = cfg.primaryDomain;
  env["LECERT_DOMAINS"] = cfg.expectedDomains.join(" ");
  env["LECERT_CERT"] = cfg.certFile;
  env["LECERT_KEY"] = cfg.keyFile;
  env["LECERT_PEM"] = cfg.pemFile;

  foreach (hook; hooks) {
    writeln("running deploy hook: " ~ baseName(hook));
    auto result = runCommand([cfg.shell, hook], cfg.hookTimeout.seconds, true, env);
    if (result.timedOut)
      throw new DeployException("deploy hook timed out after "
          ~ cfg.hookTimeout.to!string ~ "s: " ~ hook);
    if (result.status != 0) {
      auto output = result.output.strip;
      throw new DeployException("deploy hook failed (exit " ~ result.status.to!string ~ "): "
          ~ hook ~ (output.length ? "\n" ~ output : ""));
    }
  }
}

private void writePem(const Config cfg, string content) {
  try
    secureWrite(cfg.pemFile, content, -1, -1, 0x180);
  catch (IoException e)
    throw new DeployException("cannot write " ~ cfg.pemFile ~ ": " ~ e.msg);
}

private void fixPem(const Config cfg) {
  try
    ensureFileMode(cfg.pemFile, -1, -1, 0x180);
  catch (IoException e)
    throw new DeployException("cannot fix permissions of " ~ cfg.pemFile ~ ": " ~ e.msg);
}

private void recordDigest(const Config cfg, string digest) {
  try
    writeDeployDigest(cfg, digest);
  catch (Exception e) {
    // 走到这里说明钩子已经执行成功；记录摘要失败只告警，避免把一次
    // 成功的部署报成失败（下次运行多跑一遍钩子即可）。
    import std.stdio : stderr;
    stderr.writeln("lecert: cannot record deploy digest: " ~ e.msg);
  }
}

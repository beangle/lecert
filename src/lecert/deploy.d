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
import lecert.proc : lookupGid, lookupUid, runCommand, runShell;
import lecert.state : digestOf, readReloadDigest, writeReloadDigest;

import core.time : seconds;
import std.algorithm : canFind;
import std.array : join;
import std.conv : to;
import std.file : exists, remove;
import std.stdio : stderr;
import std.string : strip;

/// 部署失败：证书合并、HAProxy 校验或 reload 任一环节失败。
class DeployException : Exception {
  this(string message) {
    super(message);
  }
}

struct DeployResult {
  bool changed;
  bool reloaded;
  bool reloadRecovered;
  string digest;
}

/**
 * 合并 lego 的私钥和证书链，原子替换 HAProxy 使用的 PEM。
 *
 * 内容未变化时不写文件；但会比对最近一次成功 reload 的 PEM 摘要，
 * 若进程在 rename 与 reload 之间退出，则自动补 reload。变化后以安全
 * 原子写替换，`haproxy -c`、reload 或健康确认失败均恢复旧 PEM。
 *
 * 证书进入续期窗口不算部署失败：只要证书仍然有效，就必须允许重新部署。
 */
DeployResult deploy(const Config cfg) {
  if (!exists(cfg.keyFile))
    throw new DeployException("private key not found: " ~ cfg.keyFile);
  if (!exists(cfg.certFile))
    throw new DeployException("certificate chain not found: " ~ cfg.certFile);
  foreach (file; cfg.haproxyConfigs)
    if (!exists(file))
      throw new DeployException("haproxy config not found: " ~ file);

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
  auto previous = readFileIfExists(cfg.haproxyCert);
  auto uid = cfg.certOwner.length ? lookupUid(cfg.certOwner, "cert_owner") : -1;
  auto gid = cfg.certGroup.length ? lookupGid(cfg.certGroup, "cert_group") : -1;
  bool changed = combined != previous;

  if (changed)
    writePem(cfg, combined, uid, gid);
  else if (exists(cfg.haproxyCert))
    fixPem(cfg, uid, gid);

  if (readReloadDigest(cfg) == digest)
    return DeployResult(changed, false, false, digest);

  if (cfg.reloadCommand.length == 0) {
    // 未配置 reload 命令时记录摘要，避免每次运行都误判为需要补 reload。
    writeReload(cfg, digest);
    return DeployResult(changed, false, false, digest);
  }

  try {
    checkHaproxy(cfg);
    reloadHaproxy(cfg);
    confirmHaproxyHealthy(cfg);
  } catch (Exception e) {
    if (changed)
      restore(cfg, previous, uid, gid, e.msg);
    throw e;
  }
  // 走到这里 HAProxy 已经加载了新证书；写摘要失败只告警，回滚 PEM 只会制造
  // “进程内新证书、磁盘上旧证书”的不一致。
  writeReload(cfg, digest);
  return DeployResult(changed, true, !changed, digest);
}

private void writePem(const Config cfg, string content, int uid, int gid) {
  try
    secureWrite(cfg.haproxyCert, content, uid, gid, cfg.certMode);
  catch (IoException e)
    throw new DeployException("cannot write " ~ cfg.haproxyCert ~ ": " ~ e.msg);
}

private void fixPem(const Config cfg, int uid, int gid) {
  try
    ensureFileMode(cfg.haproxyCert, uid, gid, cfg.certMode);
  catch (IoException e)
    throw new DeployException("cannot fix permissions of " ~ cfg.haproxyCert ~ ": " ~ e.msg);
}

private void writeReload(const Config cfg, string digest) {
  try
    writeReloadDigest(cfg, digest);
  catch (Exception e)
    stderr.writeln("lecert: cannot record reload digest: " ~ e.msg);
}

/// 校验/reload/健康确认失败时恢复旧 PEM，避免留下未生效的新证书。
private void restore(const Config cfg, string previous, int uid, int gid, string originalError) {
  try {
    if (previous.length)
      secureWrite(cfg.haproxyCert, previous, uid, gid, cfg.certMode);
    else if (exists(cfg.haproxyCert))
      remove(cfg.haproxyCert);
  } catch (Exception restoreError) {
    throw new DeployException(originalError ~ "; restoring the previous PEM also failed: "
        ~ restoreError.msg);
  }
}

/// 执行一次 `haproxy -c -f ...`，供 deploy 与 doctor 共用。
void checkHaproxy(const Config cfg) {
  string[] args = [cfg.haproxy, "-c"];
  foreach (file; cfg.haproxyConfigs)
    args ~= ["-f", file];
  args ~= cfg.haproxyCheckArgs;
  auto result = runCommand(args, cfg.checkTimeout.seconds);
  if (result.timedOut)
    throw new DeployException("haproxy config check timed out after "
        ~ cfg.checkTimeout.to!string ~ "s");
  if (result.status != 0)
    throw new DeployException("haproxy config check failed:\n" ~ result.output.strip);
}

private void reloadHaproxy(const Config cfg) {
  auto result = runShell(cfg.shell, cfg.reloadCommand, cfg.reloadTimeout.seconds);
  if (result.timedOut)
    throw new DeployException("haproxy reload timed out after "
        ~ cfg.reloadTimeout.to!string ~ "s");
  if (result.status != 0)
    throw new DeployException("haproxy reload failed:\n" ~ result.output.strip);
}

private void confirmHaproxyHealthy(const Config cfg) {
  // systemctl reload 返回成功只代表 reload 信号已发出，需再次确认配置与进程健康。
  checkHaproxy(cfg);
  if (cfg.healthCommand.length == 0)
    return;
  auto result = runShell(cfg.shell, cfg.healthCommand, cfg.checkTimeout.seconds);
  if (result.timedOut)
    throw new DeployException("haproxy health check timed out after "
        ~ cfg.checkTimeout.to!string ~ "s");
  if (result.status != 0)
    throw new DeployException("haproxy is not healthy after reload:\n" ~ result.output.strip);
}

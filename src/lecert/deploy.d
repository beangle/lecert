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

import lecert.config : Config;

import core.sys.posix.sys.stat : chmod, mode_t;
import std.algorithm : canFind;
import std.conv : to;
import std.file : exists, mkdirRecurse, readText, remove, rename, write;
import std.path : dirName;
import std.process : execute;
import std.string : strip, toStringz;

/// 部署失败：证书合并、HAProxy 校验或 reload 任一环节失败。
class DeployException : Exception {
  this(string message) {
    super(message);
  }
}

struct DeployResult {
  bool changed;
  bool checked;
  bool reloaded;
}

/**
 * 合并 lego 的私钥和证书链，原子替换 HAProxy 使用的 PEM。
 *
 * 内容未变化时不写文件也不 reload；变化后先写临时文件再 rename，避免 HAProxy
 * 读到半个 PEM。`haproxy -c` 或 reload 失败会恢复旧文件，并保留旧进程继续服务。
 */
DeployResult deploy(const Config cfg) {
  if (!exists(cfg.keyFile))
    throw new DeployException("private key not found: " ~ cfg.keyFile);
  if (!exists(cfg.certFile))
    throw new DeployException("certificate chain not found: " ~ cfg.certFile);

  auto key = readText(cfg.keyFile).strip;
  auto cert = readText(cfg.certFile).strip;
  if (!key.canFind("-----BEGIN") || !key.canFind("PRIVATE KEY-----"))
    throw new DeployException("private key is not PEM: " ~ cfg.keyFile);
  if (!cert.canFind("-----BEGIN CERTIFICATE-----"))
    throw new DeployException("certificate chain is not PEM: " ~ cfg.certFile);

  auto combined = key ~ "\n" ~ cert ~ "\n";
  auto previous = exists(cfg.haproxyCert) ? readText(cfg.haproxyCert) : "";
  if (combined == previous) {
    setPrivate(cfg.haproxyCert);
    return DeployResult(false, false, false);
  }

  mkdirRecurse(dirName(cfg.haproxyCert));
  auto temp = cfg.haproxyCert ~ ".tmp";
  scope (exit) {
    if (exists(temp))
      remove(temp);
  }
  write(temp, combined);
  setPrivate(temp);
  rename(temp, cfg.haproxyCert);

  try {
    checkHaproxy(cfg);
    reloadHaproxy(cfg);
  } catch (Exception e) {
    // 新证书验证/reload 失败时恢复旧 PEM；没有旧文件则删除，避免留下半成品。
    if (previous.length)
      writeAtomic(cfg.haproxyCert, previous);
    else if (exists(cfg.haproxyCert))
      remove(cfg.haproxyCert);
    throw e;
  }
  return DeployResult(true, true, true);
}

private void checkHaproxy(const Config cfg) {
  if (!exists(cfg.haproxyConfig))
    throw new DeployException("haproxy config not found: " ~ cfg.haproxyConfig);
  auto result = execute([cfg.haproxy, "-c", "-f", cfg.haproxyConfig]);
  if (result.status != 0)
    throw new DeployException("haproxy config check failed:\n" ~ result.output.strip);
}

private void reloadHaproxy(const Config cfg) {
  if (cfg.reloadCommand.length == 0)
    return;
  auto result = execute(["/bin/sh", "-c", cfg.reloadCommand]);
  if (result.status != 0)
    throw new DeployException("haproxy reload failed:\n" ~ result.output.strip);
}

private void writeAtomic(string path, string content) {
  auto temp = path ~ ".restore";
  scope (exit) {
    if (exists(temp))
      remove(temp);
  }
  write(temp, content);
  setPrivate(temp);
  rename(temp, path);
}

private void setPrivate(string path) {
  if (chmod(toStringz(path), cast(mode_t) 0x180) != 0)
    throw new DeployException("cannot chmod 0600 " ~ path);
}

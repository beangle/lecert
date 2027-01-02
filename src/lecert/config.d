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

module lecert.config;

import std.algorithm : canFind, startsWith;
import std.conv : ConvException, to;
import std.file : exists, readText;
import std.path : absolutePath, baseName, buildPath, dirName, stripExtension;
import std.string : indexOf, splitLines, strip, toLower;

version (Posix) {
  import core.sys.posix.sys.stat : S_IWGRP, S_IWOTH, posixStat = stat, stat_t;
  import core.sys.posix.unistd : geteuid;
}

/// 配置错误：只向运维展示，不打印堆栈。
class ConfigException : Exception {
  this(string message) {
    super(message);
  }
}

/// 生产环境的根目录，同时也是配置文件所在目录。
enum defaultBaseDir = "/etc/lecert";

// 内部约定的超时（秒）。这些值与具体环境无关，因此不作为配置项。
private enum legoTimeoutSeconds = 600;
private enum checkTimeoutSeconds = 30;
private enum hookTimeoutSeconds = 120;

/**
 * `lecert` 配置。只保留需要按环境决策的项：域名、邮箱、DNS 提供商、
 * ACME 目录和续期窗口。外部工具不配置：`openssl`（3.0+）与 `lego`（4.x）
 * 都从 PATH 查找，启动预检查里校验存在性与版本。
 *
 * 其余运行时文件由程序内部约定，全部位于配置文件所在目录（生产即
 * `/etc/lecert`）：
 *
 * ---
 * lego/                        lego 账户与证书状态（强制 0700）
 * lego/certificates/*.crt|key  lego 签发的证书链与私钥
 * live/<域名>.pem              部署用的“私钥+证书链”合并 PEM（0600）
 * renewal-hooks/*.sh          部署钩子，lecert 不关心钩子把 PEM 分发给谁
 * state/<实例>.status          监控状态
 * state/<实例>.deploy.sha256   最近一次成功执行钩子的 PEM 摘要
 * state/lecert.lock            修改类命令的互斥锁
 * ---
 *
 * 实例名取配置文件名去掉扩展名（`/etc/lecert/lecert.conf` 即 `lecert`），
 * 因此同一台机器上可以用 `lecert-renew@<实例>` 并存放多份证书。
 *
 * 敏感凭证不放在本文件：阿里云 ECS 使用实例 RAM 角色，lego 从 systemd
 * 注入的 `ALICLOUD_RAM_ROLE` 读取；本文件只保存按环境变化的配置。
 */
struct Config {
  string configFile;
  string baseDir;
  string instance;

  // 需要按环境决策的配置项
  string domain;
  bool wildcard;
  string email;
  string provider;
  string legoServer;
  int renewDays;

  // 以下由内部约定推导，不接受配置
  string legoPath;
  string certFile;
  string keyFile;
  string pemFile;
  string hooksDir;
  string deployDigestFile;
  string statusFile;
  string lockFile;
  string shell;
  int legoTimeout;
  int checkTimeout;
  int hookTimeout;

  /// `example.com`；配置里不允许带 `*.` 前缀。
  string primaryDomain() const {
    return domain;
  }

  /// 通配符域名：`*.example.com`；未启用时为空。
  string wildcardDomain() const {
    return wildcard ? "*." ~ domain : "";
  }

  /// 配置期望的证书 SAN 列表：基础域名，以及启用通配符时的 `*.域名`。
  string[] expectedDomains() const {
    string[] result = [domain];
    if (wildcard)
      result ~= wildcardDomain;
    return result;
  }
}

/// 读取并校验配置文件；运行时文件布局按配置文件所在目录固定推导。
Config loadConfig(string path) {
  auto file = absolutePath(path);
  if (!exists(file))
    throw new ConfigException("config not found: " ~ file);

  version (Posix) {
    if (geteuid() == 0)
      checkConfigSecurity(file);
  }

  string[string] values;
  foreach (lineNo, raw; readText(file).splitLines) {
    auto line = strip(raw);
    if (line.length == 0 || line[0] == '#' || line[0] == ';')
      continue;
    auto at = line.indexOf('=');
    if (at <= 0)
      throw new ConfigException("line " ~ (lineNo + 1).to!string ~ ": expected key = value");
    auto key = strip(line[0 .. at]);
    auto value = strip(line[at + 1 .. $]);
    if (value.length >= 2 && ((value[0] == '"' && value[$ - 1] == '"')
        || (value[0] == '\'' && value[$ - 1] == '\'')))
      value = value[1 .. $ - 1];
    if ((key in values) !is null)
      throw new ConfigException("line " ~ (lineNo + 1).to!string ~ ": duplicate key " ~ key);
    values[key] = value;
  }

  Config cfg;
  cfg.configFile = file;
  cfg.baseDir = dirName(file);
  cfg.instance = instanceName(file);
  cfg.domain = required(values, "domain", file);
  cfg.email = required(values, "email", file);
  cfg.provider = take(values, "provider", "alidns");
  cfg.legoServer = take(values, "lego_server");
  cfg.renewDays = parseInt(take(values, "renew_days", "30"), "renew_days");
  cfg.wildcard = parseBool(take(values, "wildcard", "false"), "wildcard");

  if (cfg.domain.length == 0)
    throw new ConfigException("domain must not be empty");
  if (cfg.domain.canFind('/') || cfg.domain.canFind(' ') || cfg.domain.startsWith("*."))
    throw new ConfigException("domain must be the base domain, without spaces or '*.' prefix: "
        ~ cfg.domain);
  if (cfg.email.length == 0)
    throw new ConfigException("email must not be empty");
  if (cfg.renewDays < 1 || cfg.renewDays > 30)
    throw new ConfigException("renew_days must be between 1 and 30");
  if (cfg.provider.length == 0)
    throw new ConfigException("provider must not be empty");

  applyLayout(cfg);
  rejectUnknown(values, ["domain", "wildcard", "email", "provider", "lego_server",
      "renew_days"]);
  return cfg;
}

/**
 * 固定运行时文件布局。所有路径都由配置文件所在目录推导，
 * 不允许通过配置改动，避免“同一台机器多份证书时状态文件互相覆盖”。
 */
private void applyLayout(ref Config cfg) {
  cfg.legoPath = buildPath(cfg.baseDir, "lego");
  cfg.certFile = buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".crt");
  cfg.keyFile = buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".key");
  cfg.pemFile = buildPath(cfg.baseDir, "live", cfg.domain ~ ".pem");
  cfg.hooksDir = buildPath(cfg.baseDir, "renewal-hooks");
  cfg.deployDigestFile = buildPath(cfg.baseDir, "state", cfg.instance ~ ".deploy.sha256");
  cfg.statusFile = buildPath(cfg.baseDir, "state", cfg.instance ~ ".status");
  cfg.lockFile = buildPath(cfg.baseDir, "state", "lecert.lock");
  cfg.shell = "/bin/sh";
  cfg.legoTimeout = legoTimeoutSeconds;
  cfg.checkTimeout = checkTimeoutSeconds;
  cfg.hookTimeout = hookTimeoutSeconds;
}

/// 实例名：配置文件名去掉扩展名，用于固定状态文件与摘要文件的名字。
private string instanceName(string file) {
  auto name = baseName(stripExtension(file));
  if (name.length == 0)
    throw new ConfigException("cannot derive the instance name from the config file: " ~ file);
  return name;
}

private void checkConfigSecurity(string file) {
  version (Posix) {
    import std.string : toStringz;
    stat_t st;
    if (posixStat(toStringz(file), &st) != 0)
      throw new ConfigException("cannot stat config: " ~ file);
    if (st.st_uid != 0)
      throw new ConfigException("config must be owned by root: " ~ file);
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
      throw new ConfigException("config must not be group/world writable: " ~ file);
  }
}

private string take(const ref string[string] values, string key, string fallback = "") {
  if (auto found = key in values)
    return *found;
  return fallback;
}

/// 读取必填键；缺失或值为空都视为配置错误。
private string required(const ref string[string] values, string key, string file) {
  auto found = key in values;
  if (found is null)
    throw new ConfigException("missing required key: " ~ key ~ " in " ~ file);
  if (found.length == 0)
    throw new ConfigException("empty required key: " ~ key ~ " in " ~ file);
  return *found;
}

private bool parseBool(string value, string key) {
  switch (value.toLower) {
  case "true":
  case "yes":
  case "1":
    return true;
  case "false":
  case "no":
  case "0":
    return false;
  default:
    throw new ConfigException(key ~ " must be true/false, yes/no or 1/0: " ~ value);
  }
}

private int parseInt(string value, string key) {
  try
    return value.to!int;
  catch (ConvException)
    throw new ConfigException(key ~ " must be an integer: " ~ value);
}

private void rejectUnknown(const ref string[string] values, const string[] known) {
  foreach (key; values.byKey)
    if (!known.canFind(key))
      throw new ConfigException("unknown config key: " ~ key);
}

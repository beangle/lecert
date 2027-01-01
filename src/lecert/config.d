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
import std.path : absolutePath, buildPath, dirName, expandTilde, isAbsolute;
import std.string : indexOf, splitLines, strip, toLower;

/// 配置错误：只向运维展示，不打印堆栈。
class ConfigException : Exception {
  this(string message) {
    super(message);
  }
}

/**
 * `lecert` 配置。敏感凭证不放在本文件：阿里云 ECS 使用实例 RAM 角色，
 * lego 从 systemd 注入的 `ALICLOUD_RAM_ROLE` 读取；本文件只保存路径和域名。
 */
struct Config {
  string configFile;
  string domain;
  bool wildcard;
  string email;
  string provider;
  string lego;
  string legoPath;
  string certFile;
  string keyFile;
  string haproxy;
  string haproxyConfig;
  string haproxyCert;
  string reloadCommand;
  int renewDays;

  /// `example.com`；配置里不允许带 `*.` 前缀。
  string primaryDomain() const {
    return domain;
  }

  /// 通配符域名：`*.example.com`；未启用时为空。
  string wildcardDomain() const {
    return wildcard ? "*." ~ domain : "";
  }
}

/// 读取并校验配置文件。相对路径按配置文件所在目录解析。
Config loadConfig(string path) {
  auto file = absolutePath(path);
  if (!exists(file))
    throw new ConfigException("config not found: " ~ file);

  string[string] values;
  auto baseDir = dirName(file);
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
  cfg.domain = take(values, "domain", file);
  cfg.email = take(values, "email", file);
  cfg.provider = take(values, "provider", file, "alidns");
  cfg.lego = take(values, "lego", file, "lego");
  cfg.haproxy = take(values, "haproxy", file, "haproxy");
  cfg.reloadCommand = take(values, "reload_command", file, "systemctl reload haproxy");
  cfg.renewDays = parseInt(take(values, "renew_days", file, "30"), "renew_days");
  cfg.wildcard = parseBool(take(values, "wildcard", file, "false"), "wildcard");

  if (cfg.domain.length == 0)
    throw new ConfigException("domain must not be empty");
  if (cfg.domain.canFind('/') || cfg.domain.canFind(' ') || cfg.domain.startsWith("*."))
    throw new ConfigException("domain must be the base domain, without spaces or '*.' prefix: " ~ cfg.domain);
  if (cfg.email.length == 0)
    throw new ConfigException("email must not be empty");
  if (cfg.renewDays < 1 || cfg.renewDays > 90)
    throw new ConfigException("renew_days must be between 1 and 90");

  cfg.legoPath = resolvePath(baseDir, take(values, "lego_path", file, "/etc/lecert/lego"));
  cfg.haproxyCert = resolvePath(baseDir, take(values, "haproxy_cert", file));
  cfg.haproxyConfig = resolvePath(baseDir, take(values, "haproxy_config", file));
  if (cfg.haproxyCert.length == 0)
    throw new ConfigException("haproxy_cert must not be empty");
  if (cfg.haproxyConfig.length == 0)
    throw new ConfigException("haproxy_config must not be empty");

  auto certFile = take(values, "cert_file", file, "");
  auto keyFile = take(values, "key_file", file, "");
  cfg.certFile = certFile.length
      ? resolvePath(baseDir, certFile)
      : buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".crt");
  cfg.keyFile = keyFile.length
      ? resolvePath(baseDir, keyFile)
      : buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".key");

  rejectUnknown(values, ["domain", "wildcard", "email", "provider", "lego", "lego_path",
      "cert_file", "key_file", "haproxy", "haproxy_config", "haproxy_cert",
      "reload_command", "renew_days"]);
  return cfg;
}

private string take(const ref string[string] values, string key, string file, string fallback = "") {
  if (auto found = key in values)
    return *found;
  if (fallback.length == 0 && (key == "domain" || key == "email"
      || key == "haproxy_cert" || key == "haproxy_config"))
    throw new ConfigException("missing required key: " ~ key ~ " in " ~ file);
  return fallback;
}

private string resolvePath(string baseDir, string raw) {
  auto value = strip(raw);
  if (value.length == 0)
    return "";
  if (value.startsWith("~"))
    value = expandTilde(value);
  if (!isAbsolute(value))
    value = buildPath(baseDir, value);
  return absolutePath(value);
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

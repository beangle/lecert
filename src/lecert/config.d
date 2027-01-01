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
import std.array : replace;
import std.conv : ConvException, to;
import std.file : exists, readText;
import std.path : absolutePath, buildPath, dirName, expandTilde, isAbsolute;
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

/**
 * `lecert` 配置。敏感凭证不放在本文件：阿里云 ECS 使用实例 RAM 角色，
 * lego 从 systemd 注入的 `ALICLOUD_RAM_ROLE` 读取；本文件只保存路径和域名。
 */
struct Config {
  string configFile;
  string domain;
  bool wildcard;
  string[] extraDomains;
  string email;
  string provider;
  string lego;
  string legoServer;
  string legoPath;
  string openssl;
  string certFile;
  string keyFile;
  string haproxy;
  string[] haproxyConfigs;
  string[] haproxyCheckArgs;
  string haproxyCert;
  string reloadCommand;
  string healthCommand;
  string shell;
  int renewDays;
  int legoTimeout;
  int checkTimeout;
  int reloadTimeout;
  string certOwner;
  string certGroup;
  int certMode;
  string reloadStateFile;
  string statusFile;
  string statusOwner;
  string statusGroup;
  int statusMode;
  string lockFile;
  bool forceCertDomains;

  /// `example.com`；配置里不允许带 `*.` 前缀。
  string primaryDomain() const {
    return domain;
  }

  /// 通配符域名：`*.example.com`；未启用时为空。
  string wildcardDomain() const {
    return wildcard ? "*." ~ domain : "";
  }

  /// 配置期望的证书 SAN 列表（有序、去重）。
  string[] expectedDomains() const {
    string[] result = [domain];
    if (wildcard)
      result ~= wildcardDomain;
    foreach (extra; extraDomains)
      if (!result.canFind(extra))
        result ~= extra;
    return result;
  }
}

/// 读取并校验配置文件。相对路径按配置文件所在目录解析。
Config loadConfig(string path) {
  auto file = absolutePath(path);
  if (!exists(file))
    throw new ConfigException("config not found: " ~ file);

  version (Posix) {
    if (geteuid() == 0)
      checkConfigSecurity(file);
  }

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
  cfg.domain = required(values, "domain", file);
  cfg.email = required(values, "email", file);
  cfg.provider = take(values, "provider", "alidns");
  cfg.lego = take(values, "lego", "/usr/local/bin/lego");
  cfg.legoServer = take(values, "lego_server");
  cfg.openssl = take(values, "openssl", "openssl");
  cfg.shell = take(values, "shell", "/bin/sh");
  cfg.haproxy = take(values, "haproxy", "haproxy");
  cfg.reloadCommand = take(values, "reload_command", "systemctl reload haproxy");
  cfg.healthCommand = take(values, "health_command", "systemctl is-active haproxy");
  cfg.renewDays = parseInt(take(values, "renew_days", "30"), "renew_days");
  cfg.wildcard = parseBool(take(values, "wildcard", "false"), "wildcard");
  cfg.forceCertDomains = parseBool(take(values, "force_cert_domains", "false"), "force_cert_domains");
  cfg.legoTimeout = parseInt(take(values, "lego_timeout", "600"), "lego_timeout");
  cfg.checkTimeout = parseInt(take(values, "check_timeout", "30"), "check_timeout");
  cfg.reloadTimeout = parseInt(take(values, "reload_timeout", "120"), "reload_timeout");
  cfg.certOwner = take(values, "cert_owner");
  cfg.certGroup = take(values, "cert_group");
  cfg.certMode = parseOctal(take(values, "cert_mode", "0600"), "cert_mode");
  cfg.statusOwner = take(values, "status_owner");
  cfg.statusGroup = take(values, "status_group");
  cfg.statusMode = parseOctal(take(values, "status_mode", "0600"), "status_mode");

  if (cfg.domain.length == 0)
    throw new ConfigException("domain must not be empty");
  if (cfg.domain.canFind('/') || cfg.domain.canFind(' ') || cfg.domain.startsWith("*."))
    throw new ConfigException("domain must be the base domain, without spaces or '*.' prefix: " ~ cfg.domain);
  if (cfg.email.length == 0)
    throw new ConfigException("email must not be empty");
  if (cfg.renewDays < 1 || cfg.renewDays > 30)
    throw new ConfigException("renew_days must be between 1 and 30");
  foreach (key; ["lego_timeout", "check_timeout", "reload_timeout"])
    if (cfg.timeoutOf(key) < 1)
      throw new ConfigException(key ~ " must be at least 1 second");
  if (!isAbsolute(cfg.lego))
    throw new ConfigException("lego must be an absolute path: " ~ cfg.lego);
  if (cfg.shell.length == 0)
    throw new ConfigException("shell must not be empty");
  cfg.extraDomains = splitWords(take(values, "extra_domains"));
  foreach (domain; cfg.extraDomains)
    validateDomain(domain);

  cfg.legoPath = resolvePath(baseDir, take(values, "lego_path", "/etc/lecert/lego"));
  cfg.haproxyCert = resolvePath(baseDir, required(values, "haproxy_cert", file));
  auto rawConfigs = required(values, "haproxy_config", file);
  cfg.haproxyConfigs = splitWords(rawConfigs).mapConfigs(baseDir);
  cfg.haproxyCheckArgs = splitWords(take(values, "haproxy_check_args"));
  if (cfg.haproxyCert.length == 0)
    throw new ConfigException("haproxy_cert must not be empty");
  if (cfg.haproxyConfigs.length == 0)
    throw new ConfigException("haproxy_config must not be empty");

  auto certFile = take(values, "cert_file");
  auto keyFile = take(values, "key_file");
  cfg.certFile = certFile.length
      ? resolvePath(baseDir, certFile)
      : buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".crt");
  cfg.keyFile = keyFile.length
      ? resolvePath(baseDir, keyFile)
      : buildPath(cfg.legoPath, "certificates", cfg.domain ~ ".key");

  cfg.reloadStateFile = resolvePath(baseDir, take(values, "reload_state_file",
      buildPath(cfg.legoPath, "lecert-reload.sha256")));
  cfg.statusFile = resolvePath(baseDir, take(values, "status_file",
      buildPath(cfg.legoPath, "lecert-status.txt")));
  cfg.lockFile = resolvePath(baseDir, take(values, "lock_file",
      buildPath(dirName(cfg.legoPath), "lecert.lock")));

  rejectUnknown(values, ["domain", "wildcard", "extra_domains", "email", "provider", "lego",
      "lego_server", "lego_path", "openssl", "shell", "cert_file", "key_file", "haproxy",
      "haproxy_config", "haproxy_check_args", "haproxy_cert", "reload_command", "health_command",
      "renew_days", "lego_timeout", "check_timeout", "reload_timeout", "cert_owner",
      "cert_group", "cert_mode", "reload_state_file", "status_file", "status_owner",
      "status_group", "status_mode", "lock_file", "force_cert_domains"]);
  return cfg;
}

private int timeoutOf(const ref Config cfg, string key) {
  switch (key) {
  case "lego_timeout": return cfg.legoTimeout;
  case "check_timeout": return cfg.checkTimeout;
  case "reload_timeout": return cfg.reloadTimeout;
  default: return 0;
  }
}

private void validateDomain(string domain) {
  if (domain.length == 0 || domain.canFind('/') || domain.canFind(' ')
      || domain.canFind(','))
    throw new ConfigException("invalid domain: " ~ domain);
  // 通配符只允许出现在最左侧，且后面必须是正常域名。
  auto name = domain.startsWith("*.") ? domain[2 .. $] : domain;
  if (name.length == 0 || name.canFind('*'))
    throw new ConfigException("invalid domain: " ~ domain);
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

private string[] mapConfigs(string[] words, string baseDir) {
  string[] result;
  foreach (word; words)
    result ~= resolvePath(baseDir, word);
  return result;
}

/// 按空白切分并支持单/双引号，供多配置文件与额外参数使用。
string[] splitWords(string raw) {
  string[] result;
  string current;
  char quote = '\0';
  bool inWord;
  foreach (c; raw) {
    if (quote != '\0') {
      if (c == quote)
        quote = '\0';
      else
        current ~= c;
      continue;
    }
    if (c == '\'' || c == '"') {
      quote = c;
      inWord = true;
    } else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
      if (inWord) {
        result ~= current;
        current = "";
        inWord = false;
      }
    } else {
      current ~= c;
      inWord = true;
    }
  }
  if (quote != '\0')
    throw new ConfigException("unterminated quote in config value: " ~ raw);
  if (inWord)
    result ~= current;
  return result;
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

private string resolvePath(string baseDir, string raw) {
  auto value = strip(raw);
  if (value.length == 0)
    return "";
  if (value.startsWith("~"))
    value = expandTilde(value);
  if (!isAbsolute(value))
    value = buildPath(baseDir, value);
  return absolutePath(nativeSeparators(value));
}

/// 统一路径分隔符，避免配置里混用 `/` 与 `\` 造成后续比较/拼接不一致。
private string nativeSeparators(string path) {
  version (Windows)
    return path.replace("/", "\\");
  else
    return path;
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

private int parseOctal(string value, string key) {
  if (value.length == 0 || value.length > 5)
    throw new ConfigException(key ~ " must be an octal mode such as 0600: " ~ value);
  int mode;
  foreach (c; value) {
    if (c < '0' || c > '7')
      throw new ConfigException(key ~ " must be an octal mode such as 0600: " ~ value);
    mode = mode * 8 + (c - '0');
  }
  if (mode > 0x1FF)
    throw new ConfigException(key ~ " must be between 0000 and 0777: " ~ value);
  return mode;
}

private void rejectUnknown(const ref string[string] values, const string[] known) {
  foreach (key; values.byKey)
    if (!known.canFind(key))
      throw new ConfigException("unknown config key: " ~ key);
}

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

module test.lecert.config_test;

import lecert.config;

import std.file : exists, mkdirRecurse, rmdirRecurse, tempDir, write;
import std.path : buildPath;
import std.uuid : randomUUID;

@("loadConfig keeps only environment keys and derives the fixed layout") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  write(file, "domain = example.com\nwildcard = yes\nemail = admin@example.com\n"
      ~ "renew_days = 21\nprovider = cloudflare\n");
  auto cfg = loadConfig(file);

  assert(cfg.primaryDomain == "example.com");
  assert(cfg.wildcardDomain == "*.example.com");
  assert(cfg.instance == "lecert");
  assert(cfg.baseDir == root);

  // 证书、PEM、钩子与状态文件全部由配置文件所在目录推导，不能配置。
  assert(cfg.legoPath == buildPath(root, "lego"));
  assert(cfg.certFile == buildPath(root, "lego", "certificates", "example.com.crt"));
  assert(cfg.keyFile == buildPath(root, "lego", "certificates", "example.com.key"));
  assert(cfg.pemFile == buildPath(root, "live", "example.com.pem"));
  assert(cfg.hooksDir == buildPath(root, "renewal-hooks"));
  assert(cfg.deployDigestFile == buildPath(root, "state", "lecert.deploy.sha256"));
  assert(cfg.statusFile == buildPath(root, "state", "lecert.status"));
  assert(cfg.lockFile == buildPath(root, "state", "lecert.lock"));

  assert(cfg.renewDays == 21);
  assert(cfg.provider == "cloudflare");
  assert(cfg.expectedDomains() == ["example.com", "*.example.com"]);

  // 外部工具与其余路径都是内部约定，配置里没有对应键。
  assert(cfg.legoServer == "");
  assert(cfg.shell.length > 0);
  assert(cfg.legoTimeout > 0 && cfg.checkTimeout > 0 && cfg.hookTimeout > 0);
}

@("the instance name comes from the config file name") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "site2.conf");
  write(file, "domain = example.com\nwildcard = true\nemail = admin@example.com\n");
  auto cfg = loadConfig(file);

  assert(cfg.instance == "site2");
  assert(cfg.statusFile == buildPath(root, "state", "site2.status"));
  assert(cfg.deployDigestFile == buildPath(root, "state", "site2.deploy.sha256"));
  assert(cfg.expectedDomains() == ["example.com", "*.example.com"]);
}

@("loadConfig rejects removed keys and unsafe values") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  auto base = "domain = example.com\nemail = admin@example.com\n";
  write(file, base);
  auto cfg = loadConfig(file);
  assert(cfg.wildcard == false);

  write(file, base ~ "typo = yes\n");
  assertThrowsConfig(file);

  write(file, base ~ "renew_days = 31\n");
  assertThrowsConfig(file);

  write(file, base ~ "renew_days = 0\n");
  assertThrowsConfig(file);

  write(file, base ~ "wildcard = maybe\n");
  assertThrowsConfig(file);

  write(file, "domain = *.example.com\nemail = admin@example.com\n");
  assertThrowsConfig(file);

  write(file, "domain = example.com\n");
  assertThrowsConfig(file);
}

private void assertThrowsConfig(string file) {
  bool failed;
  try
    loadConfig(file);
  catch (ConfigException)
    failed = true;
  assert(failed, "expected ConfigException for " ~ file);
}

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

@("loadConfig resolves relative paths and wildcard") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  write(file, "domain = example.com\nwildcard = yes\nemail = admin@example.com\n"
      ~ "lego = " ~ buildPath(root, "lego") ~ "\nlego_path = lego\n"
      ~ "haproxy_config = haproxy.cfg extra.cfg\nhaproxy_cert = certs/site.pem\n"
      ~ "renew_days = 21\ncert_mode = 0640\ncert_owner = haproxy\nstatus_mode = 0644\n");
  auto cfg = loadConfig(file);
  assert(cfg.primaryDomain == "example.com");
  assert(cfg.wildcardDomain == "*.example.com");
  assert(cfg.legoPath == buildPath(root, "lego"));
  assert(cfg.certFile == buildPath(root, "lego", "certificates", "example.com.crt"));
  assert(cfg.keyFile == buildPath(root, "lego", "certificates", "example.com.key"));
  assert(cfg.haproxyCert == buildPath(root, "certs", "site.pem"));
  assert(cfg.haproxyConfigs == [buildPath(root, "haproxy.cfg"), buildPath(root, "extra.cfg")]);
  assert(cfg.renewDays == 21);
  assert(cfg.certMode == 0x1A0);
  assert(cfg.certOwner == "haproxy");
  assert(cfg.statusMode == 0x1A4);
  assert(cfg.healthCommand == "systemctl is-active haproxy");
  // 默认值
  assert(cfg.openssl == "openssl");
  assert(cfg.shell == "/bin/sh");
  assert(cfg.legoServer == "");
}

@("loadConfig supports extra SANs including a second wildcard") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  write(file, "domain = example.com\nemail = admin@example.com\n"
      ~ "extra_domains = www.example.com *.other.example.com\n"
      ~ "lego = " ~ buildPath(root, "lego") ~ "\nhaproxy_config = haproxy.cfg\n"
      ~ "haproxy_cert = certs/site.pem\n"
      ~ "lego_server = https://acme-staging-v02.api.letsencrypt.org/directory\n");
  auto cfg = loadConfig(file);
  assert(cfg.extraDomains == ["www.example.com", "*.other.example.com"]);
  assert(cfg.expectedDomains() == ["example.com", "www.example.com", "*.other.example.com"]);
  assert(cfg.legoServer == "https://acme-staging-v02.api.letsencrypt.org/directory");
}

@("loadConfig rejects unknown keys and unsafe values") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  auto base = "domain = example.com\nemail = admin@example.com\n"
      ~ "lego = " ~ buildPath(root, "lego") ~ "\nhaproxy_config = haproxy.cfg\n"
      ~ "haproxy_cert = certs/site.pem\n";
  write(file, base ~ "typo = yes\n");
  assertThrowsConfig(file);

  write(file, base ~ "renew_days = 89\n");
  assertThrowsConfig(file);

  write(file, base ~ "renew_days = 31\n");
  assertThrowsConfig(file);

  write(file, base ~ "lego = lego\n");
  assertThrowsConfig(file);

  write(file, base ~ "cert_mode = 0999\n");
  assertThrowsConfig(file);

  write(file, base ~ "status_mode = 0999\n");
  assertThrowsConfig(file);

  write(file, base ~ "extra_domains = bad domain/\n");
  assertThrowsConfig(file);

  write(file, base ~ "shell = \n");
  assertThrowsConfig(file);
}

@("splitWords handles quotes") unittest {
  assert(splitWords("a.cfg \"b c.cfg\" 'd.cfg'") == ["a.cfg", "b c.cfg", "d.cfg"]);
}

private void assertThrowsConfig(string file) {
  bool failed;
  try
    loadConfig(file);
  catch (ConfigException)
    failed = true;
  assert(failed, "expected ConfigException for " ~ file);
}

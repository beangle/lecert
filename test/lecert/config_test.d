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
      ~ "lego_path = lego\nhaproxy_config = haproxy.cfg\nhaproxy_cert = certs/site.pem\n"
      ~ "renew_days = 21\n");
  auto cfg = loadConfig(file);
  assert(cfg.primaryDomain == "example.com");
  assert(cfg.wildcardDomain == "*.example.com");
  assert(cfg.legoPath == buildPath(root, "lego"));
  assert(cfg.certFile == buildPath(root, "lego", "certificates", "example.com.crt"));
  assert(cfg.keyFile == buildPath(root, "lego", "certificates", "example.com.key"));
  assert(cfg.haproxyCert == buildPath(root, "certs", "site.pem"));
  assert(cfg.renewDays == 21);
}

@("loadConfig rejects unknown keys") unittest {
  auto root = buildPath(tempDir, "lecert-config-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto file = buildPath(root, "lecert.conf");
  write(file, "domain = example.com\nemail = admin@example.com\n"
      ~ "haproxy_config = haproxy.cfg\nhaproxy_cert = certs/site.pem\ntypo = yes\n");
  bool failed;
  try
    loadConfig(file);
  catch (ConfigException)
    failed = true;
  assert(failed);
}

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

module test.lecert.deploy_test;

import lecert.config;
import lecert.deploy;

import std.algorithm : canFind;
import std.file : exists, mkdirRecurse, readText, rmdirRecurse, tempDir, write;
import std.path : buildPath, dirName;
import std.uuid : randomUUID;

@("deploy merges key and chain and is idempotent") unittest {
  auto root = buildPath(tempDir, "lecert-deploy-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  auto keyFile = buildPath(root, "lego", "certificates", "example.com.key");
  auto certFile = buildPath(root, "lego", "certificates", "example.com.crt");
  mkdirRecurse(dirName(keyFile));
  write(keyFile, "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n");
  write(certFile, "-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----\n");

  auto configFile = buildPath(root, "haproxy.cfg");
  write(configFile, "global\n");
  auto pemFile = buildPath(root, "certs", "example.com.pem");

  Config cfg;
  cfg.keyFile = keyFile;
  cfg.certFile = certFile;
  cfg.haproxy = "/bin/true";
  cfg.haproxyConfig = configFile;
  cfg.haproxyCert = pemFile;
  cfg.reloadCommand = "true";

  auto first = deploy(cfg);
  assert(first.changed);
  assert(readText(pemFile).canFind("PRIVATE KEY-----"));
  assert(readText(pemFile).canFind("CERTIFICATE-----"));

  auto second = deploy(cfg);
  assert(!second.changed);
}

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

module test.lecert.lego_test;

import lecert.config : Config;
import lecert.lego : LegoException, buildLegoArgs, checkLegoVersion, checkLegoVersionText,
    ensureLegoPath, legoVersion;

import std.algorithm : canFind, countUntil;
import std.file : exists, mkdirRecurse, rmdirRecurse, tempDir, write;
import std.path : buildPath;
import std.uuid : randomUUID;

version (Posix) {
  import test.lecert.testutil : writeScript;
}

@("buildLegoArgs requests a certificate with all SANs") unittest {
  Config cfg;
  cfg.lego = "/usr/local/bin/lego";
  cfg.legoPath = "/etc/lecert/lego";
  cfg.email = "admin@example.com";
  cfg.provider = "alidns";
  cfg.domain = "example.com";
  cfg.wildcard = true;
  cfg.extraDomains = ["www.example.com"];
  cfg.renewDays = 21;

  auto args = buildLegoArgs(cfg, false);
  assert(args == [
      "/usr/local/bin/lego", "--path", "/etc/lecert/lego",
      "--email", "admin@example.com", "--dns", "alidns", "--accept-tos",
      "-d", "example.com", "-d", "*.example.com", "-d", "www.example.com", "run"]);
}

@("buildLegoArgs keeps domains, disables random sleep and can force domains") unittest {
  Config cfg;
  cfg.lego = "/usr/local/bin/lego";
  cfg.legoPath = "/etc/lecert/lego";
  cfg.email = "admin@example.com";
  cfg.provider = "alidns";
  cfg.domain = "example.com";
  cfg.wildcard = true;
  cfg.renewDays = 21;

  assert(buildLegoArgs(cfg, true) == [
      "/usr/local/bin/lego", "--path", "/etc/lecert/lego",
      "--email", "admin@example.com", "--dns", "alidns", "--accept-tos",
      "-d", "example.com", "-d", "*.example.com",
      "renew", "--days", "21", "--no-random-sleep"]);

  assert(buildLegoArgs(cfg, true, true) == [
      "/usr/local/bin/lego", "--path", "/etc/lecert/lego",
      "--email", "admin@example.com", "--dns", "alidns", "--accept-tos",
      "-d", "example.com", "-d", "*.example.com",
      "renew", "--days", "21", "--no-random-sleep", "--force-cert-domains"]);
}

@("buildLegoArgs passes the ACME server for staging runs") unittest {
  Config cfg;
  cfg.lego = "/usr/local/bin/lego";
  cfg.legoPath = "/etc/lecert/lego";
  cfg.email = "admin@example.com";
  cfg.provider = "alidns";
  cfg.domain = "example.com";
  cfg.renewDays = 30;
  cfg.legoServer = "https://acme-staging-v02.api.letsencrypt.org/directory";

  auto args = buildLegoArgs(cfg, false);
  auto at = args.countUntil("--server");
  assert(at > 0);
  assert(args[at + 1] == cfg.legoServer);
  // 全局参数必须在子命令之前
  assert(args.countUntil("run") > at);
}

@("legoVersion tolerates a v prefix and rejects unparsable output") unittest {
  assert(legoVersion("lego version 4.35.2 linux/amd64") == "4.35.2");
  assert(legoVersion("lego version v4.35.2 linux/amd64") == "4.35.2");
  assert(legoVersion("lego version 4.35.2") == "4.35.2");
  assert(legoVersion("lego version 5.0.0 linux/amd64") == "5.0.0");

  foreach (bad; ["unknown", "lego", "lego version", "lego version dev linux/amd64"]) {
    bool threw;
    try
      legoVersion(bad);
    catch (LegoException)
      threw = true;
    assert(threw, "expected parse failure for: " ~ bad);
  }
}

@("checkLegoVersionText requires lego 4.x") unittest {
  checkLegoVersionText("lego version 4.35.2 linux/amd64");
  checkLegoVersionText("lego version v4.35.2 linux/amd64");

  bool threw;
  try
    checkLegoVersionText("lego version 5.0.0 linux/amd64");
  catch (LegoException e)
    threw = e.msg.canFind("lego 4.x required");
  assert(threw);
}

@("ensureLegoPath creates the lego state directory") unittest {
  auto root = buildPath(tempDir, "lecert-lego-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  Config cfg;
  cfg.legoPath = buildPath(root, "lego");
  assert(!exists(cfg.legoPath));
  ensureLegoPath(cfg);
  assert(exists(cfg.legoPath));

  version (Posix) {
    import core.sys.posix.sys.stat : stat, stat_t;
    import std.string : toStringz;
    stat_t st;
    assert(stat(toStringz(cfg.legoPath), &st) == 0);
    assert((st.st_mode & 0x1FF) == 0x1C0);
  }
}

version (Posix) {
@("checkLegoVersion runs the binary and rejects 5.x") unittest {
  auto root = buildPath(tempDir, "lecert-lego-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);

  Config cfg;
  cfg.legoTimeout = 20;
  cfg.lego = writeScript(root, "lego4", "echo 'lego version 4.35.2 linux/amd64'");
  checkLegoVersion(cfg);

  cfg.lego = writeScript(root, "lego5", "echo 'lego version 5.0.0 linux/amd64'");
  bool failed;
  try
    checkLegoVersion(cfg);
  catch (LegoException)
    failed = true;
  assert(failed);
}
} // version (Posix)

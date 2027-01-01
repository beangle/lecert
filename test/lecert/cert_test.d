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

module test.lecert.cert_test;

import lecert.cert : CertInfo, inspectCertificate, isDueForRenewal, parseIsoUtcForTest,
    parseSansForTest;
import lecert.config : Config;
import lecert.state : StatusRecord, digestOf, readReloadDigest, readStatus,
    writeReloadDigest, writeStatus;
import test.lecert.testutil : TestEnv, makeCert, requireOpenssl;

import std.algorithm : canFind;
import std.array : join;
import std.datetime : SysTime, UTC;
import std.file : exists, mkdirRecurse, readText, tempDir, write;
import std.path : buildPath;
import std.uuid : randomUUID;

@("SAN parsing strips the DNS: prefix") unittest {
  auto output = "X509v3 Subject Alternative Name:\n"
      ~ "    DNS:example.com, DNS:*.example.com, DNS:www.example.com\n";
  assert(parseSansForTest(output) == ["*.example.com", "example.com", "www.example.com"]);

  // 单条
  assert(parseSansForTest("X509v3 Subject Alternative Name:\n    DNS:example.com\n")
      == ["example.com"]);

  // 无 SAN 扩展
  assert(parseSansForTest("No extensions in certificate\n").length == 0);
}

@("SAN parsing handles wrapped lines and non-DNS entries") unittest {
  // openssl 会把长列表折行，续行没有 DNS: 前缀
  auto wrapped = "X509v3 Subject Alternative Name:\n"
      ~ "    DNS:example.com, DNS:www.example.com,\n"
      ~ "    DNS:api.example.com\n";
  assert(parseSansForTest(wrapped)
      == ["api.example.com", "example.com", "www.example.com"]);

  // IP 条目被忽略，重复项只保留一次
  auto mixed = "X509v3 Subject Alternative Name:\n"
      ~ "    DNS:example.com, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1, DNS:example.com\n";
  assert(parseSansForTest(mixed) == ["example.com"]);
}

@("certificate timestamps are parsed from ISO 8601") unittest {
  assert(parseIsoUtcForTest("2030-01-02T03:04:05Z")
      == SysTime.fromISOString("20300102T030405Z"));
  // 空格分隔同样接受
  assert(parseIsoUtcForTest("2030-01-02 03:04:05Z")
      == SysTime.fromISOString("20300102T030405Z"));

  bool threw;
  try
    parseIsoUtcForTest("Jan  2 03:04:05 2030 GMT");
  catch (Exception)
    threw = true;
  assert(threw);
}

@("renewal window uses remaining seconds, not truncated days") unittest {
  CertInfo info;
  info.secondsLeft = 3600; // 不足一天
  info.daysLeft = 0;
  assert(!info.expired);
  assert(isDueForRenewal(info, 1));

  info.secondsLeft = -1;
  info.expired = true;
  assert(isDueForRenewal(info, 1));

  info.secondsLeft = 40 * 86400;
  assert(!isDueForRenewal(info, 30));
}

@("inspectCertificate reports SAN, validity and key pairing") unittest {
  if (!requireOpenssl("inspectCertificate"))
    return;
  auto env = TestEnv(["example.com", "*.example.com"], 60);
  scope (exit) env.cleanup();

  auto info = inspectCertificate(env.cfg);
  assert(info.problems.length == 0, info.problems.join("; "));
  assert(info.valid);
  assert(info.keyPairMatch);
  assert(!info.expired);
  assert(info.sans.canFind("example.com"));
  assert(info.sans.canFind("*.example.com"));
  assert(info.daysLeft > 25 && info.daysLeft <= 60);
  assert(!isDueForRenewal(info, 30));
  assert(isDueForRenewal(info, 90));

  // 配置期望的通配符未出现在证书里（证书只签了主域名，没有通配符 SAN）
  auto plainEnv = TestEnv(["example.com"], 60);
  scope (exit) plainEnv.cleanup();
  plainEnv.cfg.wildcard = true;
  auto missingWildcard = inspectCertificate(plainEnv.cfg);
  assert(!missingWildcard.valid);
  assert(missingWildcard.problems.canFind("missing SAN: *.example.com"));

  // 私钥与证书不匹配
  env.cfg.wildcard = false;
  auto otherRoot = buildPath(env.root, "mismatch");
  makeCert(buildPath(otherRoot, "key.pem"), buildPath(otherRoot, "cert.pem"),
      ["example.com", "*.example.com"], 60);
  write(env.keyFile, readText(buildPath(otherRoot, "key.pem")));
  auto mismatch = inspectCertificate(env.cfg);
  assert(!mismatch.keyPairMatch);
  assert(!mismatch.valid);
}

@("a 1-day certificate is still valid but already due for renewal") unittest {
  if (!requireOpenssl("inspectCertificate validity"))
    return;
  auto env = TestEnv(["example.com"], 1);
  scope (exit) env.cleanup();

  auto info = inspectCertificate(env.cfg);
  // 一天有效期的证书仍然有效，只是进入续期窗口
  assert(!info.expired);
  assert(isDueForRenewal(info, 30));
}

@("state file roundtrip and reload digest") unittest {
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();

  assert(readReloadDigest(env.cfg) == "");
  writeReloadDigest(env.cfg, "abcd1234");
  assert(readReloadDigest(env.cfg) == "abcd1234");

  StatusRecord rec;
  rec.lastSuccessUnix = 1700000000;
  rec.lastFailureUnix = 1699999000;
  rec.lastError = "reload failed";
  rec.certDaysLeft = 42;
  rec.certValid = true;
  rec.sans = ["example.com", "*.example.com"];
  writeStatus(env.cfg, rec);
  auto loaded = readStatus(env.cfg);
  assert(loaded.lastSuccessUnix == 1700000000);
  assert(loaded.lastFailureUnix == 1699999000);
  assert(loaded.lastError == "reload failed");
  assert(loaded.certDaysLeft == 42);
  assert(loaded.certValid);
  assert(loaded.sans == ["example.com", "*.example.com"]);
  assert(digestOf("abc") == digestOf("abc"));
  assert(digestOf("abc") != digestOf("abd"));
}

@("state file roundtrip and digest are portable") unittest {
  import std.file : rmdirRecurse;

  auto root = buildPath(tempDir, "lecert-state-" ~ randomUUID().toString());
  mkdirRecurse(root);
  scope (exit) if (exists(root)) rmdirRecurse(root);
  Config cfg;
  cfg.reloadStateFile = buildPath(root, "reload.sha256");
  cfg.statusFile = buildPath(root, "status.txt");
  cfg.statusMode = 0x180;

  assert(readReloadDigest(cfg) == "");
  writeReloadDigest(cfg, "abcd1234");
  assert(readReloadDigest(cfg) == "abcd1234");

  StatusRecord rec;
  rec.lastSuccessUnix = 1700000000;
  rec.lastError = "reload failed";
  rec.certDaysLeft = 42;
  rec.certValid = true;
  rec.sans = ["example.com", "*.example.com"];
  writeStatus(cfg, rec);
  auto loaded = readStatus(cfg);
  assert(loaded.lastSuccessUnix == 1700000000);
  assert(loaded.lastError == "reload failed");
  assert(loaded.certDaysLeft == 42);
  assert(loaded.certValid);
  assert(loaded.sans == ["example.com", "*.example.com"]);
  assert(digestOf("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

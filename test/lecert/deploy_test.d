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

import lecert.config : Config;
import lecert.deploy : DeployException, deploy;
import lecert.state : digestOf, readReloadDigest, writeReloadDigest;
import test.lecert.testutil : TestEnv, makeCert, requireOpenssl, requireShell, shellPath;

import std.algorithm : canFind;
import std.file : exists, readText, remove, write;
import std.path : buildPath;

version (Posix) {
  import core.sys.posix.sys.stat : stat, stat_t;
  import std.string : toStringz;
}

@("deploy merges key and chain, is idempotent and enforces the PEM mode") unittest {
  if (!requireOpenssl("deploy") || !requireShell("deploy"))
    return;
  auto env = TestEnv(["example.com", "*.example.com"]);
  scope (exit) env.cleanup();

  auto first = deploy(env.cfg);
  assert(first.changed);
  assert(first.reloaded);
  assert(readText(env.haproxyCert).canFind("PRIVATE KEY-----"));
  assert(readText(env.haproxyCert).canFind("CERTIFICATE-----"));
  version (Posix) {
    stat_t st;
    assert(stat(toStringz(env.haproxyCert), &st) == 0);
    assert((st.st_mode & 0x1FF) == 0x180);
  }

  auto second = deploy(env.cfg);
  assert(!second.changed);
  assert(!second.reloaded);
  assert(readReloadDigest(env.cfg) == digestOf(readText(env.haproxyCert)));
}

@("deploy recovers a missing reload when reload state is lost") unittest {
  if (!requireOpenssl("deploy reload recovery") || !requireShell("deploy reload recovery"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  assert(deploy(env.cfg).reloaded);

  auto counter = buildPath(env.root, "reload.count");
  env.cfg.reloadCommand = "echo x >> " ~ shellPath(counter);
  env.cfg.healthCommand = "true";
  assert(!deploy(env.cfg).reloaded);
  assert(!exists(counter));

  // 模拟进程在 rename 与 reload 之间退出：PEM 已就位但 reload 摘要未记录。
  remove(env.cfg.reloadStateFile);
  auto recovered = deploy(env.cfg);
  assert(!recovered.changed);
  assert(recovered.reloadRecovered);
  assert(recovered.reloaded);
  assert(exists(counter));
}

@("empty reload_command reports reloaded=false") unittest {
  if (!requireOpenssl("deploy without reload") || !requireShell("deploy without reload"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  env.cfg.reloadCommand = "";
  env.cfg.healthCommand = "";

  auto result = deploy(env.cfg);
  assert(result.changed);
  assert(!result.reloaded);
  assert(readReloadDigest(env.cfg) == digestOf(readText(env.haproxyCert)));
  assert(!deploy(env.cfg).reloaded);
}

@("deploy rolls back PEM when haproxy -c fails") unittest {
  if (!requireOpenssl("deploy rollback check") || !requireShell("deploy rollback check"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  assert(deploy(env.cfg).changed);
  auto previous = readText(env.haproxyCert);

  makeCert(env.keyFile, env.certFile, ["example.com"], 60);
  env.cfg.haproxy = "false";
  assertThrowsDeploy(env.cfg);
  assert(readText(env.haproxyCert) == previous);
}

@("deploy rolls back PEM when reload fails") unittest {
  if (!requireOpenssl("deploy rollback reload") || !requireShell("deploy rollback reload"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  assert(deploy(env.cfg).changed);
  auto previous = readText(env.haproxyCert);

  makeCert(env.keyFile, env.certFile, ["example.com"], 60);
  env.cfg.reloadCommand = "false";
  assertThrowsDeploy(env.cfg);
  assert(readText(env.haproxyCert) == previous);
}

@("deploy rejects a SAN change, a key mismatch and a non-PEM chain") unittest {
  if (!requireOpenssl("deploy preflight") || !requireShell("deploy preflight"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();

  // SAN 变化
  makeCert(env.keyFile, env.certFile, ["other.example.com"], 60);
  assertThrowsDeploy(env.cfg);

  // 私钥不匹配
  makeCert(env.keyFile, env.certFile, ["example.com"], 60);
  auto otherRoot = buildPath(env.root, "other");
  makeCert(buildPath(otherRoot, "k.pem"), buildPath(otherRoot, "c.pem"), ["example.com"], 60);
  write(env.keyFile, readText(buildPath(otherRoot, "k.pem")));
  assertThrowsDeploy(env.cfg);

  // 证书链不是 PEM
  makeCert(env.keyFile, env.certFile, ["example.com"], 60);
  write(env.certFile, "not a certificate\n");
  assertThrowsDeploy(env.cfg);
}

@("deploy rejects a missing haproxy config file") unittest {
  if (!requireOpenssl("deploy missing config") || !requireShell("deploy missing config"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();

  env.cfg.haproxyConfigs = [buildPath(env.root, "missing.cfg")];
  assertThrowsDeploy(env.cfg);
}

@("deploy still works when the certificate is inside the renewal window") unittest {
  if (!requireOpenssl("deploy due certificate") || !requireShell("deploy due certificate"))
    return;
  // 20 天有效的证书 + renew_days=30：证书仍然可用，必须允许部署。
  auto env = TestEnv(["example.com"], 20);
  scope (exit) env.cleanup();

  auto result = deploy(env.cfg);
  assert(result.changed);
  assert(result.reloaded);
}

@("deploy enforces the command timeout") unittest {
  if (!requireOpenssl("deploy timeout") || !requireShell("deploy timeout"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  env.cfg.reloadCommand = "sleep 5";
  env.cfg.reloadTimeout = 1;
  bool failed;
  try
    deploy(env.cfg);
  catch (DeployException e)
    failed = e.msg.canFind("timed out");
  assert(failed);
}

private void assertThrowsDeploy(const ref Config cfg) {
  bool failed;
  try
    deploy(cfg);
  catch (DeployException)
    failed = true;
  assert(failed, "expected deploy to fail");
}

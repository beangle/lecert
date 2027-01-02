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
import lecert.state : digestOf, readDeployDigest;
import test.lecert.testutil : TestEnv, makeCert, requireOpenssl, requireShell, shellPath;

import std.algorithm : canFind;
import std.file : exists, readText, remove, write;
import std.path : buildPath;
import std.string : splitLines;

version (Posix) {
  import core.sys.posix.sys.stat : stat, stat_t;
  import std.string : toStringz;
}

@("deploy merges key and chain, runs hooks once and keeps the PEM private") unittest {
  if (!requireOpenssl("deploy") || !requireShell("deploy"))
    return;
  auto env = TestEnv(["example.com", "*.example.com"]);
  scope (exit) env.cleanup();
  auto log = buildPath(env.root, "hook.log");
  env.addHook("10-log.sh", appendLine(log, "run"));

  auto first = deploy(env.cfg);
  assert(first.changed);
  assert(first.hooks == 1);
  assert(readText(env.pemFile).canFind("PRIVATE KEY-----"));
  assert(readText(env.pemFile).canFind("CERTIFICATE-----"));
  assert(lineCount(log) == 1);
  version (Posix) {
    stat_t st;
    assert(stat(toStringz(env.pemFile), &st) == 0);
    assert((st.st_mode & 0x1FF) == 0x180);
  }

  auto second = deploy(env.cfg);
  assert(!second.changed);
  assert(second.hooks == 0);
  assert(lineCount(log) == 1, "hooks must not run again when nothing changed");
  assert(readDeployDigest(env.cfg) == digestOf(readText(env.pemFile)));
}

@("deploy runs the hooks in file name order") unittest {
  if (!requireOpenssl("deploy hook order") || !requireShell("deploy hook order"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  auto log = buildPath(env.root, "order.log");
  env.addHook("20-second.sh", appendLine(log, "second"));
  env.addHook("10-first.sh", appendLine(log, "first"));

  assert(deploy(env.cfg).hooks == 2);
  assert(readText(log).splitLines == ["first", "second"]);
}

@("deploy passes the certificate paths to the hooks") unittest {
  if (!requireOpenssl("deploy hook env") || !requireShell("deploy hook env"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  auto envFile = buildPath(env.root, "hook.env");
  env.addHook("10-env.sh", "printf '%s\\n' \"$LECERT_DOMAIN\" \"$LECERT_DOMAINS\""
      ~ " \"$LECERT_PEM\" \"$LECERT_CERT\" \"$LECERT_KEY\" \"$LECERT_CONFIG\" > \""
      ~ shellPath(envFile) ~ "\"");

  assert(deploy(env.cfg).hooks == 1);
  assert(readText(envFile).splitLines == [
      "example.com", "example.com", env.pemFile, env.certFile, env.keyFile,
      env.cfg.configFile]);
}

@("deploy reruns the hooks when the deploy digest is lost") unittest {
  if (!requireOpenssl("deploy digest recovery") || !requireShell("deploy digest recovery"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  auto log = buildPath(env.root, "hook.log");
  env.addHook("10-log.sh", appendLine(log, "run"));
  assert(deploy(env.cfg).hooks == 1);

  // 模拟进程在写入 PEM 与执行钩子之后、记录摘要之前退出。
  remove(env.cfg.deployDigestFile);
  auto recovered = deploy(env.cfg);
  assert(!recovered.changed);
  assert(recovered.hooks == 1);
  assert(lineCount(log) == 2);
}

@("deploy without hooks still records the digest") unittest {
  if (!requireOpenssl("deploy without hooks"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  assert(!exists(env.hooksDir));

  auto result = deploy(env.cfg);
  assert(result.changed);
  assert(result.hooks == 0);
  assert(readDeployDigest(env.cfg) == digestOf(readText(env.pemFile)));
  assert(!deploy(env.cfg).changed);
}

@("a failing deploy hook keeps the PEM and is retried on the next run") unittest {
  if (!requireOpenssl("deploy hook failure") || !requireShell("deploy hook failure"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  auto log = buildPath(env.root, "hook.log");
  auto hook = env.addHook("10-broken.sh", appendLine(log, "run") ~ "\nexit 3");

  bool failed;
  string message;
  try
    deploy(env.cfg);
  catch (DeployException e) {
    failed = true;
    message = e.msg;
  }
  assert(failed, "expected the failing hook to fail the deployment");
  assert(message.canFind("deploy hook failed"));
  assert(message.canFind("10-broken.sh"));
  // 新 PEM 保留（钩子可能已经分发过证书），摘要不写，便于下次重试。
  assert(exists(env.pemFile));
  assert(readDeployDigest(env.cfg) == "");

  remove(hook);
  env.addHook("10-fixed.sh", appendLine(log, "retry"));
  auto retried = deploy(env.cfg);
  assert(!retried.changed);
  assert(retried.hooks == 1);
  assert(readText(log).splitLines == ["run", "retry"]);
}

@("deploy enforces the hook timeout") unittest {
  if (!requireOpenssl("deploy hook timeout") || !requireShell("deploy hook timeout"))
    return;
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  env.addHook("10-slow.sh", "sleep 5");
  env.cfg.hookTimeout = 1;
  bool failed;
  try
    deploy(env.cfg);
  catch (DeployException e)
    failed = e.msg.canFind("timed out");
  assert(failed);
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

@("deploy still works when the certificate is inside the renewal window") unittest {
  if (!requireOpenssl("deploy due certificate") || !requireShell("deploy due certificate"))
    return;
  // 20 天有效的证书 + renew_days=30：证书仍然可用，必须允许部署。
  auto env = TestEnv(["example.com"], 20);
  scope (exit) env.cleanup();

  auto result = deploy(env.cfg);
  assert(result.changed);
}

private string appendLine(string path, string text) {
  return "printf '%s\\n' '" ~ text ~ "' >> \"" ~ shellPath(path) ~ "\"";
}

private size_t lineCount(string path) {
  if (!exists(path))
    return 0;
  size_t count;
  foreach (line; readText(path).splitLines)
    if (line.length)
      count++;
  return count;
}

private void assertThrowsDeploy(const ref Config cfg) {
  bool failed;
  try
    deploy(cfg);
  catch (DeployException)
    failed = true;
  assert(failed, "expected deploy to fail");
}

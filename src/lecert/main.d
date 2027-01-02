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

module lecert.main;

import lecert.cert : CertException, CertInfo, ensureOpenssl, inspectCertificate,
    isDueForRenewal;
import lecert.config : Config, ConfigException, loadConfig;
import lecert.deploy : DeployException, DeployResult, deploy, deployHooks;
import lecert.io : readFileIfExists;
import lecert.lego : LegoException, checkLegoVersion, ensureLegoPath, runLego;
import lecert.lock : LockException, RunLock;
import lecert.state : StatusRecord, digestOf, nowUnix, readDeployDigest, readStatus,
    writeStatus;

import std.array : join;
import std.algorithm.sorting : sort;
import std.conv : to;
import std.datetime : UTC;
import std.file : exists;
import std.getopt : GetOptException, getopt;
import std.process : environment;
import std.stdio : stderr, stdout, writeln;
import std.string : indexOf;

private immutable defaultConfig = "/etc/lecert/lecert.conf";

private enum version_ = dubVersion();

private string dubVersion() {
  enum raw = import("dub.json");
  auto key = "\"version\"";
  auto at = raw.indexOf(key);
  if (at < 0)
    return "0.0.0";
  auto base = at + key.length;
  auto rest = raw[base .. $];
  auto colon = rest.indexOf(':');
  if (colon < 0)
    return "0.0.0";
  auto quote = rest[colon + 1 .. $].indexOf('"');
  if (quote < 0)
    return "0.0.0";
  auto start = base + colon + 1 + quote + 1;
  auto end = raw.indexOf('"', start);
  return end > start ? raw[start .. end] : "0.0.0";
}

private void usage() {
  writeln("Usage: lecert [--config FILE] [--force-cert-domains] <command>");
  writeln();
  writeln("Commands:");
  writeln("  apply    Request a new certificate only when no valid one exists, then deploy it");
  writeln("  renew    Renew the certificate if due, then deploy it");
  writeln("  deploy   Merge the current key/chain and run the deploy hooks if needed");
  writeln("  status   Show certificate, deploy state and hook diagnostics");
  writeln("  doctor   Run full diagnostics including the tool versions");
  writeln("  version  Print version");
  writeln();
  writeln("Deployed PEM:  <config dir>/live/<domain>.pem");
  writeln("Deploy hooks:  <config dir>/renewal-hooks/*.sh");
  writeln("Requires:      openssl 3.0+ and lego 4.x in PATH");
  writeln("Default config: " ~ defaultConfig ~ " (or $LECERT_CONFIG)");
}

int main(string[] args) {
  string path = environment.get("LECERT_CONFIG", defaultConfig);
  bool help;
  bool showVersion;
  bool forceCertDomains;
  try {
    getopt(args,
        "config|c", &path,
        "help|h", &help,
        "version|v", &showVersion,
        "force-cert-domains", &forceCertDomains);
  } catch (GetOptException e) {
    stderr.writeln("lecert: " ~ e.msg);
    return 2;
  }

  if (showVersion || (args.length > 1 && args[1] == "version")) {
    writeln("lecert " ~ version_);
    return 0;
  }

  if (help || args.length < 2) {
    usage();
    return help ? 0 : 2;
  }

  auto command = args[1];
  if (command == "help") {
    usage();
    return 0;
  }

  try {
    auto cfg = loadConfig(path);
    return run(cfg, command, forceCertDomains);
  } catch (ConfigException e) {
    stderr.writeln("lecert: config: " ~ e.msg);
    return 2;
  } catch (CertException e) {
    stderr.writeln("lecert: openssl: " ~ e.msg);
    return 1;
  } catch (LegoException e) {
    stderr.writeln("lecert: lego: " ~ e.msg);
    return e.code == 0 ? 1 : e.code;
  } catch (DeployException e) {
    stderr.writeln("lecert: deploy: " ~ e.msg);
    return 1;
  } catch (LockException e) {
    stderr.writeln("lecert: lock: " ~ e.msg);
    return 3;
  } catch (Exception e) {
    stderr.writeln("lecert: " ~ e.msg);
    return 1;
  }
}

private int run(const Config cfg, string command, bool forceCertDomains) {
  switch (command) {
  case "status":
  case "doctor":
  case "deploy":
  case "apply":
  case "renew":
    break;
  default:
    stderr.writeln("lecert: unknown command: " ~ command);
    usage();
    return 2;
  }

  // 启动预检查：openssl 3.0+ 与 lego 4.x 都必须能从 PATH 运行。
  auto opensslVersion = ensureOpenssl(cfg);
  auto legoVersion = checkLegoVersion(cfg);

  switch (command) {
  case "status":
  case "doctor":
    return runDiagnostics(cfg, command == "doctor", opensslVersion, legoVersion);
  default:
    return runModifying(cfg, command, forceCertDomains);
  }
}

/**
 * 修改类命令：先取互斥锁，再执行并记录状态。
 *
 * 只有这些命令会更新 `last_success_unix`/`last_failure_unix`，
 * 避免手工执行 `status` 时把失败记录冲掉。
 */
private int runModifying(const Config cfg, string command, bool forceCertDomains) {
  auto lock = RunLock(cfg.lockFile);
  int code;
  try {
    code = executeModifying(cfg, command, forceCertDomains);
  } catch (Exception e) {
    recordStatus(cfg, false, e.msg);
    throw e;
  }
  recordStatus(cfg, true, "");
  return code;
}

private int executeModifying(const Config cfg, string command, bool forceCertDomains) {
  switch (command) {
  case "apply": {
    // 先预检再决定是否调用 lego：已有有效证书时绝不重复签发，避免消耗 ACME 限额。
    auto info = inspectCertificate(cfg);
    if (info.problems.length == 0) {
      writeln("valid certificate already exists (expires " ~ info.notAfter ~ ", "
          ~ info.daysLeft.to!string ~ " days left); skipping lego run");
      if (isDueForRenewal(info, cfg.renewDays))
        writeln("note: the certificate is inside the " ~ cfg.renewDays.to!string
            ~ "-day renewal window; run 'renew' to reissue it");
    } else {
      writeln("requesting a new certificate: " ~ info.problems.join("; "));
      ensureLego(cfg, false, forceCertDomains);
    }
    printDeployResult(deploy(cfg));
    return 0;
  }
  case "renew": {
    // 是否续期由 lecert 读取证书到期时间后决定：未进入窗口就不启动 lego，
    // 避免每天的定时任务空跑一次进程；证书缺失或无效时走 lego run 而不是 renew。
    auto info = inspectCertificate(cfg);
    if (info.problems.length == 0 && !isDueForRenewal(info, cfg.renewDays))
      writeln("certificate expires " ~ info.notAfter ~ " (" ~ info.daysLeft.to!string
          ~ " days left); not due for renewal within " ~ cfg.renewDays.to!string ~ " days");
    else {
      if (info.problems.length == 0)
        writeln("renewing: " ~ info.daysLeft.to!string ~ " days left, inside the "
            ~ cfg.renewDays.to!string ~ "-day renewal window");
      else
        writeln("requesting a new certificate: " ~ info.problems.join("; "));
      ensureLego(cfg, info.problems.length == 0, forceCertDomains);
    }
    printDeployResult(deploy(cfg));
    return 0;
  }
  case "deploy":
    printDeployResult(deploy(cfg));
    return 0;
  default:
    return 2;
  }
}

private void ensureLego(const Config cfg, bool renew, bool forceCertDomains) {
  ensureLegoPath(cfg);
  runLego(cfg, renew, forceCertDomains);
}

private int runDiagnostics(const Config cfg, bool deep, string opensslVersion,
    string legoVersion) {
  auto info = inspectCertificate(cfg);
  printStatus(cfg, info);

  auto problems = info.problems.dup;
  string[] warnings;
  if (info.problems.length == 0 && isDueForRenewal(info, cfg.renewDays))
    warnings ~= "certificate is due for renewal within " ~ cfg.renewDays.to!string
        ~ " days; run 'renew'";

  bool digestMatch = deployInSync(cfg);
  if (exists(cfg.pemFile)) {
    auto loaded = readDeployDigest(cfg);
    writeln("deploy digest:  " ~ (loaded.length ? loaded : "(none)"));
    writeln("deploy state:   " ~ (digestMatch ? "in sync" : "out of sync"));
    if (!digestMatch)
      problems ~= "deployed PEM digest out of sync; run 'deploy'";
  } else {
    problems ~= "deployed PEM not found: " ~ cfg.pemFile;
  }

  if (deep) {
    writeln("openssl:        " ~ opensslVersion);
    writeln("lego version:   " ~ legoVersion ~ " (ok, 4.x)");
  }

  auto rec = readStatus(cfg);
  writeln("last success:   " ~ (rec.lastSuccessUnix ? formatUnix(rec.lastSuccessUnix) : "(none)"));
  writeln("last failure:   " ~ (rec.lastFailureUnix
      ? formatUnix(rec.lastFailureUnix) ~ " " ~ rec.lastError : "(none)"));
  writeln("health:         " ~ (rec.lastResultOk ? "ok" : "failed/unknown"));

  // 只刷新观测字段，不动 last_success/last_failure。
  rec.certDaysLeft = info.daysLeft;
  rec.certValid = info.valid;
  rec.notAfter = info.notAfter;
  rec.sans = info.sans;
  rec.deployDigestMatch = digestMatch;
  saveStatus(cfg, rec);

  foreach (warningText; warnings)
    writeln("warning:        " ~ warningText);
  if (problems.length) {
    stderr.writeln("lecert: " ~ (deep ? "doctor" : "status") ~ ": " ~ problems.join("; "));
    return 1;
  }
  return 0;
}

/// 记录一次修改类命令的结果，并刷新观测字段。
private void recordStatus(const Config cfg, bool ok, string error) {
  auto rec = readStatus(cfg);
  try {
    auto info = inspectCertificate(cfg);
    rec.certDaysLeft = info.daysLeft;
    rec.certValid = info.valid;
    rec.notAfter = info.notAfter;
    rec.sans = info.sans;
  } catch (Exception) {
    // 证书暂时不可读时保留上一次的观测值。
  }
  rec.deployDigestMatch = deployInSync(cfg);
  rec.lastResultOk = ok;
  rec.lastResultUnix = nowUnix();
  if (ok) {
    rec.lastSuccessUnix = rec.lastResultUnix;
  } else {
    rec.lastFailureUnix = rec.lastResultUnix;
    if (error.length)
      rec.lastError = error;
  }
  saveStatus(cfg, rec);
}

private void saveStatus(const Config cfg, const ref StatusRecord rec) {
  try
    writeStatus(cfg, rec);
  catch (Exception e)
    stderr.writeln("lecert: cannot write status file: " ~ e.msg);
}

/// 已部署的 PEM 是否与最近一次成功执行钩子时的摘要一致。
private bool deployInSync(const Config cfg) {
  return exists(cfg.pemFile)
      && readDeployDigest(cfg) == digestOf(readFileIfExists(cfg.pemFile));
}

private void printStatus(const Config cfg, const ref CertInfo info) {
  auto hooks = deployHooks(cfg);
  writeln("config:         " ~ cfg.configFile);
  writeln("instance:       " ~ cfg.instance);
  writeln("domain:         " ~ cfg.primaryDomain);
  if (cfg.wildcard)
    writeln("wildcard:       " ~ cfg.wildcardDomain);
  writeln("provider:       " ~ cfg.provider);
  writeln("acme server:    " ~ (cfg.legoServer.length
      ? cfg.legoServer : "Let's Encrypt (lego default)"));
  if (cfg.dnsEnv.length) {
    auto names = cfg.dnsEnv.keys;
    names.sort;
    writeln("dns env:        " ~ names.join(", "));
  } else
    writeln("dns env:        (none, lego inherits the environment)");
  writeln("lego path:      " ~ cfg.legoPath);
  writeln("certificate:    " ~ cfg.certFile ~ (exists(cfg.certFile) ? " (present)" : " (missing)"));
  writeln("private key:    " ~ cfg.keyFile ~ (exists(cfg.keyFile) ? " (present)" : " (missing)"));
  writeln("deployed PEM:   " ~ cfg.pemFile ~ (exists(cfg.pemFile) ? " (present)" : " (missing)"));
  writeln("deploy hooks:   " ~ cfg.hooksDir
      ~ (hooks.length ? " (" ~ hooks.length.to!string ~ " scripts)" : " (none)"));
  writeln("renew days:     " ~ cfg.renewDays.to!string);
  writeln("key pair:       " ~ (info.keyPairMatch ? "match" : "MISMATCH/unknown"));
  writeln("not before:     " ~ (info.notBefore.length ? info.notBefore : "(unknown)"));
  writeln("not after:      " ~ (info.notAfter.length ? info.notAfter : "(unknown)"));
  writeln("days left:      " ~ info.daysLeft.to!string
      ~ (info.expired ? " (expired)" : ""));
  writeln("SAN:            " ~ (info.sans.length ? info.sans.join(", ") : "(none)"));
}

private string formatUnix(long unixTime) {
  import std.datetime.systime : SysTime;
  return SysTime.fromUnixTime(unixTime, UTC()).toISOExtString;
}

private void printDeployResult(DeployResult result) {
  auto hookCount = result.hooks.to!string
      ~ (result.hooks == 1 ? " deploy hook" : " deploy hooks");
  if (result.hooks && !result.changed)
    writeln("PEM unchanged; ran " ~ hookCount
        ~ " to match the currently deployed certificate");
  else if (result.hooks)
    writeln("deployed certificate; ran " ~ hookCount);
  else if (result.changed)
    writeln("deployed certificate; no deploy hooks configured");
  else
    writeln("no certificate change; deploy hooks already in sync");
}

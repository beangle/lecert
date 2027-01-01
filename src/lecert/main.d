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

import lecert.config : Config, ConfigException, loadConfig;
import lecert.deploy : DeployException, DeployResult, deploy;
import lecert.lego : LegoException, runLego;

import std.conv : to;
import std.file : exists;
import std.getopt : GetOptException, getopt;
import std.process : environment;
import std.stdio : stderr, stdout, writeln;

private immutable version_ = "0.1.0";
private immutable defaultConfig = "/etc/lecert/lecert.conf";

private void usage() {
  writeln("Usage: lecert [--config FILE] <command>");
  writeln();
  writeln("Commands:");
  writeln("  apply    Request a new certificate with lego, then deploy it");
  writeln("  renew    Renew the certificate if due, then deploy it");
  writeln("  deploy   Merge the current key/chain and reload HAProxy");
  writeln("  status   Show the resolved configuration and certificate files");
  writeln();
  writeln("Default config: " ~ defaultConfig ~ " (or $LECERT_CONFIG)");
}

private void printDeploy(string command, string path) {
  if (command == "apply")
    writeln("certificate requested; deploying from " ~ path);
  else
    writeln("certificate checked; deploying from " ~ path);
}

version (unittest) {
int main() { return 0; }
} else {
int main(string[] args) {
  string path = environment.get("LECERT_CONFIG", defaultConfig);
  bool help;
  try {
    getopt(args, "config|c", &path, "help|h", &help);
  } catch (GetOptException e) {
    stderr.writeln("lecert: " ~ e.msg);
    return 2;
  }

  if (help || args.length < 2 || args[1] == "help") {
    usage();
    return args.length < 2 && !help ? 2 : 0;
  }

  auto command = args[1];
  if (command == "version" || command == "--version" || command == "-v") {
    writeln("lecert " ~ version_);
    return 0;
  }

  try {
    auto cfg = loadConfig(path);
    switch (command) {
    case "status":
      printStatus(cfg);
      return 0;
    case "deploy":
      printDeployResult("deploy", deploy(cfg));
      return 0;
    case "apply":
      ensureLego(cfg, false);
      printDeploy("apply", cfg.certFile);
      printDeployResult("apply", deploy(cfg));
      return 0;
    case "renew":
      ensureLego(cfg, true);
      printDeploy("renew", cfg.certFile);
      printDeployResult("renew", deploy(cfg));
      return 0;
    default:
      stderr.writeln("lecert: unknown command: " ~ command);
      usage();
      return 2;
    }
  } catch (ConfigException e) {
    stderr.writeln("lecert: config: " ~ e.msg);
    return 2;
  } catch (LegoException e) {
    stderr.writeln("lecert: lego: " ~ e.msg);
    return e.code == 0 ? 1 : e.code;
  } catch (DeployException e) {
    stderr.writeln("lecert: deploy: " ~ e.msg);
    return 1;
  } catch (Exception e) {
    stderr.writeln("lecert: " ~ e.msg);
    return 1;
  }
}

}

private void ensureLego(const Config cfg, bool renew) {
  auto code = runLego(cfg, renew);
  if (code != 0)
    throw new LegoException("lego exited with code " ~ code.to!string, code);
}

private void printStatus(const Config cfg) {
  writeln("config:         " ~ cfg.configFile);
  writeln("domain:         " ~ cfg.primaryDomain);
  if (cfg.wildcard)
    writeln("wildcard:       " ~ cfg.wildcardDomain);
  writeln("provider:       " ~ cfg.provider);
  writeln("lego path:      " ~ cfg.legoPath);
  writeln("certificate:    " ~ cfg.certFile ~ (exists(cfg.certFile) ? " (present)" : " (missing)"));
  writeln("private key:    " ~ cfg.keyFile ~ (exists(cfg.keyFile) ? " (present)" : " (missing)"));
  writeln("haproxy PEM:    " ~ cfg.haproxyCert ~ (exists(cfg.haproxyCert) ? " (present)" : " (missing)"));
  writeln("haproxy config: " ~ cfg.haproxyConfig);
  writeln("renew days:     " ~ cfg.renewDays.to!string);
}

private void printDeployResult(string command, DeployResult result) {
  if (!result.changed)
    writeln("no certificate change; HAProxy not reloaded");
  else if (result.reloaded)
    writeln("deployed certificate; HAProxy reloaded");
  else
    writeln("deployed certificate");
}

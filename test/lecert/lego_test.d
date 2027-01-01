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
import lecert.lego : buildLegoArgs;

@("buildLegoArgs requests a certificate with all SANs") unittest {
  Config cfg;
  cfg.lego = "/usr/local/bin/lego";
  cfg.legoPath = "/etc/lecert/lego";
  cfg.email = "admin@example.com";
  cfg.provider = "alidns";
  cfg.domain = "example.com";
  cfg.wildcard = true;

  auto args = buildLegoArgs(cfg, false);
  assert(args == [
      "/usr/local/bin/lego", "--path", "/etc/lecert/lego",
      "--email", "admin@example.com", "--dns", "alidns", "--accept-tos",
      "-d", "example.com", "-d", "*.example.com", "run"]);
}

@("buildLegoArgs keeps domains and DNS challenge for renewal") unittest {
  Config cfg;
  cfg.lego = "/usr/local/bin/lego";
  cfg.legoPath = "/etc/lecert/lego";
  cfg.email = "admin@example.com";
  cfg.provider = "alidns";
  cfg.domain = "example.com";
  cfg.wildcard = true;
  cfg.renewDays = 21;

  auto args = buildLegoArgs(cfg, true);
  assert(args == [
      "/usr/local/bin/lego", "--path", "/etc/lecert/lego",
      "--email", "admin@example.com", "--dns", "alidns", "--accept-tos",
      "-d", "example.com", "-d", "*.example.com", "renew", "--days", "21"]);
}

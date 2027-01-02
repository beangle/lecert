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

module test.lecert.io_test;

import lecert.io : ensureFileMode, readFileIfExists, secureWrite;
import test.lecert.testutil : TestEnv;

import std.algorithm : canFind;
import std.file : SpanMode, dirEntries, exists, mkdirRecurse, readText, write;
import std.path : buildPath, dirName;

version (Posix) {
  import core.sys.posix.sys.stat : stat, stat_t;
  import core.sys.posix.unistd : symlink;
  import std.string : toStringz;
}

@("secureWrite replaces the target and leaves no temporary files") unittest {
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();

  auto target = buildPath(env.root, "certs", "site.pem");
  secureWrite(target, "secret", -1, -1, 0x180);
  assert(readText(target) == "secret");
  secureWrite(target, "updated", -1, -1, 0x180);
  assert(readText(target) == "updated");

  version (Posix) {
    stat_t st;
    assert(stat(toStringz(target), &st) == 0);
    assert((st.st_mode & 0x1FF) == 0x180);
  }

  ensureFileMode(target, -1, -1, 0x180);
  assert(readText(target) == "updated");
  foreach (entry; dirEntries(buildPath(env.root, "certs"), SpanMode.shallow))
    assert(!entry.name.canFind(".lecert-tmp-"), "leftover temp file: " ~ entry.name);
}

@("readFileIfExists returns an empty string for a missing file") unittest {
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();
  assert(readFileIfExists(buildPath(env.root, "nope")) == "");
}

@("secureWrite never follows a symlink at the target path") unittest {
  version (Posix) {
    auto env = TestEnv(["example.com"]);
    scope (exit) env.cleanup();

    auto victim = buildPath(env.root, "victim");
    auto target = buildPath(env.root, "certs", "site.pem");
    mkdirRecurse(dirName(target));
    write(victim, "original");
    assert(symlink(toStringz(victim), toStringz(target)) == 0);
    secureWrite(target, "replacement", -1, -1, 0x180);
    assert(readText(target) == "replacement");
    assert(readText(victim) == "original");
  }
}

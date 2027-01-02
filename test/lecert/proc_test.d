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

module test.lecert.proc_test;

import lecert.proc : runCommand;
import test.lecert.testutil : findShell, requireShell;

import core.time : seconds;
import std.algorithm : canFind;
import std.conv : to;
import std.file : SpanMode, dirEntries, tempDir;

/**
 * 这里刻意区分平台：
 *
 * - 退出码在所有平台都验证；
 * - “捕获输出”的断言只在 POSIX 上做。原因是通过 CreateProcess 继承 stdout
 *   句柄在部分 Windows 环境（包括本项目的开发机与容器）并不可靠：连 Phobos
 *   自带的 `execute()` 都会返回空输出。生产运行在 Linux，这不影响产品行为，
 *   但本地无法验证 Windows 上的输出捕获。
 */
version (Windows) {
  private string[] okArgs() {
    return ["cmd.exe", "/c", "exit 0"];
  }
  private string[] failArgs(int code) {
    return ["cmd.exe", "/c", "exit " ~ code.to!string];
  }
} else {
  private string[] okArgs() {
    return ["/bin/echo", "hello"];
  }
  private string[] failArgs(int code) {
    return ["/bin/sh", "-c", "exit " ~ code.to!string];
  }
}

@("runCommand reports the exit status and captures output") unittest {
  auto ok = runCommand(okArgs(), 20.seconds);
  assert(!ok.timedOut);
  assert(ok.status == 0, "status=" ~ ok.status.to!string);
  version (Posix) {
    assert(ok.output.canFind("hello"), "output=[" ~ ok.output ~ "]");
  }

  auto failed = runCommand(failArgs(3), 20.seconds);
  assert(!failed.timedOut);
  assert(failed.status == 3, "status=" ~ failed.status.to!string);
}

@("runCommand kills a command that exceeds its timeout") unittest {
  if (!requireShell("runCommand timeout"))
    return;
  auto started = nowSeconds();
  auto result = runCommand([findShell(), "-c", "sleep 10"], 1.seconds);
  assert(result.timedOut);
  assert(nowSeconds() - started < 8, "timeout was not enforced");
}

@("runCommand leaves no captured output files behind") unittest {
  auto before = countCommandLogs();
  runCommand(okArgs(), 20.seconds);
  assert(countCommandLogs() == before);
}

private long nowSeconds() {
  import std.datetime : Clock, UTC;
  return Clock.currTime(UTC()).toUnixTime();
}

private size_t countCommandLogs() {
  size_t count;
  foreach (entry; dirEntries(tempDir, "lecert-cmd-*", SpanMode.shallow))
    count++;
  return count;
}

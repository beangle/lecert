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

module lecert.proc;

import core.time : Duration, msecs;
import std.conv : to;
import std.datetime.stopwatch : AutoStart, StopWatch;
import std.file : exists, readText, remove, tempDir;
import std.path : buildPath;
import std.process : Config, Pid, ProcessException, kill, spawnProcess, tryWait, wait;
import std.stdio : File, stdin;
import std.string : toStringz;
import std.uuid : randomUUID;

import core.thread : Thread;

version (Posix) {
  import core.sys.posix.grp : getgrnam, group;
  import core.sys.posix.pwd : getpwnam, passwd;
  import core.sys.posix.signal : SIGKILL;
  import core.sys.posix.unistd : geteuid;
}

/// 子进程执行结果。timedOut 为 true 时进程已被强制终止。
struct CommandResult {
  int status;
  string output;
  bool timedOut;
}

/// 子进程执行错误（无法启动）。
class ProcessRunnerException : Exception {
  this(string message) {
    super(message);
  }
}

private enum size_t maxCapturedOutput = 64 * 1024;

/**
 * 运行外部命令，带强制超时。
 *
 * `capture` 为 true 时把 stdout/stderr 重定向到临时文件后读回，避免管道
 * 缓冲区写满导致的死锁，也不依赖额外的读取线程；为 false 时继承父进程
 * 标准流，便于 lego 实时输出日志。
 *
 * 超时只强制终止直接子进程：`/bin/sh -c` 派生的孙进程可能继续运行，
 * 因此超时命令应尽量简短（systemctl/haproxy 均为短命令）。
 */
CommandResult runCommand(const string[] args, Duration timeout, bool capture = true) {
  if (args.length == 0)
    throw new ProcessRunnerException("empty command");

  string logPath;
  Pid pid;
  try {
    if (capture) {
      logPath = buildPath(tempDir, "lecert-cmd-" ~ randomUUID().toString() ~ ".log");
      auto logFile = File(logPath, "w+");
      try {
        pid = spawnProcess(args, stdin, logFile, logFile, null,
            Config.retainStdout | Config.retainStderr);
      } finally {
        logFile.close();
      }
    } else {
      pid = spawnProcess(args);
    }
  } catch (ProcessException e) {
    removeLog(logPath);
    throw new ProcessRunnerException("cannot execute " ~ args[0] ~ ": " ~ e.msg);
  }

  auto sw = StopWatch(AutoStart.yes);
  int status;
  bool timedOut;
  while (true) {
    auto r = tryWait(pid);
    if (r.terminated) {
      status = r.status;
      break;
    }
    if (sw.peek >= timeout) {
      version (Posix) {
        try
          kill(pid, SIGKILL);
        catch (ProcessException)
        {}
      } else {
        try
          kill(pid);
        catch (ProcessException)
        {}
      }
      wait(pid);
      timedOut = true;
      break;
    }
    Thread.sleep(10.msecs);
  }

  string output;
  if (logPath.length) {
    try
      output = readText(logPath);
    catch (Exception)
      output = "";
    removeLog(logPath);
    if (output.length > maxCapturedOutput)
      output = output[0 .. maxCapturedOutput] ~ "\n... (output truncated)";
  }
  return CommandResult(status, output, timedOut);
}

/// 通过配置的 shell 执行字符串命令（`reload_command` / `health_command`）。
CommandResult runShell(string shell, string command, Duration timeout) {
  return runCommand([shell, "-c", command], timeout);
}

private void removeLog(string path) {
  if (path.length == 0)
    return;
  try {
    if (exists(path))
      remove(path);
  } catch (Exception) {
    // 清理临时输出文件失败无需影响调用方。
  }
}

/// 将用户名解析为 uid；仅 root 可切换属主。
int lookupUid(string name, string label) {
  if (name.length == 0)
    return -1;
  version (Posix) {
    auto pw = getpwnam(toStringz(name));
    if (pw is null)
      throw new ProcessRunnerException(label ~ " not found: " ~ name);
    return pw.pw_uid;
  } else {
    throw new ProcessRunnerException(label ~ " is only supported on POSIX: " ~ name);
  }
}

/// 将组名解析为 gid；仅 root 可切换属组。
int lookupGid(string name, string label) {
  if (name.length == 0)
    return -1;
  version (Posix) {
    auto gr = getgrnam(toStringz(name));
    if (gr is null)
      throw new ProcessRunnerException(label ~ " not found: " ~ name);
    return gr.gr_gid;
  } else {
    throw new ProcessRunnerException(label ~ " is only supported on POSIX: " ~ name);
  }
}

/// 当前进程是否为 root。
bool isRoot() {
  version (Posix)
    return geteuid() == 0;
  else
    return false;
}

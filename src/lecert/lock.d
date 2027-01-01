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

module lecert.lock;

import std.conv : to;
import std.file : mkdirRecurse;
import std.path : dirName;
import std.string : toStringz;

version (Linux) {
  import core.stdc.errno : EAGAIN, EWOULDBLOCK, errno;
  import core.sys.linux.sys.file : LOCK_EX, LOCK_NB, LOCK_UN, flock;
  import core.sys.posix.fcntl : O_CLOEXEC, O_CREAT, O_RDWR, open;
  import core.sys.posix.unistd : close;
}

version (Windows) {
  import core.sys.windows.winbase : CloseHandle, CreateFileW, GetLastError,
      INVALID_HANDLE_VALUE, OPEN_ALWAYS;
  import core.sys.windows.winnt : FILE_ATTRIBUTE_NORMAL, GENERIC_READ, GENERIC_WRITE;
  import std.utf : toUTF16z;
}

/// 获取串行执行锁失败（已有实例正在运行或平台不支持）。
class LockException : Exception {
  this(string message) {
    super(message);
  }
}

/**
 * 修改类命令的互斥锁。非阻塞获取，冲突时立即退出；
 * 进程退出（含被强杀）后由内核自动释放。
 *
 * Linux 使用 flock；Windows（仅开发机）使用“独占共享模式打开文件”，
 * 第二次打开会得到共享冲突错误，语义等价。
 */
struct RunLock {
  version (Linux) {
    private int fd = -1;
  }
  version (Windows) {
    private void* handle;
  }

  @disable this(this);

  this(string lockPath) {
    mkdirRecurse(dirName(lockPath));
    version (Linux) {
      fd = open(toStringz(lockPath), O_CREAT | O_RDWR | O_CLOEXEC, 0x180);
      if (fd < 0)
        throw new LockException("cannot open lock file: " ~ lockPath);
      if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        auto e = errno;
        close(fd);
        fd = -1;
        if (e == EWOULDBLOCK || e == EAGAIN)
          throw new LockException("another lecert instance holds the lock: " ~ lockPath);
        throw new LockException("cannot lock " ~ lockPath ~ " (errno " ~ e.to!string ~ ")");
      }
    } else version (Windows) {
      handle = CreateFileW(lockPath.toUTF16z, GENERIC_READ | GENERIC_WRITE, 0, null,
          OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, null);
      if (handle == INVALID_HANDLE_VALUE) {
        handle = null;
        // ERROR_SHARING_VIOLATION(32)：另一个进程以独占方式打开了该文件。
        if (GetLastError() == 32)
          throw new LockException("another lecert instance holds the lock: " ~ lockPath);
        throw new LockException("cannot open lock file: " ~ lockPath);
      }
    } else {
      throw new LockException("execution lock is not supported on this platform; "
          ~ "run lecert on Linux or Windows");
    }
  }

  ~this() {
    version (Linux) {
      if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
        fd = -1;
      }
    } else version (Windows) {
      if (handle !is null) {
        CloseHandle(handle);
        handle = null;
      }
    }
  }
}

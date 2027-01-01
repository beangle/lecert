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

module lecert.io;

import std.conv : to;
import std.file : exists, isFile, mkdirRecurse, readText, remove, rename;
import std.path : dirName;
import std.string : toStringz;
import std.uuid : randomUUID;

import lecert.proc : isRoot;

version (Posix) {
  import core.stdc.errno : EINTR, errno;
  import core.sys.posix.fcntl : O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL,
      O_NOFOLLOW, O_RDONLY, O_WRONLY, open;
  import core.sys.posix.sys.stat : S_ISDIR, S_ISREG, S_IWGRP, S_IWOTH,
      fchmod, lstat, mode_t, stat_t;
  import core.sys.posix.unistd : close, fsync, fchown, write;
}

version (Windows) {
  import core.sys.windows.winbase : CloseHandle, CreateFileW, FlushFileBuffers,
      INVALID_HANDLE_VALUE, WriteFile, CREATE_NEW;
  import core.sys.windows.winnt : FILE_ATTRIBUTE_NORMAL, GENERIC_WRITE;
  import std.utf : toUTF16z;
}

/// 原子写失败。
class IoException : Exception {
  this(string message) {
    super(message);
  }
}

/**
 * 安全原子写：在目标目录内以唯一名称、`O_CREAT|O_EXCL|O_NOFOLLOW` 直接按目标
 * 权限创建临时文件，写完后 fsync、rename 并同步父目录。进程在任意时刻被
 * SIGKILL 都不会留下权限过宽的私钥或覆盖并发写入的同名临时文件。
 *
 * Windows 分支只用于开发机（生产目标是 Linux）：无法表达 POSIX 的属主与权限，
 * 仅保证唯一临时文件、刷盘与原子替换。
 */
void secureWrite(string path, string content, int uid = -1, int gid = -1, int mode = 0x180) {
  auto dir = dirName(path);
  mkdirRecurse(dir);
  checkParentDirectory(dir);

  auto temp = path ~ ".lecert-tmp-" ~ randomUUID().toString();
  scope (exit) removeQuietly(temp);

  version (Posix) {
    auto fd = open(toStringz(temp), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        cast(mode_t) mode);
    if (fd < 0)
      throw new IoException("cannot create temporary file " ~ temp
          ~ " (errno " ~ errno.to!string ~ ")");
    try {
      if (uid >= 0 || gid >= 0)
        if (fchown(fd, uid, gid) != 0)
          throw new IoException("cannot chown " ~ temp ~ " (errno " ~ errno.to!string ~ ")");
      if (fchmod(fd, cast(mode_t) mode) != 0)
        throw new IoException("cannot fchmod " ~ temp ~ " (errno " ~ errno.to!string ~ ")");
      writeAll(fd, content);
      if (fsync(fd) != 0)
        throw new IoException("cannot fsync " ~ temp ~ " (errno " ~ errno.to!string ~ ")");
    } finally {
      close(fd);
    }
  } else version (Windows) {
    auto handle = CreateFileW(temp.toUTF16z, GENERIC_WRITE, 0, null, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, null);
    if (handle == INVALID_HANDLE_VALUE)
      throw new IoException("cannot create temporary file " ~ temp);
    try {
      writeHandle(handle, content);
      if (!FlushFileBuffers(handle))
        throw new IoException("cannot flush " ~ temp);
    } finally {
      CloseHandle(handle);
    }
  } else {
    throw new IoException("secureWrite is not supported on this platform");
  }

  try {
    rename(temp, path);
  } catch (Exception e) {
    throw new IoException("cannot rename " ~ temp ~ " to " ~ path ~ ": " ~ e.msg);
  }
  syncDir(dir);
}

/// 修正已存在文件的属主与权限，拒绝跟随符号链接。
void ensureFileMode(string path, int uid = -1, int gid = -1, int mode = 0x180) {
  version (Posix) {
    stat_t st;
    if (lstat(toStringz(path), &st) != 0)
      throw new IoException("cannot lstat " ~ path);
    if (!S_ISREG(st.st_mode))
      throw new IoException("not a regular file: " ~ path);
    auto fd = open(toStringz(path), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
      throw new IoException("cannot open " ~ path);
    scope (exit) close(fd);
    if (uid >= 0 || gid >= 0) {
      if (fchown(fd, uid, gid) != 0)
        throw new IoException("cannot chown " ~ path);
    }
    if (fchmod(fd, cast(mode_t) mode) != 0)
      throw new IoException("cannot fchmod " ~ path);
    syncDir(dirName(path));
  } else version (Windows) {
    // Windows 上没有 POSIX 权限位，只确认目标仍是普通文件。
    if (!exists(path) || !isFile(path))
      throw new IoException("not a regular file: " ~ path);
  } else {
    throw new IoException("ensureFileMode is not supported on this platform");
  }
}

/// 读取文件；不存在时返回空串。
string readFileIfExists(string path) {
  return exists(path) ? readText(path) : "";
}

/// 删除文件，忽略失败（用于清理临时文件，避免掩盖原始错误）。
private void removeQuietly(string path) {
  try {
    if (exists(path))
      remove(path);
  } catch (Exception) {
  }
}

private void checkParentDirectory(string dir) {
  version (Posix) {
    stat_t st;
    if (lstat(toStringz(dir), &st) != 0 || !S_ISDIR(st.st_mode))
      throw new IoException("certificate directory is not a real directory: " ~ dir);
    if (isRoot() && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
      throw new IoException("certificate directory must not be group/world writable: " ~ dir);
  }
}

private void syncDir(string dir) {
  version (Posix) {
    auto fd = open(toStringz(dir), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
      throw new IoException("cannot open directory for fsync: " ~ dir);
    scope (exit) close(fd);
    if (fsync(fd) != 0)
      throw new IoException("cannot fsync directory: " ~ dir);
  }
}

version (Posix) {
  private void writeAll(int fd, const(char)[] data) {
    size_t offset;
    while (offset < data.length) {
      auto n = write(fd, data.ptr + offset, data.length - offset);
      if (n < 0) {
        if (errno == EINTR)
          continue;
        throw new IoException("write failed (errno " ~ errno.to!string ~ ")");
      }
      if (n == 0)
        throw new IoException("short write");
      offset += n;
    }
  }
}

version (Windows) {
  private void writeHandle(void* handle, const(char)[] data) {
    size_t offset;
    while (offset < data.length) {
      uint written;
      auto remaining = data.length - offset;
      auto chunk = cast(uint) (remaining > 1 << 20 ? 1 << 20 : remaining);
      if (!WriteFile(handle, data.ptr + offset, chunk, &written, null) || written == 0)
        throw new IoException("write failed");
      offset += written;
    }
  }
}

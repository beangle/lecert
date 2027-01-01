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

module lecert.lego;

import lecert.config : Config;

import std.conv : to;
import std.file : exists, mkdirRecurse;
import std.process : ProcessException, spawnProcess, wait;

/// lego 执行失败：保留 lego 的退出码，便于 systemd 和调用方判断。
class LegoException : Exception {
  int code;

  this(string message, int code = 1) {
    super(message);
    this.code = code;
  }
}

/**
 * 调用 lego。
 *
 * 证书和账户状态都保存在 `--path` 下。lego 的 `renew` 仍然需要域名和
 * challenge 参数来定位已有证书并完成 DNS-01，因此两类命令共用同一套基础参数。
 */
int runLego(const Config cfg, bool renew) {
  if (!exists(cfg.legoPath))
    mkdirRecurse(cfg.legoPath);

  auto args = buildLegoArgs(cfg, renew);

  try {
    auto pid = spawnProcess(args);
    return wait(pid);
  } catch (ProcessException e) {
    throw new LegoException("cannot execute lego: " ~ e.msg);
  }
}

/// 构造 lego 命令行；独立成函数以便测试续期参数不会漏掉域名和 challenge。
string[] buildLegoArgs(const Config cfg, bool renew) {
  string[] args = [cfg.lego, "--path", cfg.legoPath,
      "--email", cfg.email, "--dns", cfg.provider, "--accept-tos"];
  args ~= ["-d", cfg.primaryDomain];
  if (cfg.wildcard)
    args ~= ["-d", cfg.wildcardDomain];
  if (renew)
    args ~= ["renew", "--days", cfg.renewDays.to!string];
  else
    args ~= "run";
  return args;
}

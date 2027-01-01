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

module test.lecert.lock_test;

import lecert.lock : LockException, RunLock;
import test.lecert.testutil : TestEnv;

@("RunLock rejects concurrent holders and releases on scope exit") unittest {
  auto env = TestEnv(["example.com"]);
  scope (exit) env.cleanup();

  bool conflict;
  {
    auto first = RunLock(env.lockFile);
    try {
      auto second = RunLock(env.lockFile);
    } catch (LockException)
      conflict = true;
  }
  assert(conflict);

  // 作用域退出后锁已释放，可以重新获取。
  {
    auto third = RunLock(env.lockFile);
  }
}

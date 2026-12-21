// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "AuthServices.hpp"

namespace hb {
// Вызывается на TPL_APPLICATION после подключения консоли. Смена роли
// заново проходит BeforeInput. Ни отмена, ни сброс не разрешают запуск ОС.
enum class Outcome { User, Admin, Reset, Error };

inline Outcome SignIn(AuthServices& services)
{
  auto& io = services.console;
  io.active = AuthRole::User;
  io.feedback = AuthStatus::Success;
  for (;;) {
    io.next = Navigation::None;
    io.login = true;
    const auto status = services.core.Login(io.active);
    io.login = false;
    if (status == AuthStatus::Success)
      return io.active == AuthRole::User ? Outcome::User : Outcome::Admin;
    io.feedback = status;
    if (io.next == Navigation::Reset) {
      io.next = Navigation::None;
      io.feedback = services.core.ResetInteractive();
      if (io.feedback == AuthStatus::Success) return Outcome::Reset;
    } else if (io.next == Navigation::Switch || status == AuthStatus::UserLockedOut) {
      io.active = io.active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
    }
    if (io.feedback == AuthStatus::StorageCorrupt || io.feedback == AuthStatus::ClockFailure ||
        (io.feedback == AuthStatus::AccessDenied && io.next == Navigation::None))
      return Outcome::Error;
  }
}
} // namespace hb

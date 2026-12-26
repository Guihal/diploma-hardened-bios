// SPDX-License-Identifier: BSD-2-Clause-Patent
/** @file
  BDS-конвейер M3: предзагрузочный вход одним скрытым вводом за цикл.

  Правило владельца аутентификации: неверный пароль, нарушение длины и
  таймаут ввода не завершают вход, а повторяют приглашение; задержку и
  блокировку на следующей попытке применяет M4 по сохранённому счётчику.
  Окончательный отказ (блокировка, роль не задана, хранилище/консоль/часы)
  возвращается вызывающему, который запрещает загрузку ОС.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "AuthInternal.hpp"

extern "C" {
#include <Library/DebugLib.h>
}

namespace hb {

BootLoginDecision DecideBootLogin(AuthStatus status)
{
  switch (status) {
    case AuthStatus::Success:
      return BootLoginDecision::Allowed;
    case AuthStatus::InvalidSecret:
    case AuthStatus::LengthViolation:
    case AuthStatus::IdleTimeout:
      // Приглашение повторяется; M4 применит задержку или блокировку.
      return BootLoginDecision::Retry;
    case AuthStatus::UserLockedOut:
    case AuthStatus::NotProvisioned:
    case AuthStatus::TpmUnavailable:
    case AuthStatus::TpmAnchorMismatch:
    case AuthStatus::TpmBankMismatch:
    case AuthStatus::TpmEventLogIncomplete:
    case AuthStatus::JournalCorrupt:
    case AuthStatus::StorageCorrupt:
    case AuthStatus::ClockFailure:
    case AuthStatus::AccessDenied:
      return BootLoginDecision::Refused;
  }
  // Неизвестный статус не разрешает загрузку.
  return BootLoginDecision::Refused;
}

const char* BootLoginStatusCode(AuthStatus status)
{
  const char* code = AuthStatusCode(status);
  // У отказа консоли или часов нет собственного кода каталога: проверка
  // входа не выполнена, поэтому код тот же, что у нечитаемого верификатора.
  return code != nullptr ? code : "HB-AUTH-03";
}

AuthStatus AuthCore::BootLogin() noexcept
{
  io_.BeginLogin();
  for (;;) {
    const AuthRole role = io_.LoginRole(AuthRole::User);
    const AuthStatus status = Login(role);
    if (status == AuthStatus::Success) {
      DEBUG((DEBUG_INFO, "M3-BOOT-OK role=%a\n", AuthRoleName(role)));
      return status;
    }
    // Tab во время приглашения или задержки: роль сменилась, это не отказ.
    // Следующая попытка заново проходит BeforeInput уже для новой роли.
    if (io_.LoginRole(role) != role) {
      io_.SetFeedback(AuthStatus::Success);
      continue;
    }
    // Блокировка пользователя не останавливает вход: администратор сохраняет
    // возможность входа со своей задержкой (docs/architecture.md #lockout).
    if (status == AuthStatus::UserLockedOut && role == AuthRole::User) {
      io_.SwitchLoginRole();
      io_.SetFeedback(status);
      continue;
    }
    if (DecideBootLogin(status) != BootLoginDecision::Retry) {
      return status;
    }
    DEBUG((DEBUG_INFO, "M3-BOOT-RETRY status=%a\n", AuthStatusName(status)));
    io_.SetFeedback(status);
  }
}

} // namespace hb

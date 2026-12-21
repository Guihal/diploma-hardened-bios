/** @file
  Чистое ядро M4 LockoutEnforcer: автомат задержек и блокировки ролей.

  Формула (2.1) главы 2: задержка равна 0 при n < 5, иначе
  min(30 · 2^(n−5), 3600) секунд. Пользователь блокируется на 12-й неудаче
  до разблокировки администратором; администратор жёстко не блокируется
  (действует потолок задержки 3600 с).

  Счётчик роли хранится в TPM NV через M10, время даёт монотонный таймер.
  Это ядро не обращается ни к TPM, ни к таймеру: оно только вычисляет
  решение, поэтому проверяется host-тестами.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstdint>

namespace hb {

/// Роль, к которой относится счётчик. Значение входит в формат хранилища.
enum class AuthRole : std::uint8_t {
  Undefined = 0,
  User = 1,
  SecurityAdmin = 2,
  ReleaseSecret = 3,
};

const char* AuthRoleName(AuthRole role);
bool AuthRoleHasPassword(AuthRole role);

/// Решение перед запросом пароля.
enum class LockoutAction : std::uint8_t {
  Allow = 0,
  Delay = 1,
  BlockUser = 2,
};

struct LockoutDecision {
  LockoutAction action;
  std::uint32_t delaySeconds;
  std::uint32_t failCount;
};

inline constexpr std::uint32_t kLockoutBaseDelaySeconds = 30;
inline constexpr std::uint32_t kLockoutDelayCapSeconds = 3600;
inline constexpr std::uint32_t kLockoutUserBlockCount = 12;

/// Число неудач, при котором начинается задержка (первая задержка 30 с).
inline constexpr std::uint32_t kLockoutFirstDelayCount = 5;

/// Задержка по формуле (2.1) без учёта роли и блокировки.
constexpr std::uint32_t LockoutDelaySeconds(std::uint32_t failures)
{
  if (failures < kLockoutFirstDelayCount) {
    return 0;
  }
  std::uint32_t delay = kLockoutBaseDelaySeconds;
  for (std::uint32_t n = kLockoutFirstDelayCount; n < failures; ++n) {
    if (delay >= kLockoutDelayCapSeconds) {
      return kLockoutDelayCapSeconds;
    }
    delay *= 2;
  }
  return delay > kLockoutDelayCapSeconds ? kLockoutDelayCapSeconds : delay;
}

/// Решение BeforeInput(role, n).
LockoutDecision LockoutBeforeInput(AuthRole role, std::uint32_t failures);

/// Значение, которое M10 сохраняет до сравнения пароля: min(n + 1, 12).
constexpr std::uint32_t LockoutReservedCount(std::uint32_t failures)
{
  return failures + 1 < kLockoutUserBlockCount ? failures + 1 : kLockoutUserBlockCount;
}

/// Finish(role, result): true, если счётчик роли сбрасывается (только успех).
constexpr bool LockoutResetsCounter(AuthRole role, bool success)
{
  (void)role;
  return success;
}

} // namespace hb

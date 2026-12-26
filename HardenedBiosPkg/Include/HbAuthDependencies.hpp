// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstddef>
#include <cstdint>

#include "HbEventCatalog.hpp"
#include "HbAuthPolicyBounds.hpp"
#include "HbJournalFormat.hpp"
#include "HbLockoutCore.hpp"
#include "HbManifest.hpp"
#include "HbResult.hpp"

namespace hb {

/// Статус операции M3. Числа 0…6 совпадают с интерфейсом главы 2.
enum class AuthStatus : std::uint32_t {
  Success = 0,
  InvalidSecret = 1,    // HB-AUTH-01
  NotProvisioned = 2,   // HB-AUTH-02
  StorageCorrupt = 3,   // HB-AUTH-03
  UserLockedOut = 4,    // HB-AUTH-04
  LengthViolation = 5,
  IdleTimeout = 6,
  AccessDenied = 7,     // операция не разрешена текущим сеансом/состоянием
  ClockFailure = 8,
  TpmUnavailable,
  TpmAnchorMismatch,
  TpmBankMismatch,
  TpmEventLogIncomplete,
  JournalCorrupt,
};

AuthStatus AuthFailure(HbError error);
const char* AuthStatusName(AuthStatus status);

/// Код HB-* для статуса или nullptr, если статус не имеет продуктового кода.
const char* AuthStatusCode(AuthStatus status);

JournalSubject AuthJournalSubject(AuthRole role);

/// Политика выпуска из манифеста (владелец значений — манифест, не M3).
HbError ValidateAuthPolicy(const PolicyConstants& policy);

/// Верификатор секрета выпуска и константы политики из манифеста.
class IAuthManifestSource {
 public:
  virtual ~IAuthManifestSource() = default;
  virtual HbResult<ReleaseSecretVerifier> ReleaseSecret() = 0;
  virtual HbResult<PolicyConstants> Policy() = 0;
};

struct AuthVerifier {
  std::uint8_t salt[kAuthSaltSize] = {};
  std::uint8_t verifier[kAuthVerifierSize] = {};
};

/// NV-хранилище ролей и счётчиков (реализуется адаптером M10).
class IAuthVault {
 public:
  virtual ~IAuthVault() = default;

  /// Создать NV-индексы роли и счётчика, если их нет (идемпотентно).
  virtual HbResult<void> Prepare(AuthRole role) = 0;

  /// defined=false также для полностью нулевой записи (роль сброшена).
  virtual HbResult<void> ReadVerifier(AuthRole role, bool& defined,
                                      std::uint8_t (&salt)[kAuthSaltSize],
                                      std::uint8_t (&verifier)[kAuthVerifierSize]) = 0;
  virtual HbResult<void> WriteVerifier(AuthRole role, const std::uint8_t (&salt)[kAuthSaltSize],
                                       const std::uint8_t (&verifier)[kAuthVerifierSize]) = 0;
  virtual HbResult<void> ResetCounters() = 0;
  virtual HbResult<bool> Ready() = 0;
  /// Одна запись обеих ролей с нулевыми счётчиками. nullptr сбрасывает обе роли.
  virtual HbResult<void> ReplaceRoles(const AuthVerifier (*pair)[2]) = 0;

  virtual HbResult<void> ReadFailCount(AuthRole role, std::uint32_t& count) = 0;
  virtual HbResult<void> WriteFailCount(AuthRole role, std::uint32_t count) = 0;
};

/// Журнал событий (адаптер M7). Ошибка записи не скрывается.
class IAuthJournal {
 public:
  virtual ~IAuthJournal() = default;
  virtual HbResult<void> Record(HbEventCode code, AuthRole role, bool adminRights,
                                std::uint8_t result) = 0;
};

/// Монотонное время и сон; в диагностике масштаб только у адаптера.
class IAuthClock {
 public:
  virtual ~IAuthClock() = default;
  virtual bool WaitSecond() = 0;
};

/// Пользовательский интерфейс: скрытый ввод и сообщения.
class IAuthCredentialIo {
 public:
  virtual ~IAuthCredentialIo() = default;

  /// Скрытый ввод. Возвращает Success, IdleTimeout или AccessDenied (отмена).
  virtual AuthStatus ReadSecret(AuthRole role, std::uint8_t* out, std::size_t max,
                                std::size_t& outLength) = 0;
  /// Оставшееся время задержки; возвращает true, если пользователь сменил роль.
  virtual bool ShowDelay(std::uint32_t remainingSeconds) = 0;
  /// Вход с выбором роли и переходом в сервисное меню.
  virtual void BeginLogin() {}
  /// Показать итог прошлой попытки в следующем приглашении.
  virtual void SetFeedback(AuthStatus status) { (void)status; }
  /// Роль текущего приглашения: в режиме входа консоль владеет переключением
  /// Tab. Реализация без навигации возвращает переданную роль.
  virtual AuthRole LoginRole(AuthRole fallback) { return fallback; }
  /// Переключить роль приглашения входа (Tab или вынужденная смена после
  /// блокировки пользователя). Реализация без навигации ничего не делает.
  virtual void SwitchLoginRole() {}
};

/// Энтропия для солей. M10 остаётся единственным владельцем TPM-энтропии.
class IAuthEntropy {
 public:
  virtual ~IAuthEntropy() = default;
  virtual HbResult<void> Fill(std::uint8_t* data, std::size_t size) = 0;
};

} // namespace hb

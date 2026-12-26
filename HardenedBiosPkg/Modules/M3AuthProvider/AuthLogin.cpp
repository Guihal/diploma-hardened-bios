// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

// Для входа проверка M4 предшествует приглашению. Установка нового пароля
// по полномочиям администратора не является попыткой входа (.ledger/firmware.md).
AuthStatus AuthCore::BeforeInput(AuthRole role, std::uint32_t& failures)
{
  if (!AuthRoleHasPassword(role)) {
    return AuthStatus::AccessDenied;
  }
  auto ready = vault_.Ready();
  if (!ready) return AuthFailure(ready.Error());
  if (!ready.Value()) return AuthStatus::NotProvisioned;
  if (auto count = vault_.ReadFailCount(role, failures); !count) {
    return AuthFailure(count.Error());
  }
  const auto decision = LockoutBeforeInput(role, failures);
  if (decision.action == LockoutAction::BlockUser) {
    // Сам переход записан при двенадцатом отказе. Ожидание ввода не создаёт событий.
    return AuthStatus::UserLockedOut;
  }
  if (decision.action == LockoutAction::Delay) {
    return WaitDelay(decision.delaySeconds);
  }
  return AuthStatus::Success;
}

AuthStatus AuthCore::Verify(AuthRole role, const std::uint8_t* credential,
                            std::size_t length) noexcept
{
  if (!AuthRoleHasPassword(role) || (credential == nullptr && length != 0)) {
    return AuthStatus::AccessDenied;
  }
  std::uint32_t failures = 0;
  const auto status = BeforeInput(role, failures);
  return status == AuthStatus::Success ? VerifyPrepared(role, credential, length, failures) : status;
}

AuthStatus AuthCore::VerifyPrepared(AuthRole role, const std::uint8_t* credential,
                                    std::size_t length, std::uint32_t failures)
{
  HbResult<PolicyConstants> policyResult = LoadPolicy();
  if (!policyResult) {
    return AuthStatus::StorageCorrupt;
  }
  const PolicyConstants& policy = policyResult.Value();
  const auto started = RecordEvent(HbEventCode::AuthLoginStarted, role, false, 0);
  if (!started) return AuthFailure(started.Error());

  bool defined = false;
  std::uint8_t salt[kAuthSaltSize] = {};
  std::uint8_t verifier[kAuthVerifierSize] = {};
  HbResult<void> read = ReadVerifier(role, defined, salt, verifier);
  if (!read) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthFailure(read.Error());
  }
  if (!defined) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthStatus::NotProvisioned;
  }

  if (!PasswordLengthAllowed(policy, length)) {
    // Правило длины проверяется до резерва: попытка не расходуется (T-AUTH-7).
    HbResult<void> logged = RecordEvent(HbEventCode::AuthLoginFailure, role, false, 1);
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthResult(logged, AuthStatus::LengthViolation);
  }

  // Резерв до сравнения: обрыв питания сохраняет увеличенный счётчик.
  const std::uint32_t reserved = LockoutReservedCount(failures);
  if (auto count = vault_.WriteFailCount(role, reserved); !count) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthFailure(count.Error());
  }

  std::uint8_t computed[kAuthVerifierSize] = {};
  HbResult<void> derived = DeriveVerifier(credential, length, salt, computed, policy.pbkdf2Iterations);
  const bool equal = derived && ConstTimeEqual(computed, verifier, sizeof(computed));
  SecureWipe(computed, sizeof(computed));
  SecureWipe(salt, sizeof(salt));
  SecureWipe(verifier, sizeof(verifier));
  if (!derived) {
    return AuthFailure(derived.Error());
  }

  if (equal) {
    auto count = vault_.WriteFailCount(role, 0);
    if (!count) return AuthFailure(count.Error());
    auto logged = RecordEvent(HbEventCode::AuthLoginSuccess, role, role == AuthRole::SecurityAdmin, 0);
    if (!logged) return AuthFailure(logged.Error());
    if (role == AuthRole::SecurityAdmin) {
      adminSession_ = true;
    }
    return AuthStatus::Success;
  }

  auto logged = RecordEvent(HbEventCode::AuthLoginFailure, role, false, 1);
  if (!logged) return AuthFailure(logged.Error());
  if (role == AuthRole::User && reserved >= policy.lockoutUserBlockCount) {
    return AuthResult(RecordEvent(HbEventCode::AuthUserBlocked, role, false, 1), AuthStatus::UserLockedOut);
  }
  return AuthStatus::InvalidSecret;
}

AuthStatus AuthCore::Login(AuthRole role) noexcept
{
  AuthInput credential;
  std::size_t length = 0;
  std::uint32_t failures = 0;
  AuthStatus status = BeforeInput(role, failures);
  if (status != AuthStatus::Success) {
    return status;
  }
  status = ReadCredential(role, credential.bytes, sizeof(credential.bytes), length);
  // При переполнении буфера отказ длины регистрируется без проверки усечённого пароля.
  if (status == AuthStatus::LengthViolation) length = 0;
  if (status == AuthStatus::Success || status == AuthStatus::LengthViolation) {
    status = VerifyPrepared(role, credential.bytes, length, failures);
  }
  return status;
}

} // namespace hb

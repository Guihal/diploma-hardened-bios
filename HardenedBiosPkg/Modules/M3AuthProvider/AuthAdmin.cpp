// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

AuthStatus AuthCore::ResetByReleaseSecret(const std::uint8_t* releaseSecret,
                                          std::size_t releaseLength) noexcept
{
  HbResult<PolicyConstants> policyResult = LoadPolicy();
  if (!policyResult) {
    return AuthStatus::StorageCorrupt;
  }
  const auto status = AuthorizeRelease(releaseSecret, releaseLength, policyResult.Value());
  if (status != AuthStatus::Success) return status;
  adminSession_ = false;
  auto committed = vault_.ReplaceRoles(nullptr);
  if (!committed) return AuthFailure(committed.Error());
  return AuthResult(RecordEvent(HbEventCode::SecurityProductReset, AuthRole::ReleaseSecret, true, 0));
}

AuthStatus AuthCore::ResetInteractive() noexcept
{
  AuthInput release;
  std::size_t releaseLength = 0;
  AuthStatus status = ReadCredential(AuthRole::ReleaseSecret, release.bytes, sizeof(release.bytes), releaseLength);
  if (status == AuthStatus::Success) {
    status = ResetByReleaseSecret(release.bytes, releaseLength);
  }
  return status;
}

AuthStatus AuthCore::ResetCountersInteractive() noexcept
{
  auto policy = LoadPolicy();
  if (!policy) return AuthStatus::StorageCorrupt;
  AuthInput secret;
  std::size_t length = 0;
  auto status = ReadCredential(AuthRole::ReleaseSecret, secret.bytes, sizeof(secret.bytes), length);
  if (status != AuthStatus::Success) return status;
  status = AuthorizeRelease(secret.bytes, length, policy.Value());
  if (status != AuthStatus::Success) return status;
  adminSession_ = false;
  auto committed = vault_.ResetCounters();
  if (!committed) return AuthFailure(committed.Error());
  return AuthResult(RecordEvent(HbEventCode::SecurityCountersReset, AuthRole::ReleaseSecret, true, 0));
}

AuthStatus AuthCore::ChangePassword(AuthRole target, const std::uint8_t* newPassword,
                                    std::size_t length) noexcept
{
  if (!adminSession_ || !AuthRoleHasPassword(target)) {
    return AuthStatus::AccessDenied;
  }
  HbResult<PolicyConstants> policyResult = LoadPolicy();
  if (!policyResult) {
    return AuthStatus::StorageCorrupt;
  }
  // Субъект — администратор. Код различает цель и исход (таблица 2.7, .ledger/firmware.md).
  const bool user = target == AuthRole::User;
  const auto reject = [this, user](AuthStatus failure) {
    const auto code = user ? HbEventCode::AuthUserPasswordRejected : HbEventCode::AuthAdminPasswordRejected;
    return AuthResult(RecordEvent(code, AuthRole::SecurityAdmin, true, 1), failure);
  };
  if (!newPassword || !PasswordLengthAllowed(policyResult.Value(), length)) {
    return reject(AuthStatus::LengthViolation);
  }
  AuthVerifier password {};
  auto result = entropy_.Fill(password.salt, sizeof(password.salt));
  if (result) result = DeriveVerifier(newPassword, length, password.salt, password.verifier,
                                       policyResult.Value().pbkdf2Iterations);
  if (result) result = vault_.WriteVerifier(target, password.salt, password.verifier);
  SecureWipe(&password, sizeof(password));
  if (!result) return reject(AuthFailure(result.Error()));
  const auto code = user ? HbEventCode::AuthUserPasswordChanged : HbEventCode::AuthAdminPasswordChanged;
  return AuthResult(RecordEvent(code, AuthRole::SecurityAdmin, true, 0));
}

AuthStatus AuthCore::ChangePasswordInteractive(AuthRole target) noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  AuthInput password;
  std::size_t length = 0;
  AuthStatus status = ReadCredential(target, password.bytes, sizeof(password.bytes), length);
  if (status == AuthStatus::Success || status == AuthStatus::LengthViolation) {
    status = ChangePassword(target, password.bytes, status == AuthStatus::Success ? length : 0);
  }
  return status;
}

AuthStatus AuthCore::UnlockUser() noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  if (auto count = vault_.WriteFailCount(AuthRole::User, 0); !count) {
    return AuthFailure(count.Error());
  }
  return AuthResult(RecordEvent(HbEventCode::AuthUserUnblocked, AuthRole::SecurityAdmin, true, 0));
}

AuthStatus AuthCore::EndSession() noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  adminSession_ = false;
  return AuthResult(RecordEvent(HbEventCode::AuthAdminSessionEnded, AuthRole::SecurityAdmin, true, 0));
}

} // namespace hb

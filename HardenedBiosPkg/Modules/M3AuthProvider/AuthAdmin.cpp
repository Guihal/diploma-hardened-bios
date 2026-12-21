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
  HbResult<void> release = CheckReleaseSecret(releaseSecret, releaseLength, policyResult.Value());
  if (!release) {
    (void)RecordEvent(HbEventCode::AuthReleaseSecretFailure, AuthRole::ReleaseSecret, true, 1);
    return release.Error() == HbError::AuthStorageCorrupt ? AuthStatus::StorageCorrupt
                                                          : AuthStatus::NotProvisioned;
  }

  // Журнал, сведения о зачислении ключей и состояние платформы не трогаются.
  HbResult<void> userClear = vault_.ClearVerifier(AuthRole::User);
  HbResult<void> adminClear = vault_.ClearVerifier(AuthRole::SecurityAdmin);
  HbResult<void> userCount = vault_.WriteFailCount(AuthRole::User, 0);
  HbResult<void> adminCount = vault_.WriteFailCount(AuthRole::SecurityAdmin, 0);
  if (!userClear || !adminClear || !userCount || !adminCount) {
    return AuthStatus::StorageCorrupt;
  }
  adminSession_ = false;
  if (!RecordEvent(HbEventCode::SecurityProductReset, AuthRole::ReleaseSecret, true, 0) ||
      !RecordEvent(HbEventCode::AuthReleaseSecretSuccess, AuthRole::ReleaseSecret, true, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  return AuthStatus::Success;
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
  if (!PasswordLengthAllowed(policyResult.Value(), length)) {
    (void)RecordEvent(HbEventCode::AuthLoginFailure, AuthRole::SecurityAdmin, true, 1);
    return AuthStatus::LengthViolation;
  }
  std::uint8_t salt[kAuthSaltSize] = {};
  std::uint8_t verifier[kAuthVerifierSize] = {};
  if (!entropy_.Fill(salt, sizeof(salt))) {
    SecureWipe(salt, sizeof(salt));
    return AuthStatus::StorageCorrupt;
  }
  HbResult<void> derived = DeriveVerifier(newPassword, length, salt, verifier,
                                         policyResult.Value().pbkdf2Iterations);
  if (!derived || !vault_.WriteVerifier(target, salt, verifier)) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthStatus::StorageCorrupt;
  }
  SecureWipe(salt, sizeof(salt));
  SecureWipe(verifier, sizeof(verifier));
  if (!RecordEvent(HbEventCode::AuthPasswordChanged, AuthRole::SecurityAdmin, true, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  return AuthStatus::Success;
}

AuthStatus AuthCore::ChangePasswordInteractive(AuthRole target) noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  AuthInput password;
  std::size_t length = 0;
  AuthStatus status = ReadCredential(target, password.bytes, sizeof(password.bytes), length);
  if (status == AuthStatus::Success) {
    status = ChangePassword(target, password.bytes, length);
  }
  return status;
}

AuthStatus AuthCore::UnlockUser() noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  if (!vault_.WriteFailCount(AuthRole::User, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  if (!RecordEvent(HbEventCode::AuthUserUnblocked, AuthRole::SecurityAdmin, true, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  return AuthStatus::Success;
}

AuthStatus AuthCore::EndSession() noexcept
{
  if (!adminSession_) {
    return AuthStatus::AccessDenied;
  }
  adminSession_ = false;
  if (!RecordEvent(HbEventCode::AuthAdminSessionEnded, AuthRole::SecurityAdmin, true, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  return AuthStatus::Success;
}

} // namespace hb

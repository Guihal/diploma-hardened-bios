// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

AuthStatus AuthCore::Provision(const std::uint8_t* releaseSecret, std::size_t releaseLength,
                               const std::uint8_t* userPassword, std::size_t userLength,
                               const std::uint8_t* adminPassword, std::size_t adminLength) noexcept
{
  HbResult<PolicyConstants> policyResult = LoadPolicy();
  if (!policyResult) {
    return AuthStatus::StorageCorrupt;
  }
  const PolicyConstants& policy = policyResult.Value();

  bool userDefined = false;
  bool adminDefined = false;
  std::uint8_t userSalt[kAuthSaltSize] = {};
  std::uint8_t adminSalt[kAuthSaltSize] = {};
  std::uint8_t userVerifier[kAuthVerifierSize] = {};
  std::uint8_t adminVerifier[kAuthVerifierSize] = {};
  HbResult<void> userRead = ReadVerifier(AuthRole::User, userDefined, userSalt, userVerifier);
  HbResult<void> adminRead = ReadVerifier(AuthRole::SecurityAdmin, adminDefined, adminSalt, adminVerifier);
  SecureWipe(userSalt, sizeof(userSalt));
  SecureWipe(adminSalt, sizeof(adminSalt));
  SecureWipe(userVerifier, sizeof(userVerifier));
  SecureWipe(adminVerifier, sizeof(adminVerifier));
  if (!userRead || !adminRead) {
    return AuthStatus::StorageCorrupt;
  }
  if (userDefined || adminDefined) {
    return AuthStatus::AccessDenied;
  }

  HbResult<void> release = CheckReleaseSecret(releaseSecret, releaseLength, policy);
  if (!release) {
    (void)RecordEvent(HbEventCode::AuthReleaseSecretFailure, AuthRole::ReleaseSecret, true, 1);
    return release.Error() == HbError::AuthStorageCorrupt ? AuthStatus::StorageCorrupt
                                                          : AuthStatus::NotProvisioned;
  }
  if (!PasswordLengthAllowed(policy, userLength) || !PasswordLengthAllowed(policy, adminLength)) {
    (void)RecordEvent(HbEventCode::AuthLoginFailure, AuthRole::ReleaseSecret, true, 1);
    return AuthStatus::LengthViolation;
  }

  std::uint8_t salt[kAuthSaltSize] = {};
  std::uint8_t verifier[kAuthVerifierSize] = {};
  if (!entropy_.Fill(salt, sizeof(salt))) {
    SecureWipe(salt, sizeof(salt));
    return AuthStatus::StorageCorrupt;
  }
  HbResult<void> derived = DeriveVerifier(userPassword, userLength, salt, verifier,
                                         policy.pbkdf2Iterations);
  if (!derived || !vault_.WriteVerifier(AuthRole::User, salt, verifier)) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthStatus::StorageCorrupt;
  }
  SecureWipe(verifier, sizeof(verifier));
  if (!entropy_.Fill(salt, sizeof(salt))) {
    SecureWipe(salt, sizeof(salt));
    return AuthStatus::StorageCorrupt;
  }
  derived = DeriveVerifier(adminPassword, adminLength, salt, verifier, policy.pbkdf2Iterations);
  if (!derived || !vault_.WriteVerifier(AuthRole::SecurityAdmin, salt, verifier)) {
    SecureWipe(salt, sizeof(salt));
    SecureWipe(verifier, sizeof(verifier));
    return AuthStatus::StorageCorrupt;
  }
  SecureWipe(salt, sizeof(salt));
  SecureWipe(verifier, sizeof(verifier));

  if (!vault_.WriteFailCount(AuthRole::User, 0) ||
      !vault_.WriteFailCount(AuthRole::SecurityAdmin, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  if (!RecordEvent(HbEventCode::SecuritySecretsProvisioned, AuthRole::ReleaseSecret, true, 0) ||
      !RecordEvent(HbEventCode::AuthReleaseSecretSuccess, AuthRole::ReleaseSecret, true, 0)) {
    return AuthStatus::StorageCorrupt;
  }
  return AuthStatus::Success;
}

AuthStatus AuthCore::ProvisionInteractive() noexcept
{
  AuthInput release;
  AuthInput user;
  AuthInput admin;
  std::size_t releaseLength = 0;
  std::size_t userLength = 0;
  std::size_t adminLength = 0;

  AuthStatus status = ReadCredential(AuthRole::ReleaseSecret, release.bytes, sizeof(release.bytes), releaseLength);
  if (status == AuthStatus::Success) {
    status = ReadCredential(AuthRole::User, user.bytes, sizeof(user.bytes), userLength);
  }
  if (status == AuthStatus::Success) {
    status = ReadCredential(AuthRole::SecurityAdmin, admin.bytes, sizeof(admin.bytes), adminLength);
  }
  if (status == AuthStatus::Success) {
    status = Provision(release.bytes, releaseLength, user.bytes, userLength, admin.bytes, adminLength);
  }
  return status;
}

} // namespace hb

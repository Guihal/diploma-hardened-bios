// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

AuthStatus AuthCore::AuthorizeRelease(const std::uint8_t* secret, std::size_t length,
                                      const PolicyConstants& policy)
{
  const auto verified = CheckReleaseSecret(secret, length, policy);
  if (!verified && verified.Error() != HbError::AuthNotProvisioned) return AuthFailure(verified.Error());
  const auto code = verified ? HbEventCode::AuthReleaseSecretSuccess : HbEventCode::AuthReleaseSecretFailure;
  return AuthResult(RecordEvent(code, AuthRole::ReleaseSecret, verified.IsOk(), verified ? 0 : 1),
                    verified ? AuthStatus::Success : AuthStatus::NotProvisioned);
}

// При разрыве журнала M7 ещё не может писать. Только M2 вправе открыть
// новую эпоху и зарегистрировать восстановление. Сеанс входа не создаётся.
bool AuthCore::AuthorizeJournalRecovery() noexcept
{
  auto policy = LoadPolicy();
  AuthInput secret;
  std::size_t length = 0;
  return policy && ReadCredential(AuthRole::ReleaseSecret, secret.bytes, sizeof(secret.bytes), length)
                   == AuthStatus::Success &&
         CheckReleaseSecret(secret.bytes, length, policy.Value()).IsOk();
}

AuthStatus AuthCore::StorePasswords(const PolicyConstants& policy,
                                     const std::uint8_t* user, std::size_t userLength,
                                     const std::uint8_t* admin, std::size_t adminLength)
{
  if (!user || !admin || !PasswordLengthAllowed(policy, userLength) ||
      !PasswordLengthAllowed(policy, adminLength)) {
    return AuthResult(RecordEvent(HbEventCode::SecuritySecretsProvisioned, AuthRole::ReleaseSecret, true, 1),
                      AuthStatus::LengthViolation);
  }
  AuthVerifier pair[2] = {};
  auto committed = entropy_.Fill(pair[0].salt, sizeof(pair[0].salt));
  if (committed) committed = entropy_.Fill(pair[1].salt, sizeof(pair[1].salt));
  if (committed) committed = DeriveVerifier(user, userLength, pair[0].salt, pair[0].verifier,
                                             policy.pbkdf2Iterations);
  if (committed) committed = DeriveVerifier(admin, adminLength, pair[1].salt, pair[1].verifier,
                                             policy.pbkdf2Iterations);
  if (committed) committed = vault_.ReplaceRoles(&pair);
  SecureWipe(pair, sizeof(pair));
  if (!committed) return AuthFailure(committed.Error());
  return AuthResult(RecordEvent(HbEventCode::SecuritySecretsProvisioned, AuthRole::ReleaseSecret, true, 0));
}

AuthStatus AuthCore::Provision(const std::uint8_t* releaseSecret, std::size_t releaseLength,
                               const std::uint8_t* userPassword, std::size_t userLength,
                               const std::uint8_t* adminPassword, std::size_t adminLength) noexcept
{
  auto ready = vault_.Ready();
  auto policy = LoadPolicy();
  if (!ready) return AuthFailure(ready.Error());
  if (!policy) return AuthFailure(policy.Error());
  if (ready.Value()) return AuthStatus::AccessDenied;
  auto status = AuthorizeRelease(releaseSecret, releaseLength, policy.Value());
  if (status != AuthStatus::Success) return status;
  return StorePasswords(policy.Value(), userPassword, userLength, adminPassword, adminLength);
}

AuthStatus AuthCore::ProvisionInteractive() noexcept
{
  auto ready = vault_.Ready();
  auto policy = LoadPolicy();
  if (!ready) return AuthFailure(ready.Error());
  if (!policy) return AuthFailure(policy.Error());
  if (ready.Value()) return AuthStatus::AccessDenied;
  {
    AuthInput release;
    std::size_t length = 0;
    auto status = ReadCredential(AuthRole::ReleaseSecret, release.bytes, sizeof(release.bytes), length);
    if (status != AuthStatus::Success) return status;
    status = AuthorizeRelease(release.bytes, length, policy.Value());
    if (status != AuthStatus::Success) return status;
  }
  AuthInput passwords[2];
  std::size_t lengths[2] = {};
  for (int i = 0; i < 2; ++i) {
    auto role = i ? AuthRole::SecurityAdmin : AuthRole::User;
    io_.SetFeedback(AuthStatus::Success);
    for (;;) {
      auto status = ReadCredential(role, passwords[i].bytes, sizeof(passwords[i].bytes), lengths[i]);
      if (status != AuthStatus::Success && status != AuthStatus::LengthViolation) return status;
      if (status == AuthStatus::Success && PasswordLengthAllowed(policy.Value(), lengths[i])) break;
      const auto logged = RecordEvent(HbEventCode::SecuritySecretsProvisioned, AuthRole::ReleaseSecret, true, 1);
      if (!logged) return AuthFailure(logged.Error());
      SecureWipe(passwords[i].bytes, sizeof(passwords[i].bytes));
      io_.SetFeedback(AuthStatus::LengthViolation);
    }
  }
  return StorePasswords(policy.Value(), passwords[0].bytes, lengths[0], passwords[1].bytes, lengths[1]);
}

} // namespace hb

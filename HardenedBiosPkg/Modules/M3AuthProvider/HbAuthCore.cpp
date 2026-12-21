// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

namespace {
bool VerifierRecordIsEmpty(const std::uint8_t (&salt)[kAuthSaltSize],
                           const std::uint8_t (&verifier)[kAuthVerifierSize])
{
  std::uint8_t combined = 0;
  for (std::size_t i = 0; i < kAuthSaltSize; ++i) {
    combined |= salt[i];
  }
  for (std::size_t i = 0; i < kAuthVerifierSize; ++i) {
    combined |= verifier[i];
  }
  return combined == 0;
}


} // namespace

AuthStatus AuthCore::Initialize() noexcept
{
  for (AuthRole role : { AuthRole::User, AuthRole::SecurityAdmin }) {
    HbResult<void> prepared = vault_.Prepare(role);
    if (!prepared) {
      return AuthStatus::StorageCorrupt;
    }
  }
  return AuthStatus::Success;
}

HbResult<PolicyConstants> AuthCore::LoadPolicy()
{
  HbResult<PolicyConstants> policy = manifest_.Policy();
  if (!policy) {
    return HbResult<PolicyConstants>::Fail(HbError::AuthStorageCorrupt);
  }
  const HbError error = ValidateAuthPolicy(policy.Value());
  if (error != HbError::None) {
    return HbResult<PolicyConstants>::Fail(HbError::AuthStorageCorrupt);
  }
  return policy;
}

HbResult<void> AuthCore::ReadVerifier(AuthRole role, bool& defined,
                                      std::uint8_t (&salt)[kAuthSaltSize],
                                      std::uint8_t (&verifier)[kAuthVerifierSize])
{
  HbResult<void> read = vault_.ReadVerifier(role, defined, salt, verifier);
  if (!read) {
    return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
  }
  if (!defined) {
    return HbResult<void>::Ok();
  }
  if (VerifierRecordIsEmpty(salt, verifier)) {
    defined = false;
    return HbResult<void>::Ok();
  }
  return HbResult<void>::Ok();
}

HbResult<void> AuthCore::DeriveVerifier(const std::uint8_t* password, std::size_t length,
                                        const std::uint8_t (&salt)[kAuthSaltSize],
                                        std::uint8_t (&verifier)[kAuthVerifierSize],
                                        std::uint32_t iterations)
{
  return Pbkdf2(password, length, salt, kAuthSaltSize, iterations, verifier, kAuthVerifierSize);
}

HbResult<void> AuthCore::CheckReleaseSecret(const std::uint8_t* secret, std::size_t length,
                                            const PolicyConstants& policy)
{
  if (secret == nullptr || length == 0) {
    return HbResult<void>::Fail(HbError::AuthNotProvisioned);
  }
  HbResult<ReleaseSecretVerifier> reference = manifest_.ReleaseSecret();
  if (!reference) {
    return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
  }
  std::uint8_t computed[kAuthVerifierSize] = {};
  HbResult<void> derived = Pbkdf2(secret, length, reference.Value().salt, kReleaseSaltSize,
                                 policy.pbkdf2Iterations, computed, sizeof(computed));
  if (!derived) {
    SecureWipe(computed, sizeof(computed));
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  const bool equal = ConstTimeEqual(computed, reference.Value().verifier, sizeof(computed));
  SecureWipe(computed, sizeof(computed));
  return equal ? HbResult<void>::Ok() : HbResult<void>::Fail(HbError::AuthNotProvisioned);
}

HbResult<void> AuthCore::RecordEvent(HbEventCode code, AuthRole role, bool adminRights,
                                     std::uint8_t result)
{
  return journal_.Record(code, role, adminRights, result);
}

AuthStatus AuthCore::WaitDelay(std::uint32_t seconds)
{
  for (std::uint32_t remaining = seconds; remaining > 0; --remaining) {
    if (io_.ShowDelay(remaining)) {
      return AuthStatus::AccessDenied;
    }
    if (!clock_.WaitSecond()) {
      return AuthStatus::ClockFailure;
    }
  }
  return AuthStatus::Success;
}

AuthStatus AuthCore::ReadCredential(AuthRole role, std::uint8_t* out, std::size_t max,
                                    std::size_t& outLength) noexcept
{
  outLength = 0;
  if (out == nullptr || max == 0) {
    return AuthStatus::AccessDenied;
  }
  return io_.ReadSecret(role, out, max, outLength);
}

} // namespace hb

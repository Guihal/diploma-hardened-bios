// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
constexpr std::uint32_t kTestIterations = 1000;
const char* kUserPassword = "user-password-123456";
const char* kAdminPassword = "admin-password-12345";
const char* kReleaseSecret = "release-secret-for-tests";

PolicyConstants TestPolicy()
{
  PolicyConstants policy = {};
  policy.passwordMinLength = 15;
  policy.passwordMaxLength = 64;
  policy.pbkdf2Iterations = kTestIterations;
  policy.saltSize = kAuthSaltSize;
  policy.verifierSize = kAuthVerifierSize;
  policy.lockoutBaseDelaySeconds = 30;
  policy.lockoutDelayCapSeconds = 3600;
  policy.lockoutUserBlockCount = 12;
  policy.journalSlotCount = 128;
  policy.journalSlotSize = 256;
  return policy;
}

class FakeVault final : public IAuthVault {
 public:
  struct Record {
    bool defined = false;
    std::uint8_t salt[kAuthSaltSize] = {};
    std::uint8_t verifier[kAuthVerifierSize] = {};
  };
  Record records[2];
  std::uint32_t counts[2] = {};
  bool prepared[2] = {};
  bool failNextWriteCount = false;

  int Index(AuthRole role) const { return role == AuthRole::User ? 0 : 1; }

  HbResult<void> Prepare(AuthRole role) override
  {
    prepared[Index(role)] = true;
    return HbResult<void>::Ok();
  }

  HbResult<void> ReadVerifier(AuthRole role, bool& defined, std::uint8_t (&salt)[kAuthSaltSize],
                              std::uint8_t (&verifier)[kAuthVerifierSize]) override
  {
    const Record& record = records[Index(role)];
    defined = record.defined;
    std::memcpy(salt, record.salt, kAuthSaltSize);
    std::memcpy(verifier, record.verifier, kAuthVerifierSize);
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteVerifier(AuthRole role, const std::uint8_t (&salt)[kAuthSaltSize],
                               const std::uint8_t (&verifier)[kAuthVerifierSize]) override
  {
    Record& record = records[Index(role)];
    record.defined = true;
    std::memcpy(record.salt, salt, kAuthSaltSize);
    std::memcpy(record.verifier, verifier, kAuthVerifierSize);
    return HbResult<void>::Ok();
  }

  HbResult<void> ClearVerifier(AuthRole role) override
  {
    records[Index(role)] = Record {};
    return HbResult<void>::Ok();
  }

  HbResult<void> ReadFailCount(AuthRole role, std::uint32_t& count) override
  {
    count = counts[Index(role)];
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteFailCount(AuthRole role, std::uint32_t count) override
  {
    if (failNextWriteCount) {
      failNextWriteCount = false;
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    counts[Index(role)] = count;
    return HbResult<void>::Ok();
  }
};

class FakeManifest final : public IAuthManifestSource {
 public:
  ReleaseSecretVerifier release = {};
  PolicyConstants policy = TestPolicy();
  bool releaseFails = false;
  bool policyFails = false;

  HbResult<ReleaseSecretVerifier> ReleaseSecret() override
  {
    if (releaseFails) {
      return HbResult<ReleaseSecretVerifier>::Fail(HbError::AuthStorageCorrupt);
    }
    return HbResult<ReleaseSecretVerifier>::Ok(release);
  }

  HbResult<PolicyConstants> Policy() override
  {
    if (policyFails) {
      return HbResult<PolicyConstants>::Fail(HbError::AuthStorageCorrupt);
    }
    return HbResult<PolicyConstants>::Ok(policy);
  }
};

} // namespace

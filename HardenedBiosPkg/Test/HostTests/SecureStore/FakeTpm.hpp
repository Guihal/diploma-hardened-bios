// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
class FakeTpm final : public FakeNv {
 public:
  int randomCalls = 0;
  std::size_t lastRandomSize = 0;
  int platformAuthChanges = 0;
  int lockoutAuthChanges = 0;
  int lockoutPolicies = 0;
  std::uint8_t lockoutAuth[32] = {};
  std::size_t lockoutAuthSize = 0;

  HbResult<void> CheckAvailable() override
  {
    return available ? HbResult<void>::Ok() : HbResult<void>::Fail(HbError::TpmUnavailable);
  }

  HbResult<std::uint32_t> ActivePcrBanks() override
  {
    return HbResult<std::uint32_t>::Ok(banks);
  }

  HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) override
  {
    if (!available) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    ++randomCalls;
    lastRandomSize = size;
    for (std::size_t i = 0; i < size; ++i) {
      data[i] = static_cast<std::uint8_t>(0xA0 + i);
    }
    return HbResult<void>::Ok();
  }

  HbResult<void> ChangePlatformAuth(const std::uint8_t* auth, std::size_t size) override
  {
    (void)auth;
    if (size != 32) {
      return HbResult<void>::Fail(HbError::InvalidArgument);
    }
    ++platformAuthChanges;
    return HbResult<void>::Ok();
  }

  HbResult<void> ChangeLockoutAuth(const std::uint8_t* current, std::size_t currentSize,
                                   const std::uint8_t* next, std::size_t nextSize) override
  {
    if (nextSize != sizeof(lockoutAuth)) {
      return HbResult<void>::Fail(HbError::InvalidArgument);
    }
    // Неверная текущая авторизация отвергается, как в TPM.
    if (currentSize != lockoutAuthSize) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    for (std::size_t i = 0; i < currentSize; ++i) {
      if (current[i] != lockoutAuth[i]) {
        return HbResult<void>::Fail(HbError::TpmUnavailable);
      }
    }
    for (std::size_t i = 0; i < nextSize; ++i) {
      lockoutAuth[i] = next[i];
    }
    lockoutAuthSize = nextSize;
    ++lockoutAuthChanges;
    return HbResult<void>::Ok();
  }

  HbResult<void> SetLockoutPolicy(std::uint32_t maxTries, std::uint32_t recoveryTime,
                                  std::uint32_t lockoutRecovery) override
  {
    (void)maxTries;
    (void)recoveryTime;
    (void)lockoutRecovery;
    // Установленная авторизация lockout требуется и для смены DA-параметров.
    if (lockoutAuthSize != 0) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    ++lockoutPolicies;
    return HbResult<void>::Ok();
  }

  void ResetLockoutAuthToEmpty()
  {
    for (std::size_t i = 0; i < sizeof(lockoutAuth); ++i) {
      lockoutAuth[i] = 0;
    }
    lockoutAuthSize = 0;
  }

};

} // namespace

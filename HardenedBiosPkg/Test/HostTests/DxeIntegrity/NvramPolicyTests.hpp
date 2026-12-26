// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <cstring>

#include <HbErrors.hpp>

#include "../../../Modules/M2DxeIntegrity/DxeIntegrityCore.hpp"

namespace {

struct PolicyFixture {
  hb::SecureBootPolicyInput input {};
  std::uint8_t storage[5][hb::kMaxKeyBlob] {};

  PolicyFixture()
  {
    input.setupMode = hb::FlagState::Zero;
    input.secureBoot = hb::FlagState::One;
    input.customMode = hb::FlagState::Zero;
    input.enrollPhase = hb::KeyEnrollPhase::Completed;
    input.roleVerifiersDefined = true;

    SetExpected(hb::SecureBootKey::Pk, 0x20, 0xA0);
    SetExpected(hb::SecureBootKey::Kek, 0x30, 0xB0);
    SetExpected(hb::SecureBootKey::Db, 0x40, 0xC0);
    SetExpected(hb::SecureBootKey::Dbt, 0x18, 0xD0);
    SetExpected(hb::SecureBootKey::Dbx, 0x10, 0xE0);
    input.pk = Copy(hb::SecureBootKey::Pk, 0);
    input.kek = Copy(hb::SecureBootKey::Kek, 1);
    input.db = Copy(hb::SecureBootKey::Db, 2);
    input.dbt = Copy(hb::SecureBootKey::Dbt, 3);
    input.dbx = Copy(hb::SecureBootKey::Dbx, 4);
  }

  hb::KeyBlob& Expected(hb::SecureBootKey key)
  {
    switch (key) {
      case hb::SecureBootKey::Pk: return input.expected.pk;
      case hb::SecureBootKey::Kek: return input.expected.kek;
      case hb::SecureBootKey::Db: return input.expected.db;
      case hb::SecureBootKey::Dbt: return input.expected.dbt;
      default: return input.expected.dbx;
    }
  }

  void SetExpected(hb::SecureBootKey key, std::uint32_t size, std::uint8_t seed)
  {
    hb::KeyBlob& blob = Expected(key);
    blob.size = size;
    for (std::uint32_t i = 0; i < size; ++i) {
      blob.data[i] = static_cast<std::uint8_t>(seed + i);
    }
  }

  hb::KeyValueView Copy(hb::SecureBootKey key, std::size_t slot)
  {
    const hb::KeyBlob& blob = Expected(key);
    std::memcpy(storage[slot], blob.data, blob.size);
    return {storage[slot], blob.size};
  }
};

hb::HbError PolicyError(const hb::SecureBootPolicyInput& input)
{
  return hb::VerifySecureBootPolicy(input).Error();
}

UNIT_TEST_STATUS EFIAPI AcceptsNormalPolicy(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI CompletionRequiresFullPolicy(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.roleVerifiersDefined = false;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Invalid;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Started;
  fixture.input.customMode = hb::FlagState::One;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramCustomMode);
  fixture.input.customMode = hb::FlagState::Zero;
  fixture.input.secureBoot = hb::FlagState::Zero;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  fixture.input.secureBoot = hb::FlagState::One;
  fixture.storage[4][0] ^= 1;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramDbxMismatch);
  fixture.storage[4][0] ^= 1;
  const auto first = hb::VerifySecureBootPolicy(fixture.input);
  UT_ASSERT_TRUE(first.IsOk());
  UT_ASSERT_EQUAL(first.Value(), hb::PolicyAction::CompleteEnrollment);
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Completed;
  const auto repeat = hb::VerifySecureBootPolicy(fixture.input);
  UT_ASSERT_TRUE(repeat.IsOk());
  UT_ASSERT_EQUAL(repeat.Value(), hb::PolicyAction::Operating);
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Absent;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  const auto service = hb::VerifySecureBootPolicy(fixture.input, true);
  UT_ASSERT_TRUE(service.IsOk());
  UT_ASSERT_EQUAL(service.Value(), hb::PolicyAction::RecoverEnrollment);
  fixture.input.roleVerifiersDefined = true;
  UT_ASSERT_FALSE(hb::VerifySecureBootPolicy(fixture.input, true).IsOk());
  fixture.input.roleVerifiersDefined = false;
  fixture.storage[4][0] ^= 1;
  UT_ASSERT_FALSE(hb::VerifySecureBootPolicy(fixture.input, true).IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsAbsentFlagsAsFirstBoot(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::Absent;
  fixture.input.secureBoot = hb::FlagState::Absent;
  fixture.input.customMode = hb::FlagState::Absent;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Absent;
  fixture.input.roleVerifiersDefined = false;
  fixture.input.pk = {};
  fixture.input.kek = {};
  fixture.input.db = {};
  fixture.input.dbt = {};
  fixture.input.dbx = {};
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsEnrollmentInProgress(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::Zero;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Started;
  fixture.input.roleVerifiersDefined = false;
  // Частично записанные ключи ещё не сверяются с выпуском.
  fixture.input.pk = {};
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSetupModeWithVerifiers(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::Zero;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSetupModeRollback);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSetupModeAfterCompletedEnrollment(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::Zero;
  fixture.input.roleVerifiersDefined = false;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Completed;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSetupModeRollback);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsCustomMode(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.customMode = hb::FlagState::One;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramCustomMode);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RollbackWinsOverCustomMode(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::Zero;
  fixture.input.customMode = hb::FlagState::One;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSetupModeRollback);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSecureBootDisabled(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.secureBoot = hb::FlagState::Zero;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSecureBootEnabledInSetupMode(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::One;
  fixture.input.roleVerifiersDefined = false;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Started;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsKeysWithoutPhaseMarker(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.setupMode = hb::FlagState::One;
  fixture.input.secureBoot = hb::FlagState::Zero;
  fixture.input.roleVerifiersDefined = false;
  fixture.input.enrollPhase = hb::KeyEnrollPhase::Absent;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsInvalidFlag(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.customMode = hb::FlagState::Invalid;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramSecureBootDisabled);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsEachPlatformKeyMismatch(UNIT_TEST_CONTEXT)
{
  for (std::size_t slot = 0; slot < 4; ++slot) {
    PolicyFixture fixture;
    fixture.storage[slot][0] ^= 0x01;
    UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramKeysMismatch);
  }
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMissingPlatformKey(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.input.pk = {};
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramKeysMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDbxMismatch(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.storage[4][0] ^= 0x01;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramDbxMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI KeysMismatchWinsOverDbx(UNIT_TEST_CONTEXT)
{
  PolicyFixture fixture;
  fixture.storage[0][0] ^= 0x01;
  fixture.storage[4][0] ^= 0x01;
  UT_ASSERT_EQUAL(PolicyError(fixture.input), hb::HbError::NvramKeysMismatch);
  return UNIT_TEST_PASSED;
}

} // namespace

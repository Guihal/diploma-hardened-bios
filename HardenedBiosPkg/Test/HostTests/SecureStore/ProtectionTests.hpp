// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
UNIT_TEST_STATUS
EFIAPI
IndeterminateWriteBlocksNextWrite(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize];
  Fill(data, sizeof(data), 5);
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());

  Fill(data, sizeof(data), 6);
  tpm.nextWriteFault = WriteFault::UnknownAfterCommit;
  tpm.failReadsAfterWrite = true; // исход записи различить нельзя
  UT_ASSERT_FALSE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  UT_ASSERT_TRUE(store.IsWriteBlocked());
  UT_ASSERT_FALSE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
TpmAbsentAndBankMismatch(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  {
    FakeTpm tpm;
    tpm.available = false;
    SecureStore store(tpm);
    HbResult<void> ready = store.Initialize();
    UT_ASSERT_FALSE(ready.IsOk());
    UT_ASSERT_EQUAL(Code(ready.Error()), Code(HbError::TpmUnavailable));
  }
  {
    FakeTpm tpm;
    tpm.banks = 0x3; // SHA-256 и лишний банк
    SecureStore store(tpm);
    HbResult<void> ready = store.Initialize();
    UT_ASSERT_FALSE(ready.IsOk());
    UT_ASSERT_EQUAL(Code(ready.Error()), Code(HbError::TpmBankMismatch));
  }
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
LockoutProtectedOnce(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  {
    SecureStore store(tpm);
    UT_ASSERT_TRUE(store.Initialize().IsOk());
  }
  UT_ASSERT_EQUAL(tpm.lockoutAuthChanges, 1);
  UT_ASSERT_EQUAL(tpm.lockoutPolicies, 1);
  UT_ASSERT_EQUAL(tpm.lastRandomSize, static_cast<std::size_t>(32));
  UT_ASSERT_EQUAL(tpm.lockoutAuth[0], static_cast<std::uint8_t>(0xA0));

  // Повторная загрузка: маркер уже есть, lockoutAuth не меняется.
  SecureStore again(tpm);
  UT_ASSERT_TRUE(again.Initialize().IsOk());
  UT_ASSERT_EQUAL(tpm.lockoutAuthChanges, 1);
  UT_ASSERT_EQUAL(tpm.lockoutPolicies, 1);

  // Порча маркера запрещает вход.
  tpm.CorruptByte(VaultNvIndex(VaultId::PlatformState), kVaultHeaderSize);
  SecureStore third(tpm);
  HbResult<void> ready = third.Initialize();
  UT_ASSERT_FALSE(ready.IsOk());
  UT_ASSERT_EQUAL(Code(ready.Error()), Code(HbError::AuthStorageCorrupt));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
ResumesAfterLockoutChange(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  {
    SecureStore store(tpm);
    UT_ASSERT_TRUE(store.Initialize().IsOk());
  }
  // Обрыв питания после смены lockoutAuth, до записи маркера: маркера нет,
  // секрет сохранён в NV, иерархия уже защищена случайным значением.
  tpm.EraseEntry(VaultNvIndex(VaultId::PlatformState));
  {
    SecureStore store(tpm);
    UT_ASSERT_TRUE(store.Initialize().IsOk());
    UT_ASSERT_TRUE(store.Read(VaultId::PlatformState).Value().defined);
  }
  UT_ASSERT_EQUAL(tpm.lockoutPolicies, 1); // DA-параметры не переустанавливались

  // Обрыв после записи секрета в NV, до смены авторизации.
  tpm.EraseEntry(VaultNvIndex(VaultId::PlatformState));
  tpm.ResetLockoutAuthToEmpty();
  {
    SecureStore store(tpm);
    UT_ASSERT_TRUE(store.Initialize().IsOk());
    UT_ASSERT_TRUE(store.Read(VaultId::PlatformState).Value().defined);
  }
  return UNIT_TEST_PASSED;
}


UNIT_TEST_STATUS EFIAPI RolesSurviveInterruptedWrite(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize() && store.PrepareRoles());
  std::uint8_t pair[kRolesSize] = {};
  pair[kRolesReady] = kRolesOperating;
  pair[0] = 9;
  UT_ASSERT_FALSE(store.Write(VaultId::AuthRoles, pair, sizeof(pair)).IsOk());
  pair[kRoleVerifierSize] = 8;
  tpm.nextWriteFault = WriteFault::UnknownBeforeCommit;
  UT_ASSERT_FALSE(store.Write(VaultId::AuthRoles, pair, sizeof(pair)).IsOk());
  SecureStore retry(tpm);
  UT_ASSERT_TRUE(retry.Initialize() && retry.PrepareRoles());
  UT_ASSERT_FALSE(retry.Read(VaultId::UserVerifier).Value().defined);
  UT_ASSERT_FALSE(retry.Read(VaultId::AdminVerifier).Value().defined);
  tpm.nextWriteFault = WriteFault::UnknownAfterCommit;
  UT_ASSERT_TRUE(retry.Write(VaultId::AuthRoles, pair, sizeof(pair)).IsOk());
  SecureStore ready(tpm);
  UT_ASSERT_TRUE(ready.Initialize() && ready.PrepareRoles());
  UT_ASSERT_EQUAL(ready.Read(VaultId::UserVerifier).Value().data[0], 9);
  UT_ASSERT_EQUAL(ready.Read(VaultId::AdminVerifier).Value().data[0], 8);
  std::uint8_t count[4] = {12};
  UT_ASSERT_TRUE(ready.Write(VaultId::UserFailCount, count, sizeof(count)).IsOk());
  UT_ASSERT_EQUAL(ready.Read(VaultId::UserFailCount).Value().data[0], 12);
  UT_ASSERT_EQUAL(ready.Read(VaultId::AdminFailCount).Value().data[0], 0);
  tpm.failReads = true;
  const auto unavailable = Code(HbError::TpmUnavailable);
  UT_ASSERT_EQUAL(Code(ready.Read(VaultId::AuthRoles).Error()), unavailable);
  UT_ASSERT_EQUAL(Code(ready.Read(VaultId::UserFailCount).Error()), unavailable);
  UT_ASSERT_EQUAL(Code(ready.Read(VaultId::AdminVerifier).Error()), unavailable);
  UT_ASSERT_EQUAL(Code(ready.Write(VaultId::UserFailCount, count, sizeof(count)).Error()), unavailable);
  tpm.failReads = false;
  std::uint8_t empty[kRolesSize] = {};
  tpm.nextWriteFault = WriteFault::NotCommitted;
  UT_ASSERT_FALSE(ready.Write(VaultId::AuthRoles, empty, sizeof(empty)).IsOk());
  UT_ASSERT_EQUAL(ready.Read(VaultId::UserFailCount).Value().data[0], 12);
  UT_ASSERT_TRUE(ready.Write(VaultId::AuthRoles, empty, sizeof(empty)).IsOk());
  UT_ASSERT_FALSE(ready.Read(VaultId::UserVerifier).Value().defined);
  UT_ASSERT_FALSE(ready.Read(VaultId::AdminVerifier).Value().defined);
  UT_ASSERT_EQUAL(ready.Read(VaultId::UserFailCount).Value().data[0], 0);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI MigrateRoles(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  FakeTpm tpm;
  SecureStore legacy(tpm);
  UT_ASSERT_TRUE(legacy.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize] = {17};
  UT_ASSERT_TRUE(legacy.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  data[0] = 42;
  UT_ASSERT_TRUE(legacy.Write(VaultId::AdminVerifier, data, sizeof(data)).IsOk());
  std::uint8_t count[4] = {7};
  UT_ASSERT_TRUE(legacy.Write(VaultId::UserFailCount, count, 4).IsOk());
  count[0] = 12;
  UT_ASSERT_TRUE(legacy.Write(VaultId::AdminFailCount, count, 4).IsOk());
  tpm.EraseEntry(VaultNvIndex(VaultId::AuthRoles));
  SecureStore current(tpm);
  UT_ASSERT_TRUE(current.Initialize() && current.PrepareRoles());
  UT_ASSERT_EQUAL(current.Read(VaultId::UserVerifier).Value().data[0], 17);
  UT_ASSERT_EQUAL(current.Read(VaultId::AdminVerifier).Value().data[0], 42);
  UT_ASSERT_EQUAL(current.Read(VaultId::UserFailCount).Value().data[0], 7);
  UT_ASSERT_EQUAL(current.Read(VaultId::AdminFailCount).Value().data[0], 12);
  UT_ASSERT_EQUAL(current.Read(VaultId::AuthRoles).Value().data[kRolesReady], kRolesOperating);
  tpm.EraseEntry(VaultNvIndex(VaultId::AuthRoles));
  SecureStore damaged(tpm);
  UT_ASSERT_FALSE(damaged.Initialize().IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI InterruptedLegacySetup(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  FakeTpm tpm;
  SecureStore legacy(tpm);
  UT_ASSERT_TRUE(legacy.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize] = {17};
  UT_ASSERT_TRUE(legacy.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  SecureStore current(tpm);
  UT_ASSERT_TRUE(current.Initialize() && current.PrepareRoles());
  UT_ASSERT_EQUAL(current.Read(VaultId::AuthRoles).Value().data[kRolesReady], kRolesIncomplete);
  UT_ASSERT_FALSE(current.Write(VaultId::AdminVerifier, data, sizeof(data)).IsOk());
  tpm.EraseEntry(VaultNvIndex(VaultId::JournalSnapshot));
  SecureStore partial(tpm);
  UT_ASSERT_FALSE(partial.Initialize().IsOk());
  return UNIT_TEST_PASSED;
}

} // namespace

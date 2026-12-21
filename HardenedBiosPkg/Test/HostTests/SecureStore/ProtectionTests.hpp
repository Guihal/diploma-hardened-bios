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


} // namespace

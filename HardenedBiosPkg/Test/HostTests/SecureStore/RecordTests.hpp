// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
std::uint32_t Code(HbError error)
{
  return static_cast<std::uint32_t>(error);
}

void Fill(std::uint8_t* data, std::size_t size, std::uint8_t seed)
{
  for (std::size_t i = 0; i < size; ++i) {
    data[i] = static_cast<std::uint8_t>(seed + i);
  }
}

UNIT_TEST_STATUS
EFIAPI
LayoutIsPinned(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  UT_ASSERT_EQUAL(VaultPayloadSize(VaultId::UserVerifier), kSaltSize + kVerifierSize);
  UT_ASSERT_EQUAL(VaultPayloadSize(VaultId::JournalSnapshot), static_cast<std::size_t>(324));
  UT_ASSERT_EQUAL(VaultRecordSize(VaultId::UserVerifier), static_cast<std::size_t>(72));
  UT_ASSERT_EQUAL(VaultNvIndex(VaultId::UserVerifier), 0x01500001U);
  UT_ASSERT_EQUAL(VaultNvIndex(VaultId::PlatformState), 0x01500007U);
  UT_ASSERT_EQUAL(VaultNvIndex(VaultId::LockoutKey), 0x01500008U);
  UT_ASSERT_EQUAL(VaultPayloadSize(VaultId::LockoutKey), static_cast<std::size_t>(32));
  UT_ASSERT_EQUAL(VaultPayloadSize(static_cast<VaultId>(0x1234)), static_cast<std::size_t>(0));
  UT_ASSERT_EQUAL(Crc32("123456789", 9), 0xCBF43926U);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
RoundTripAndGenerations(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  HbResult<void> ready = store.Initialize();
  UT_ASSERT_TRUE(ready.IsOk());

  HbResult<VaultValue> empty = store.Read(VaultId::UserVerifier);
  UT_ASSERT_TRUE(empty.IsOk());
  UT_ASSERT_FALSE(empty.Value().defined);

  std::uint8_t first[kRoleVerifierSize];
  Fill(first, sizeof(first), 1);
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, first, sizeof(first)).IsOk());
  HbResult<VaultValue> readFirst = store.Read(VaultId::UserVerifier);
  UT_ASSERT_TRUE(readFirst.IsOk());
  UT_ASSERT_TRUE(readFirst.Value().defined);
  UT_ASSERT_EQUAL(readFirst.Value().generation, 1U);
  UT_ASSERT_EQUAL(readFirst.Value().size, kRoleVerifierSize);

  std::uint8_t second[kRoleVerifierSize];
  Fill(second, sizeof(second), 9);
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, second, sizeof(second)).IsOk());
  HbResult<VaultValue> readSecond = store.Read(VaultId::UserVerifier);
  UT_ASSERT_TRUE(readSecond.IsOk());
  UT_ASSERT_EQUAL(readSecond.Value().generation, 2U);
  UT_ASSERT_EQUAL(readSecond.Value().data[0], second[0]);

  // Неверная длина payload отвергается до записи.
  UT_ASSERT_FALSE(store.Write(VaultId::UserVerifier, second, 3).IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
RejectsCorruptRecord(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize];
  Fill(data, sizeof(data), 3);
  UT_ASSERT_TRUE(store.Write(VaultId::AdminVerifier, data, sizeof(data)).IsOk());
  tpm.CorruptByte(VaultNvIndex(VaultId::AdminVerifier), kVaultHeaderSize + 1);
  HbResult<VaultValue> read = store.Read(VaultId::AdminVerifier);
  UT_ASSERT_FALSE(read.IsOk());
  UT_ASSERT_EQUAL(Code(read.Error()), Code(HbError::AuthStorageCorrupt));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
UncertainWriteAfterCommit(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize];
  Fill(data, sizeof(data), 1);
  UT_ASSERT_TRUE(store.Write(VaultId::UserFailCount, "", 0).IsOk() == false); // неверный id/payload
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());

  Fill(data, sizeof(data), 2);
  tpm.nextWriteFault = WriteFault::UnknownAfterCommit;
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  HbResult<VaultValue> read = store.Read(VaultId::UserVerifier);
  UT_ASSERT_TRUE(read.IsOk());
  UT_ASSERT_EQUAL(read.Value().generation, 2U);
  UT_ASSERT_FALSE(store.IsWriteBlocked());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
UncertainWriteBeforeCommit(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  std::uint8_t data[kRoleVerifierSize];
  Fill(data, sizeof(data), 1);
  UT_ASSERT_TRUE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());

  Fill(data, sizeof(data), 2);
  tpm.nextWriteFault = WriteFault::UnknownBeforeCommit;
  UT_ASSERT_FALSE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  HbResult<VaultValue> read = store.Read(VaultId::UserVerifier);
  UT_ASSERT_TRUE(read.IsOk());
  UT_ASSERT_EQUAL(read.Value().generation, 1U);
  UT_ASSERT_FALSE(store.IsWriteBlocked());
  return UNIT_TEST_PASSED;
}


} // namespace

/** @file
  Host-тесты M10 SecureStore (U4): формат NV-записи, поколения, разрешение
  неопределённой записи, первичная защита lockoutAuth, закрытие хранилища.

  Ядро хранилища собирается из того же исходного файла, что и в прошивке:
  второй копии логики нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#include <cstddef>
#include <cstdint>

#include <HbSecureStore.hpp>

// Один исходник ядра на прошивку и host-тест (правило двух поверхностей).
#include "../../Modules/M10SecureStore/HbSecureStore.cpp"

#define UNIT_TEST_NAME     "Hardened BIOS secure store"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

namespace {

constexpr std::size_t kMaxNvEntries = 16;
constexpr std::size_t kNvCapacity = 512;

struct NvEntry {
  bool defined = false;
  std::uint32_t index = 0;
  std::size_t size = 0;
  std::uint8_t data[kNvCapacity] = {};
};

enum class WriteFault {
  None,
  UnknownAfterCommit,
  UnknownBeforeCommit,
  NotCommitted,
};

class FakeTpm final : public ITpmBackend {
 public:
  bool available = true;
  std::uint32_t banks = 0x2;
  WriteFault nextWriteFault = WriteFault::None;
  bool failReads = false;
  bool failReadsAfterWrite = false;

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

  HbResult<bool> NvDefined(std::uint32_t nvIndex) override
  {
    return HbResult<bool>::Ok(Find(nvIndex) != nullptr);
  }

  HbResult<void> NvDefine(std::uint32_t nvIndex, std::size_t size) override
  {
    if (Find(nvIndex) != nullptr || size > kNvCapacity || count_ >= kMaxNvEntries) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    NvEntry& entry = entries_[count_++];
    entry.defined = true;
    entry.index = nvIndex;
    entry.size = size;
    for (std::size_t i = 0; i < size; ++i) {
      entry.data[i] = 0xFF; // стёртое состояние TPM
    }
    return HbResult<void>::Ok();
  }

  HbResult<std::size_t> NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size) override
  {
    if (failReads) {
      return HbResult<std::size_t>::Fail(HbError::TpmUnavailable);
    }
    NvEntry* entry = Find(nvIndex);
    if (entry == nullptr || size != entry->size) {
      return HbResult<std::size_t>::Fail(HbError::AuthStorageCorrupt);
    }
    for (std::size_t i = 0; i < size; ++i) {
      data[i] = entry->data[i];
    }
    return HbResult<std::size_t>::Ok(size);
  }

  HbResult<NvWriteOutcome> NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                  std::size_t size) override
  {
    NvEntry* entry = Find(nvIndex);
    if (entry == nullptr || size != entry->size) {
      return HbResult<NvWriteOutcome>::Fail(HbError::AuthStorageCorrupt);
    }
    const WriteFault fault = nextWriteFault;
    nextWriteFault = WriteFault::None;
    if (fault == WriteFault::NotCommitted) {
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::NotCommitted);
    }
    if (fault == WriteFault::UnknownBeforeCommit) {
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
    }
    for (std::size_t i = 0; i < size; ++i) {
      entry->data[i] = data[i];
    }
    if (fault == WriteFault::UnknownAfterCommit) {
      if (failReadsAfterWrite) {
        failReads = true; // исход записи различить нельзя до перезапуска
      }
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
    }
    return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Committed);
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

  NvEntry* Find(std::uint32_t nvIndex)
  {
    for (std::size_t i = 0; i < count_; ++i) {
      if (entries_[i].defined && entries_[i].index == nvIndex) {
        return &entries_[i];
      }
    }
    return nullptr;
  }

  void EraseEntry(std::uint32_t nvIndex)
  {
    NvEntry* entry = Find(nvIndex);
    if (entry != nullptr) {
      entry->defined = false;
    }
  }

  void ResetLockoutAuthToEmpty()
  {
    for (std::size_t i = 0; i < sizeof(lockoutAuth); ++i) {
      lockoutAuth[i] = 0;
    }
    lockoutAuthSize = 0;
  }

  void CorruptByte(std::uint32_t nvIndex, std::size_t offset)
  {
    NvEntry* entry = Find(nvIndex);
    if (entry != nullptr) {
      entry->data[offset] ^= 0x5A;
    }
  }

 private:
  NvEntry entries_[kMaxNvEntries];
  std::size_t count_ = 0;
};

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

UNIT_TEST_STATUS
EFIAPI
LockClosesStore(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  UT_ASSERT_TRUE(store.Lock().IsOk());
  UT_ASSERT_TRUE(store.IsLocked());
  UT_ASSERT_EQUAL(tpm.platformAuthChanges, 1);
  UT_ASSERT_FALSE(store.Read(VaultId::UserVerifier).IsOk());
  std::uint8_t data[kRoleVerifierSize] = {};
  UT_ASSERT_FALSE(store.Write(VaultId::UserVerifier, data, sizeof(data)).IsOk());
  UT_ASSERT_TRUE(store.Lock().IsOk()); // повтор идемпотентен
  return UNIT_TEST_PASSED;
}

} // namespace

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  EFI_STATUS                 Status;
  UNIT_TEST_FRAMEWORK_HANDLE Framework;
  UNIT_TEST_SUITE_HANDLE     Format;
  UNIT_TEST_SUITE_HANDLE     Operations;

  Framework = NULL;
  DEBUG((DEBUG_INFO, "%a v%a\n", UNIT_TEST_NAME, UNIT_TEST_VERSION));

  Status = InitUnitTestFramework(&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "InitUnitTestFramework: %r\n", Status));
    return Status;
  }
  Status = CreateUnitTestSuite(&Format, Framework, "Secure store format", "Store.Format", NULL, NULL);
  if (!EFI_ERROR(Status)) {
    Status = CreateUnitTestSuite(&Operations, Framework, "Secure store operations", "Store.Operations",
                                 NULL, NULL);
  }
  if (EFI_ERROR(Status)) {
    FreeUnitTestFramework(Framework);
    return EFI_OUT_OF_RESOURCES;
  }

  AddTestCase(Format, "record layout is pinned", "Layout", LayoutIsPinned, NULL, NULL, NULL);
  AddTestCase(Operations, "round-trip and generations", "RoundTrip", RoundTripAndGenerations, NULL, NULL, NULL);
  AddTestCase(Operations, "corrupt record is rejected", "Corrupt", RejectsCorruptRecord, NULL, NULL, NULL);
  AddTestCase(Operations, "unknown write after commit is reconciled", "UnknownCommitted",
              UncertainWriteAfterCommit, NULL, NULL, NULL);
  AddTestCase(Operations, "unknown write before commit keeps old", "UnknownNotCommitted",
              UncertainWriteBeforeCommit, NULL, NULL, NULL);
  AddTestCase(Operations, "indeterminate write blocks the next", "WriteBlocked",
              IndeterminateWriteBlocksNextWrite, NULL, NULL, NULL);
  AddTestCase(Operations, "absent TPM and bank mismatch", "TpmState", TpmAbsentAndBankMismatch,
              NULL, NULL, NULL);
  AddTestCase(Operations, "lockoutAuth protected once", "Lockout", LockoutProtectedOnce, NULL, NULL, NULL);
  AddTestCase(Operations, "lockout change resumes after power loss", "LockoutResume",
              ResumesAfterLockoutChange, NULL, NULL, NULL);
  AddTestCase(Operations, "lock closes the store", "Lock", LockClosesStore, NULL, NULL, NULL);

  Status = RunAllTestSuites(Framework);
  FreeUnitTestFramework(Framework);
  return Status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain();
}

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

#define UNIT_TEST_NAME     "Hardened BIOS secure store"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

#include "FakeNv.hpp"
#include "FakeTpm.hpp"
#include "RecordTests.hpp"
#include "ProtectionTests.hpp"
namespace {

UNIT_TEST_STATUS
EFIAPI
LockClosesStore(
  IN UNIT_TEST_CONTEXT  Context
  )
{
  (void)Context;
  FakeTpm tpm;
  SecureStore store(tpm);
  std::uint8_t salt[16] = {};
  UT_ASSERT_FALSE(store.GetRandom(salt, sizeof(salt)).IsOk());
  UT_ASSERT_TRUE(store.Initialize().IsOk());
  std::uint8_t replacement[kLockoutKeySize] = {};
  UT_ASSERT_FALSE(store.Read(VaultId::LockoutKey).IsOk());
  UT_ASSERT_FALSE(store.Write(VaultId::LockoutKey, replacement, sizeof(replacement)).IsOk());
  const auto calls = tpm.randomCalls;
  UT_ASSERT_TRUE(store.GetRandom(salt, sizeof(salt)).IsOk());
  UT_ASSERT_TRUE(store.GetRandom(salt, sizeof(salt)).IsOk());
  UT_ASSERT_EQUAL(tpm.randomCalls, calls + 2);
  UT_ASSERT_FALSE(store.GetRandom(nullptr, sizeof(salt)).IsOk());
  UT_ASSERT_TRUE(store.Lock().IsOk());
  UT_ASSERT_FALSE(store.GetRandom(salt, sizeof(salt)).IsOk());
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

  AddTestCase(Operations, "single commit for both roles", "Atomic", RolesSurviveInterruptedWrite, NULL, NULL, NULL);
  AddTestCase(Operations, "migrate both roles and counters", "Migrate", MigrateRoles, NULL, NULL, NULL);
  AddTestCase(Operations, "incomplete legacy setup", "Interrupted", InterruptedLegacySetup, NULL, NULL, NULL);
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

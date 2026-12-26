/** @file
  Host-тесты ядра M11 KeyEnrollDxe: решение о зачислении ключей Secure Boot.

  Каждый тест проверяет наблюдаемое поведение контракта: чистая платформа
  начинает зачисление в порядке db, dbx, dbt, KEK, PK; продолжение после
  прерывания не переписывает совпавшие записи; конфликт даёт HB-SB-01;
  SetupMode=0 при фазе «начато» запрещает повторную запись; повторный
  SetupMode после завершения останавливает; роли, чужие ключи, CustomMode,
  ошибка чтения TPM и пустой манифест исключают зачисление.
  Собирается и исполняется tools/hb/test.py --suite m11keyenrolldxe
  (входит в --suite all).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#define UNIT_TEST_NAME     "Hardened BIOS M11 KeyEnrollDxe"
#define UNIT_TEST_VERSION  "0.1"

#include "M11KeyEnrollTests.hpp"

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE framework = NULL;
  UNIT_TEST_SUITE_HANDLE enrollSuite = NULL;

  EFI_STATUS status = InitUnitTestFramework(&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = CreateUnitTestSuite(&enrollSuite, framework, "Secure Boot key enrollment", "HbM11", NULL, NULL);
  if (EFI_ERROR(status)) {
    FreeUnitTestFramework(framework);
    return status;
  }

  AddTestCase(enrollSuite, "Clean platform starts enrollment", "m11-clean",
              CleanPlatformStartsEnrollment, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Continuation skips matching keys", "m11-cont-match",
              ContinuationSkipsMatchingKeys, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Continuation writes only missing keys", "m11-cont-write",
              ContinuationWritesOnlyMissingKeys, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Continuation conflict halts", "m11-cont-conflict",
              ContinuationConflictHalts, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Started phase with SetupMode=0 skips", "m11-setup0",
              StartedWithSetupModeZeroSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Started phase with roles skips", "m11-roles", StartedWithRolesSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Completed phase with SetupMode halts", "m11-completed",
              CompletedWithSetupModeHalts, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Rollback requires M7 and never retries", "m11-rollback",
              RollbackUsesJournalOnce, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Other halts do not record violation", "m11-halt-no-violation",
              OtherHaltsDoNotRecordViolation, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Completed phase in normal mode skips", "m11-normal",
              CompletedInNormalModeSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Absent phase with role skips", "m11-role-absent",
              AbsentPhaseWithRoleSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Absent phase with keys skips", "m11-keys-absent",
              AbsentPhaseWithKeysSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Absent phase in normal mode skips", "m11-absent-normal",
              AbsentPhaseInNormalModeSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Custom mode skips", "m11-custom", CustomModeSkips, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "TPM read error excludes enrollment", "m11-tpm",
              TpmReadErrorExcludesEnrollment, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Empty manifest keys refused", "m11-empty-manifest",
              EmptyManifestKeysRefused, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Invalid flag halts", "m11-invalid-flag", InvalidFlagHalts, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Key comparison is byte-for-byte", "m11-key-compare",
              KeyComparisonByteForByte, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Manifest key usability", "m11-key-usable", ManifestKeysUsability, NULL, NULL, NULL);
  AddTestCase(enrollSuite, "Phase value contract", "m11-phase", PhaseValueContract, NULL, NULL, NULL);

  status = RunAllTestSuites(framework);
  FreeUnitTestFramework(framework);
  return status;
}

int
main(
  int   argc,
  char  *argv[]
  )
{
  (void)argc;
  (void)argv;
  return UefiTestMain();
}

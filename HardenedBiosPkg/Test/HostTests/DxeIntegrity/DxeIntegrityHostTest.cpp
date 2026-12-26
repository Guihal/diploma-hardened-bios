/** @file
  Host-тесты ядра M2 DxeIntegrity: структура DXE FV и карта выпуска, тройные
  дайджесты диапазонов, политика Secure Boot в NVRAM и порядок отказов.

  Каждый тест строит реальный байтовый образ FV или набор входов политики и
  проверяет наблюдаемое свойство контракта. Собирается и исполняется
  tools/hb/test.py --suite dxeintegrity (входит в --suite all).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#include <HbErrors.hpp>

#define UNIT_TEST_NAME     "Hardened BIOS M2 DXE integrity"
#define UNIT_TEST_VERSION  "0.1"

#include "DxeFvTests.hpp"
#include "NvramPolicyTests.hpp"

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE framework = NULL;
  UNIT_TEST_SUITE_HANDLE dxeSuite = NULL;
  UNIT_TEST_SUITE_HANDLE policySuite = NULL;

  EFI_STATUS status = InitUnitTestFramework(&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = CreateUnitTestSuite(&dxeSuite, framework, "DXE FV map", "HbDxe", NULL, NULL);
  if (!EFI_ERROR(status)) {
    status = CreateUnitTestSuite(&policySuite, framework, "Secure Boot policy", "HbNvr", NULL, NULL);
  }
  if (EFI_ERROR(status)) {
    FreeUnitTestFramework(framework);
    return status;
  }

  AddTestCase(dxeSuite, "Reference volume accepted", "dxe-ok", AcceptsReferenceVolume, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Wrong range offset", "dxe-offset", RejectsWrongRangeOffset, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Wrong range length", "dxe-length", RejectsWrongRangeLength, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Missing range", "dxe-missing", RejectsMissingRangeEntry, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Extra range", "dxe-extra", RejectsExtraRangeEntry, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Overlapping ranges", "dxe-overlap", RejectsOverlappingRanges, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Range beyond volume", "dxe-bounds", RejectsRangeBeyondVolume, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Duplicate file GUID", "dxe-duplicate", RejectsDuplicateGuid, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Deleted file state", "dxe-state", RejectsDeletedFileState, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Corrupt volume header", "dxe-fv", RejectsCorruptVolumeHeader, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Header length mismatch", "dxe-fvlen", RejectsHeaderLengthMismatch, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Junk in free tail", "dxe-tail", RejectsJunkInFreeTail, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Changed body byte", "dxe-body", RejectsChangedBodyByte, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Each wrong digest", "dxe-digests", RejectsEachWrongDigest, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Changed alignment", "dxe-padding", RejectsChangedPadding, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Map capacity", "dxe-capacity", ChecksMapCapacity, NULL, NULL, NULL);
  AddTestCase(dxeSuite, "Changed header byte", "dxe-header", RejectsChangedHeaderByte, NULL, NULL, NULL);

  AddTestCase(policySuite, "Complete once after full policy verification", "nvr-complete",
              CompletionRequiresFullPolicy, NULL, NULL, NULL);
  AddTestCase(policySuite, "Normal policy", "nvr-ok", AcceptsNormalPolicy, NULL, NULL, NULL);
  AddTestCase(policySuite, "Absent flags = first boot", "nvr-first", AcceptsAbsentFlagsAsFirstBoot, NULL, NULL, NULL);
  AddTestCase(policySuite, "Enrollment in progress", "nvr-enroll", AcceptsEnrollmentInProgress, NULL, NULL, NULL);
  AddTestCase(policySuite, "SetupMode rollback", "nvr-04a", RejectsSetupModeWithVerifiers, NULL, NULL, NULL);
  AddTestCase(policySuite, "SetupMode after completed", "nvr-04b", RejectsSetupModeAfterCompletedEnrollment, NULL, NULL, NULL);
  AddTestCase(policySuite, "CustomMode", "nvr-03", RejectsCustomMode, NULL, NULL, NULL);
  AddTestCase(policySuite, "Rollback wins over custom", "nvr-order1", RollbackWinsOverCustomMode, NULL, NULL, NULL);
  AddTestCase(policySuite, "SecureBoot disabled", "nvr-05a", RejectsSecureBootDisabled, NULL, NULL, NULL);
  AddTestCase(policySuite, "SecureBoot in setup mode", "nvr-05b", RejectsSecureBootEnabledInSetupMode, NULL, NULL, NULL);
  AddTestCase(policySuite, "Keys without phase marker", "nvr-05c", RejectsKeysWithoutPhaseMarker, NULL, NULL, NULL);
  AddTestCase(policySuite, "Invalid flag", "nvr-05d", RejectsInvalidFlag, NULL, NULL, NULL);
  AddTestCase(policySuite, "Each platform key mismatch", "nvr-01", RejectsEachPlatformKeyMismatch, NULL, NULL, NULL);
  AddTestCase(policySuite, "Missing platform key", "nvr-01b", RejectsMissingPlatformKey, NULL, NULL, NULL);
  AddTestCase(policySuite, "dbx mismatch", "nvr-02", RejectsDbxMismatch, NULL, NULL, NULL);
  AddTestCase(policySuite, "Keys mismatch wins over dbx", "nvr-order2", KeysMismatchWinsOverDbx, NULL, NULL, NULL);

  status = RunAllTestSuites(framework);
  FreeUnitTestFramework(framework);
  return status;
}

int
main(
  int argc,
  char* argv[]
  )
{
  (void)argc;
  (void)argv;
  return UefiTestMain();
}

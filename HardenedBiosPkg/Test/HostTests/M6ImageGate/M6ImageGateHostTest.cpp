/** @file
  Host-тесты ядра M6 ImageGate: решение по образу вне прошивки.

  Каждый тест проверяет наблюдаемое свойство контракта: образы прошивки и
  не-образы не трогаются, UKI принимается только при совпадении всех трёх
  дайджестов, нулевой дайджест манифеста не разрешает загрузку.
  Собирается и исполняется tools/hb/test.py --suite m6imagegate
  (входит в --suite all).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#define UNIT_TEST_NAME     "Hardened BIOS M6 ImageGate"
#define UNIT_TEST_VERSION  "0.1"

#include "M6ImageGateTests.hpp"

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE framework = NULL;
  UNIT_TEST_SUITE_HANDLE gateSuite = NULL;

  EFI_STATUS status = InitUnitTestFramework(&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = CreateUnitTestSuite(&gateSuite, framework, "UKI image gate", "HbM6", NULL, NULL);
  if (EFI_ERROR(status)) {
    FreeUnitTestFramework(framework);
    return status;
  }

  AddTestCase(gateSuite, "M5 single load only", "m6-load", MatchesOnlyPendingLoad, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Firmware volume image allowed", "m6-fv", AcceptsFirmwareVolume, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Non-image allowed", "m6-none", AcceptsNonImage, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Matching UKI allowed", "m6-ok", AcceptsMatchingUki, NULL, NULL, NULL);
  AddTestCase(gateSuite, "SHA-256 mismatch denied", "m6-sha256", RejectsSha256Mismatch, NULL, NULL, NULL);
  AddTestCase(gateSuite, "SHA-512 mismatch denied", "m6-sha512", RejectsSha512Mismatch, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Streebog mismatch denied", "m6-streebog", RejectsStreebogMismatch, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Zero manifest digest denied", "m6-zero-expected", RejectsZeroManifestDigest, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Zero actual digest denied", "m6-zero-actual", RejectsZeroActualDigest, NULL, NULL, NULL);
  AddTestCase(gateSuite, "Both zero denied", "m6-zero-both", RejectsBothZero, NULL, NULL, NULL);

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

/** @file
  Дымовой host-тест контракта сборки U1: собирается и запускается tools/hb/test.py --suite smoke.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}
#include <HbBuildProfile.hpp>

#define UNIT_TEST_NAME     "Hardened BIOS smoke"
#define UNIT_TEST_VERSION  "0.1"

STATIC
UNIT_TEST_STATUS
EFIAPI
PflashProfileIsFourMegabytes (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  UT_ASSERT_EQUAL (hb::kPflashSize, 4u * 1024u * 1024u);
  UT_ASSERT_EQUAL (hb::kPflashBlockSize, 0x1000u);
  UT_ASSERT_TRUE (hb::IsSupportedPflashSize (hb::kPflashSize));
  UT_ASSERT_FALSE (hb::IsSupportedPflashSize (hb::kPflashSize - hb::kPflashBlockSize));
  UT_ASSERT_FALSE (hb::IsSupportedPflashSize (0));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
AlignDownKeepsBlocks (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  UT_ASSERT_EQUAL (hb::AlignDown (0x1234u, 0x1000u), 0x1000u);
  UT_ASSERT_EQUAL (hb::AlignDown (0x1000u, 0x1000u), 0x1000u);
  UT_ASSERT_EQUAL (hb::AlignDown (0x0FFFu, 0x1000u), 0x0000u);
  return UNIT_TEST_PASSED;
}

EFI_STATUS
EFIAPI
UefiTestMain (
  VOID
  )
{
  EFI_STATUS                  Status;
  UNIT_TEST_FRAMEWORK_HANDLE  Framework;
  UNIT_TEST_SUITE_HANDLE      BuildProfileTests;

  Framework = NULL;

  DEBUG ((DEBUG_INFO, "%a v%a\n", UNIT_TEST_NAME, UNIT_TEST_VERSION));

  Status = InitUnitTestFramework (&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "InitUnitTestFramework: %r\n", Status));
    return Status;
  }

  Status = CreateUnitTestSuite (&BuildProfileTests, Framework, "Build profile", "Smoke.BuildProfile", NULL, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "CreateUnitTestSuite: %r\n", Status));
    FreeUnitTestFramework (Framework);
    return EFI_OUT_OF_RESOURCES;
  }

  AddTestCase (BuildProfileTests, "pflash profile is 4 MiB", "PflashProfile",
               PflashProfileIsFourMegabytes, NULL, NULL, NULL);
  AddTestCase (BuildProfileTests, "AlignDown keeps whole blocks", "AlignDown",
               AlignDownKeepsBlocks, NULL, NULL, NULL);

  Status = RunAllTestSuites (Framework);
  FreeUnitTestFramework (Framework);
  return Status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain ();
}

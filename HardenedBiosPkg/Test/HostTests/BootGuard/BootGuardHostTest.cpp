/** @file
  Host-тесты ядра M5 BootGuard: структура и обе копии GPT, защитный MBR,
  поиск ESP и разрешающий перечень ESP из манифеста.

  Каждый тест строит реальный байтовый образ GPT или набор элементов ESP и
  проверяет наблюдаемое свойство контракта. Собирается и исполняется
  tools/hb/test.py --suite bootguard (входит в --suite all).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#define UNIT_TEST_NAME     "Hardened BIOS M5 BootGuard"
#define UNIT_TEST_VERSION  "0.1"

#include "GptTests.hpp"
#include "EspAllowListTests.hpp"
#include "SealPolicyTests.hpp"

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE framework = NULL;
  UNIT_TEST_SUITE_HANDLE gptSuite = NULL;
  UNIT_TEST_SUITE_HANDLE espSuite = NULL;
  UNIT_TEST_SUITE_HANDLE sealSuite = NULL;

  EFI_STATUS status = InitUnitTestFramework(&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = CreateUnitTestSuite(&gptSuite, framework, "GPT and MBR", "HbGpt", NULL, NULL);
  if (!EFI_ERROR(status)) {
    status = CreateUnitTestSuite(&espSuite, framework, "ESP allow list", "HbEsp", NULL, NULL);
  }
  if (!EFI_ERROR(status)) {
    status = CreateUnitTestSuite(&sealSuite, framework, "Seal policy", "HbSeal", NULL, NULL);
  }
  if (EFI_ERROR(status)) {
    FreeUnitTestFramework(framework);
    return status;
  }

  AddTestCase(gptSuite, "Valid pair accepted", "gpt-ok", AcceptsValidGptPair, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Bad signature", "gpt-signature", RejectsBadGptSignature, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Bad header CRC", "gpt-header-crc", RejectsBadHeaderCrc, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Bad entries CRC", "gpt-entries-crc", RejectsBadEntriesCrc, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Wrong MyLBA", "gpt-mylba", RejectsWrongMyLba, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Wrong AlternateLBA", "gpt-altlba", RejectsWrongAlternateLba, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Disk GUID differs", "gpt-diskguid", RejectsMismatchedDiskGuid, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Entries differ", "gpt-entries", RejectsMismatchedEntries, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Entry beyond disk", "gpt-bounds", RejectsEntryBeyondDisk, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Single ESP found", "gpt-esp", FindsSingleEsp, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Two ESP rejected", "gpt-esp-two", RejectsTwoEspPartitions, NULL, NULL, NULL);
  AddTestCase(gptSuite, "No ESP rejected", "gpt-esp-none", RejectsMissingEspPartition, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Protective MBR accepted", "mbr-ok", AcceptsProtectiveMbr, NULL, NULL, NULL);
  AddTestCase(gptSuite, "Protective MBR rejected", "mbr-bad", RejectsBadProtectiveMbr, NULL, NULL, NULL);

  AddTestCase(espSuite, "Exact allow list", "esp-ok", AcceptsExactAllowList, NULL, NULL, NULL);
  AddTestCase(espSuite, "Extra item", "esp-extra", RejectsExtraItem, NULL, NULL, NULL);
  AddTestCase(espSuite, "Missing directory", "esp-missing-dir", RejectsMissingDirectory, NULL, NULL, NULL);
  AddTestCase(espSuite, "Missing UKI", "esp-missing-uki", ReportsMissingUki, NULL, NULL, NULL);
  AddTestCase(espSuite, "Wrong attributes", "esp-attrs", RejectsWrongAttributes, NULL, NULL, NULL);
  AddTestCase(espSuite, "Wrong kind", "esp-kind", RejectsWrongKind, NULL, NULL, NULL);
  AddTestCase(espSuite, "Duplicate actual", "esp-duplicate", RejectsDuplicateActual, NULL, NULL, NULL);
  AddTestCase(espSuite, "Non-canonical actual", "esp-path", RejectsNonCanonicalActual, NULL, NULL, NULL);
  AddTestCase(espSuite, "Extra wins over missing UKI", "esp-order", ExtraWinsOverMissingUki, NULL, NULL, NULL);

  AddTestCase(sealSuite, "Export and lock succeed", "seal-ok", SealProceedsOnSuccess, NULL, NULL, NULL);
  AddTestCase(sealSuite, "Copy failure warns", "seal-export", SealWarnsWhenCopyFails, NULL, NULL, NULL);
  AddTestCase(sealSuite, "Corrupt journal halts", "seal-journal", SealHaltsOnCorruptJournal, NULL, NULL, NULL);
  AddTestCase(sealSuite, "Corrupt journal beats lock", "seal-order", SealCorruptJournalBeatsLockFailure, NULL, NULL, NULL);
  AddTestCase(sealSuite, "Lock failure halts", "seal-lock", SealHaltsWhenLockFails, NULL, NULL, NULL);
  AddTestCase(sealSuite, "Verified journal, lock fails", "seal-lock-verified", SealHaltsWhenVerifiedButLockFails, NULL, NULL, NULL);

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

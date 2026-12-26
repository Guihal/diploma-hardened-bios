/** @file
  Host-тесты ядра M9 InventoryGuard: сверка состава аппаратуры с манифестом.

  Каждый тест проверяет наблюдаемое поведение контракта: полное совпадение
  разрешает загрузку, отличие PCI/PCIe даёт HB-HW-01, отличие накопителя —
  HB-HW-02, пустой инвентарь манифеста не разрешает ничего.
  Собирается и исполняется tools/hb/test.py --suite m9inventoryguard
  (входит в --suite all).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#define UNIT_TEST_NAME     "Hardened BIOS M9 InventoryGuard"
#define UNIT_TEST_VERSION  "0.1"

#include "M9InventoryGuardTests.hpp"

EFI_STATUS
EFIAPI
UefiTestMain (
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE  framework;
  UNIT_TEST_SUITE_HANDLE     inventorySuite;

  framework = NULL;
  inventorySuite = NULL;

  EFI_STATUS  status = InitUnitTestFramework (&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR (status)) {
    return status;
  }
  status = CreateUnitTestSuite (&inventorySuite, framework, "Hardware inventory", "HbM9", NULL, NULL);
  if (EFI_ERROR (status)) {
    FreeUnitTestFramework (framework);
    return status;
  }

  AddTestCase (inventorySuite, "Reference composition allowed", "m9-ok", AcceptsReference, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "Order independent", "m9-order", AcceptsOrderIndependent, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "PCI vendor change denied", "m9-pci-vendor", RejectsPciVendorChange, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "PCI subsystem change denied", "m9-pci-subsystem", RejectsPciSubsystemChange, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "PCI device added denied", "m9-pci-added", RejectsPciAdded, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "PCI device removed denied", "m9-pci-removed", RejectsPciRemoved, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "PCI count mismatch denied", "m9-pci-count", RejectsPciCountMismatch, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "ATA/NVMe/SCSI serial identity", "m9-serial", SerialIdentity, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "Disk GUID change denied", "m9-disk-guid", RejectsDiskGuidChange, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "Disk controller change denied", "m9-disk-pci", RejectsDiskControllerChange, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "Disk count mismatch denied", "m9-disk-count", RejectsDiskCountMismatch, NULL, NULL, NULL);
  AddTestCase (inventorySuite, "Empty manifest inventory denied", "m9-empty", RejectsEmptyManifest, NULL, NULL, NULL);

  status = RunAllTestSuites (framework);
  FreeUnitTestFramework (framework);
  return status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  (void)argc;
  (void)argv;
  return UefiTestMain ();
}

/** @file
  M9 InventoryGuard: контроль состава аппаратуры.

  DXE-драйвер устанавливает протокол HB_INVENTORY_GUARD. Проверку запускает
  M5 из PlatformBootManagerAfterConsole после подключения контроллеров и до
  собственных проверок носителя, поэтому M9 реагирует раньше M5 (T-HW-2).
  Источники инвентаря: EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL для PCI/PCIe и
  PassThru или DiskIo для идентификатора накопителя (раздел «Контроль состава
  аппаратуры»).

  Отказ = останов: POST-код 0x8B, HB-HW-01/HB-HW-02 на debugcon, событие в
  журнал M7 (если интерфейс доступен), бесконечный цикл.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "M9InventoryGuardInternal.hpp"

extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}

#include <HbEventCatalog.hpp>
#include <HbInventoryGuard.hpp>
#include <HbJournalDxe.hpp>
#include <HbJournalFormat.hpp>
#include <HbTcg.hpp>

#include "../../Library/HbSecManifestCheck/PlatformManifest.hpp"
#include "M9InventoryGuardCore.hpp"
#include "../M7Journal/TcgEvidence.hpp"

namespace hb::m9 {
void Halt(HbError error, const char* reason)
{
  audit::Failure(error == HbError::HardwareDiskMismatch ? HbEventCode::HardwareDiskChanged
                                                       : HbEventCode::HardwareDeviceChanged, error);
  HbTcgHalt(kPostInventory, HbErrorCode(error), reason);
  CpuDeadLoop();
}

/**
  Сверить состав аппаратуры с манифестом выпуска; при отказе не возвращается.
**/
EFI_STATUS EFIAPI RunInventoryCheck(VOID)
{
  ManifestReader manifest;
  if (!hb::OpenPlatformManifest(manifest)) {
    Halt(HbError::HardwareDeviceMismatch, "manifest");
  }
  const HardwareInventory expected = manifest.Inventory();
  HardwareInventory actual {};
  const auto status = ReadActualInventory(actual);
  if (status != HbError::None) {
    Halt(status, "source");
  }
  DEBUG((DEBUG_INFO, "M9: манифест PCI=%u диск=%u; факт PCI=%u диск=%u\n",
         static_cast<UINTN>(expected.pciCount), static_cast<UINTN>(expected.diskCount),
         static_cast<UINTN>(actual.pciCount), static_cast<UINTN>(actual.diskCount)));
  // Измеряем считанное оборудование, включая случай несовпадения с выпуском.
  EFI_TCG2_PROTOCOL* tcg = nullptr;
  if (!CanonicalizeInventory(actual) ||
      EFI_ERROR(gBS->LocateProtocol(&gEfiTcg2ProtocolGuid, nullptr, reinterpret_cast<VOID**>(&tcg))) ||
      !MeasurePlatform(tcg, SIGNATURE_32('H','B','I','V'), &actual, sizeof(actual))) {
    audit::Stop(HbError::TpmEventLogIncomplete);
  }
  DEBUG((DEBUG_INFO, "M9: PCR6 inventory TCG-OK\n"));
  const InventoryAction action = CompareInventory(expected, actual);
  if (action == InventoryAction::DenyDevice) {
    Halt(HbError::HardwareDeviceMismatch, "pci");
  }
  if (action == InventoryAction::DenyDisk) {
    Halt(HbError::HardwareDiskMismatch, "disk");
  }
  DEBUG((DEBUG_INFO, "M9: состав аппаратуры совпадает с выпуском\n"));
  return EFI_SUCCESS;
}

} // namespace hb::m9

HB_INVENTORY_GUARD mInventoryGuard = {hb::m9::RunInventoryCheck, nullptr};

/**
  Вход DXE-драйвера: опубликовать протокол для маршрута BDS.

  @param[in] ImageHandle  Хэндл образа.
  @param[in] SystemTable  Системная таблица.

  @retval EFI_SUCCESS  Протокол установлен.
**/
extern "C" EFI_STATUS EFIAPI M9InventoryGuardEntry(EFI_HANDLE ImageHandle,
                                                   EFI_SYSTEM_TABLE* SystemTable)
{
  (void)SystemTable;
  EFI_GUID guid = HB_INVENTORY_GUARD_GUID;
  const EFI_STATUS status = gBS->InstallProtocolInterface(
      &ImageHandle, &guid, EFI_NATIVE_INTERFACE, &mInventoryGuard);
  if (EFI_ERROR(status)) {
    return status;
  }
  DEBUG((DEBUG_INFO, "M9: протокол контроля состава установлен\n"));
  return EFI_SUCCESS;
}

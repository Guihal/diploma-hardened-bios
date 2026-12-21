/** @file
  M9 InventoryGuard: контроль состава аппаратуры.

  DXE-драйвер устанавливает протокол HB_INVENTORY_GUARD. Проверку запускает
  M5 из PlatformBootManagerAfterConsole после подключения контроллеров и до
  собственных проверок носителя, поэтому M9 реагирует раньше M5 (T-HW-2).
  Источники инвентаря: EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL для PCI/PCIe и
  BlockIo/DiskIo для идентификатора накопителя (раздел «Контроль состава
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
#include <HbJournalCore.hpp>
#include <HbJournalFormat.hpp>
#include <HbTcg.hpp>

#include "../../Library/HbSecManifestCheck/PlatformManifest.hpp"
#include "M9InventoryGuardCore.hpp"

namespace hb::m9 {
namespace {

EFI_GUID GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  EFI_GUID guid;
  static_assert(sizeof(guid) == sizeof(bytes), "EFI_GUID и Guid: 16 байт");
  CopyMem(&guid, bytes, sizeof(guid));
  return guid;
}

JournalTime ReadRtcTime()
{
  JournalTime out {};
  EFI_TIME time;
  ZeroMem(&time, sizeof(time));
  if (EFI_ERROR(gRT->GetTime(&time, NULL))) {
    return out;
  }
  out.year = time.Year;
  out.month = time.Month;
  out.day = time.Day;
  out.hour = time.Hour;
  out.minute = time.Minute;
  out.second = time.Second;
  out.nanosecond = time.Nanosecond;
  out.timeZone = time.TimeZone;
  out.daylight = time.Daylight;
  return out;
}

/// Записать событие в журнал M7, если его интерфейс уже установлен.
/// Неудача журнала не подменяет отказ по аппаратуре: она только логируется.
void AppendJournal(HbEventCode code)
{
  EFI_GUID journalGuid = GuidFromBytes(kJournalProtocolGuid.bytes);
  JournalProtocol* journal = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&journalGuid, NULL, reinterpret_cast<VOID**>(&journal))) ||
      journal == nullptr || journal->Signature != kJournalProtocolSignature ||
      journal->Journal == nullptr) {
    DEBUG((DEBUG_WARN, "M9: интерфейс журнала M7 недоступен, событие не записано\n"));
    return;
  }
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(code);
  event.subject = JournalSubject::Unspecified;
  event.time = ReadRtcTime();
  event.timeValid = JournalTimeIsValid(event.time);
  const HbResult<void> appended = journal->Journal->Append(event);
  if (!appended) {
    DEBUG((DEBUG_WARN, "M9: запись события в журнал не удалась\n"));
  }
}

} // namespace

void Halt(HbError error, const char* reason)
{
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
  if (!ReadActualInventory(actual)) {
    AppendJournal(HbEventCode::HardwareDeviceChanged);
    Halt(HbError::HardwareDeviceMismatch, "source");
  }
  DEBUG((DEBUG_INFO, "M9: манифест PCI=%u диск=%u; факт PCI=%u диск=%u\n",
         static_cast<UINTN>(expected.pciCount), static_cast<UINTN>(expected.diskCount),
         static_cast<UINTN>(actual.pciCount), static_cast<UINTN>(actual.diskCount)));
  const InventoryAction action = CompareInventory(expected, actual);
  if (action == InventoryAction::DenyDevice) {
    AppendJournal(HbEventCode::HardwareDeviceChanged);
    Halt(HbError::HardwareDeviceMismatch, "pci");
  }
  if (action == InventoryAction::DenyDisk) {
    AppendJournal(HbEventCode::HardwareDiskChanged);
    Halt(HbError::HardwareDiskMismatch, "disk");
  }
  // Успех этапа BDS для таблицы 20; отдельного кода «состав проверен» каталог
  // не содержит (DERIVED: результат этапа, а не изменение).
  AppendJournal(HbEventCode::BootStageBdsOk);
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

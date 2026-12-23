/** @file
  M5 BootGuard: DXE-адаптер маршрута BDS.

  Контракт HB_BOOT_GUARD (OvmfPkg/Include/Protocol/HbBootGuard.h):
  - LockdownBootPaths: отключить альтернативные пути (BootNext, Driver,
    SysPrep, OsRecovery, PlatformRecovery, Key, горячие клавиши, таймаут);
    вызывается при входе драйвера (до кеша BootNext в BdsDxe) и повторно из
    PlatformBootManagerBeforeConsole;
  - CheckBootMedia: MBR/обе копии GPT/ESP и разрешающий перечень ESP;
  - TakeOverBootRoute: удалить перебор загрузочных опций (собственный маршрут);
  - BootUki: после входа прочитать UKI один раз, сигнализировать ReadyToBoot
    один раз, передать единственный буфер в LoadImage с полным путём и пустыми
    аргументами; возврат из UKI или отказ — HB-BOOT-05 без другой опции.

  Отказ = останов: POST-код, HB-код на debugcon, бесконечный цикл.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "BootGuardInternal.hpp"

extern "C" {
#include <Guid/EventGroup.h>
#include <Guid/FileInfo.h>
#include <Guid/GlobalVariable.h>
#include <Library/DevicePathLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiLib.h>
#include <Protocol/HbBootGuard.h>
}

#include <HbJournalCore.hpp>
#include <HbSecureStore.hpp>

namespace hb::m5 {
namespace {

EFI_STATUS EFIAPI LockdownBootPaths(VOID);
EFI_STATUS EFIAPI CheckBootMediaRoute(VOID);
EFI_STATUS EFIAPI TakeOverBootRoute(VOID);
EFI_STATUS EFIAPI BootUki(VOID);

HB_BOOT_GUARD mBootGuard = {LockdownBootPaths, CheckBootMediaRoute, TakeOverBootRoute,
                            BootUki, nullptr};
Context* mContext = nullptr;

void DeleteLoadOptions(EFI_BOOT_MANAGER_LOAD_OPTION_TYPE type)
{
  UINTN count = 0;
  EFI_BOOT_MANAGER_LOAD_OPTION* options = EfiBootManagerGetLoadOptions(&count, type);
  if (options == nullptr) {
    return;
  }
  for (UINTN i = 0; i < count; ++i) {
    EfiBootManagerDeleteLoadOptionVariable(options[i].OptionNumber, type);
  }
  EfiBootManagerFreeLoadOptions(options, count);
}

EFI_GUID GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  EFI_GUID guid;
  CopyMem(&guid, bytes, sizeof(guid));
  return guid;
}

bool AsciiToUnicode(const char* text, CHAR16* out, std::size_t capacity)
{
  std::size_t i = 0;
  for (; text[i] != '\0'; ++i) {
    if (i + 1 >= capacity) {
      return false;
    }
    out[i] = static_cast<CHAR16>(static_cast<unsigned char>(text[i]));
  }
  out[i] = 0;
  return true;
}

EFI_STATUS DeleteVariable16(CHAR16* name, const EFI_GUID* guid)
{
  const EFI_STATUS status = gRT->SetVariable(name, const_cast<EFI_GUID*>(guid), 0, 0, nullptr);
  return status == EFI_NOT_FOUND ? EFI_SUCCESS : status;
}

EFI_STATUS DeleteVariable(const char* name, const EFI_GUID* guid)
{
  CHAR16 name16[32];
  if (!AsciiToUnicode(name, name16, sizeof(name16) / sizeof(name16[0]))) {
    return EFI_INVALID_PARAMETER;
  }
  return DeleteVariable16(name16, guid);
}

// Удаляет нумерованные переменные (OsRecovery####, Key####), которых нет в
// EFI_BOOT_MANAGER_LOAD_OPTION_TYPE этой версии EDK II, по их *Order.
EFI_STATUS DeleteOrderedVariables(const char* orderNameAscii, const char* prefixAscii)
{
  CHAR16 orderName[32];
  CHAR16 prefix[16];
  if (!AsciiToUnicode(orderNameAscii, orderName, sizeof(orderName) / sizeof(orderName[0])) ||
      !AsciiToUnicode(prefixAscii, prefix, sizeof(prefix) / sizeof(prefix[0]))) {
    return EFI_INVALID_PARAMETER;
  }
  UINTN size = 0;
  EFI_STATUS status = gRT->GetVariable(orderName, &gEfiGlobalVariableGuid,
                                      nullptr, &size, nullptr);
  if (status == EFI_NOT_FOUND) {
    return EFI_SUCCESS;
  }
  if (status != EFI_BUFFER_TOO_SMALL || size == 0 || (size % sizeof(UINT16)) != 0) {
    return EFI_DEVICE_ERROR;
  }
  UINT16* order = static_cast<UINT16*>(AllocatePool(size));
  if (order == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }
  status = gRT->GetVariable(orderName, &gEfiGlobalVariableGuid, nullptr, &size, order);
  if (!EFI_ERROR(status)) {
    const std::size_t prefixLength = AsciiStrLen(prefixAscii);
    CHAR16 name[24];
    for (UINTN i = 0; i < size / sizeof(UINT16); ++i) {
      CopyMem(name, prefix, prefixLength * sizeof(CHAR16));
      for (int digit = 0; digit < 4; ++digit) {
        const UINT16 value = static_cast<UINT16>((order[i] >> (4 * (3 - digit))) & 0xF);
        name[prefixLength + digit] = static_cast<CHAR16>(value < 10 ? L'0' + value : L'A' + value - 10);
      }
      name[prefixLength + 4] = 0;
      const EFI_STATUS deleted = DeleteVariable16(name, &gEfiGlobalVariableGuid);
      if (EFI_ERROR(deleted)) {
        status = deleted;
        break;
      }
    }
  }
  FreePool(order);
  if (EFI_ERROR(status)) {
    return status;
  }
  return DeleteVariable16(orderName, &gEfiGlobalVariableGuid);
}

// --- Контракт HB_BOOT_GUARD ------------------------------------------------

EFI_STATUS EFIAPI LockdownBootPaths(VOID)
{
  // BootNext кешируется BdsDxe до PlatformBootManagerBeforeConsole, поэтому
  // удаление обязано произойти ещё при входе драйвера.
  EFI_STATUS status = DeleteVariable("BootNext", &gEfiGlobalVariableGuid);
  if (EFI_ERROR(status)) {
    return status;
  }
  constexpr EFI_BOOT_MANAGER_LOAD_OPTION_TYPE kLockedTypes[] = {
    LoadOptionTypeDriver, LoadOptionTypeSysPrep, LoadOptionTypePlatformRecovery,
  };
  for (const EFI_BOOT_MANAGER_LOAD_OPTION_TYPE type : kLockedTypes) {
    DeleteLoadOptions(type);
  }
  status = DeleteOrderedVariables("OsRecoveryOrder", "OsRecovery");
  if (EFI_ERROR(status)) {
    return status;
  }
  status = DeleteOrderedVariables("KeyOrder", "Key");
  if (EFI_ERROR(status)) {
    return status;
  }
  // Таймаут меню не оставляет альтернативы: маршрут выбирает M5.
  UINT16 timeout = 0;
  CHAR16 timeoutName[16];
  if (!AsciiToUnicode("Timeout", timeoutName, sizeof(timeoutName) / sizeof(timeoutName[0]))) {
    return EFI_INVALID_PARAMETER;
  }
  status = gRT->SetVariable(timeoutName, &gEfiGlobalVariableGuid,
                            EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
                                EFI_VARIABLE_RUNTIME_ACCESS,
                            sizeof(timeout), &timeout);
  if (EFI_ERROR(status)) {
    return status;
  }
  DEBUG((DEBUG_INFO, "M5: альтернативные пути BDS отключены\n"));
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI CheckBootMediaRoute(VOID)
{
  if (mContext == nullptr) {
    Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "no-context");
  }
  return CheckBootMedia(*mContext);
}

EFI_STATUS EFIAPI TakeOverBootRoute(VOID)
{
  DeleteLoadOptions(LoadOptionTypeBoot);
  DeleteLoadOptions(LoadOptionTypeDriver);
  DeleteLoadOptions(LoadOptionTypeSysPrep);
  DeleteLoadOptions(LoadOptionTypePlatformRecovery);
  EFI_STATUS status = DeleteOrderedVariables("OsRecoveryOrder", "OsRecovery");
  if (!EFI_ERROR(status)) {
    status = DeleteOrderedVariables("KeyOrder", "Key");
  }
  if (EFI_ERROR(status)) {
    return status;
  }
  status = DeleteVariable("BootOrder", &gEfiGlobalVariableGuid);
  if (EFI_ERROR(status)) {
    return status;
  }
  DEBUG((DEBUG_INFO, "M5: собственный маршрут BDS, перебор загрузочных опций отключён\n"));
  return EFI_SUCCESS;
}

// --- UKI -------------------------------------------------------------------

EFI_FILE_PROTOCOL* OpenUki(Context& context, CHAR16* path)
{
  if (context.EspRoot == nullptr || !AsciiToUnicode(context.UkiPath, path, kMaxManifestPath)) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "no-esp");
  }
  // Манифест хранит канонический путь с прямыми слэшами, файловый протокол
  // FAT - только с обратными: '/' -> '\' на границе файловой системы.
  for (CHAR16* p = path; *p != 0; ++p) {
    if (*p == L'/') {
      *p = L'\\';
    }
  }
  EFI_FILE_PROTOCOL* file = nullptr;
  if (EFI_ERROR(context.EspRoot->Open(context.EspRoot, &file, path, EFI_FILE_MODE_READ, 0)) ||
      file == nullptr) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "open");
  }
  return file;
}

UINTN UkiSize(EFI_FILE_PROTOCOL* file)
{
  UINTN size = 0;
  EFI_STATUS status = file->GetInfo(file, &gEfiFileInfoGuid, &size, nullptr);
  if (status != EFI_BUFFER_TOO_SMALL || size == 0) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "info-size");
  }
  EFI_FILE_INFO* info = static_cast<EFI_FILE_INFO*>(AllocatePool(size));
  if (info == nullptr) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "info-alloc");
  }
  status = file->GetInfo(file, &gEfiFileInfoGuid, &size, info);
  const UINTN fileSize = info->FileSize;
  FreePool(info);
  if (EFI_ERROR(status) || fileSize == 0 || fileSize > kMaxUkiSize) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "info");
  }
  return fileSize;
}

std::uint8_t* ReadUkiOnce(EFI_FILE_PROTOCOL* file, UINTN size)
{
  std::uint8_t* buffer = static_cast<std::uint8_t*>(AllocatePool(size));
  if (buffer == nullptr) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "alloc");
  }
  UINTN offset = 0;
  while (offset < size) {
    UINTN chunk = size - offset;
    if (EFI_ERROR(file->Read(file, &chunk, buffer + offset)) || chunk == 0) {
      FreePool(buffer);
      Halt(kPostBootUki, HbError::BootUkiMissing, "read");
    }
    offset += chunk;
  }
  return buffer;
}

// Перед передачей управления ОС закрывается доверие: справочная копия журнала
// (M7) пишется до закрытия доступа к хранилищу (M10). Сбой копии при исправном
// основном журнале - предупреждение; сбой журнала или закрытия запрещает запуск.
void SealBeforeStart()
{
  EFI_GUID journalGuid = GuidFromBytes(kJournalProtocolGuid.bytes);
  JournalProtocol* journal = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&journalGuid, nullptr, (VOID**)&journal)) ||
      journal == nullptr || journal->Signature != kJournalProtocolSignature ||
      journal->Journal == nullptr) {
    Halt(kPostBootUki, HbError::JournalCorrupt, "no-journal");
  }
  EFI_GUID storeGuid = GuidFromBytes(kSecureStoreProtocolGuid.bytes);
  SecureStoreProtocol* store = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&storeGuid, nullptr, (VOID**)&store)) ||
      store == nullptr || store->Signature != kSecureStoreProtocolSignature ||
      store->Store == nullptr) {
    Halt(kPostBootUki, HbError::TpmUnavailable, "no-store");
  }

  const HbResult<void> exported = journal->Journal->Export();
  const bool exportSucceeded = static_cast<bool>(exported);
  bool journalVerified = true;
  if (!exportSucceeded) {
    journalVerified = static_cast<bool>(journal->Journal->Verify());
  }
  bool lockSucceeded = false;
  if (exportSucceeded || journalVerified) {
    lockSucceeded = static_cast<bool>(store->Store->Lock());
  }
  switch (hb::bootguard::DecideSeal(exportSucceeded, journalVerified, lockSucceeded)) {
    case hb::bootguard::SealDecision::HaltJournalCorrupt:
      Halt(kPostBootUki, HbError::JournalCorrupt, "export");
      break;
    case hb::bootguard::SealDecision::HaltTpmUnavailable:
      Halt(kPostBootUki, HbError::TpmUnavailable, "lock");
      break;
    case hb::bootguard::SealDecision::WarnExportFailed:
      DEBUG((DEBUG_WARN, "M5-BOOT-SEAL export=%a text=%a journal=ok\n", HbErrorCode(exported.Error()), HbErrorText(exported.Error())));
      DEBUG((DEBUG_INFO, "M5-BOOT-SEAL export=0 lock=1\n"));
      break;
    case hb::bootguard::SealDecision::Proceed:
      DEBUG((DEBUG_INFO, "M5-BOOT-SEAL export=1 lock=1\n"));
      break;
  }
}

EFI_STATUS EFIAPI BootUki(VOID)
{
  Context& context = *mContext;
  CHAR16 path[kMaxManifestPath];
  EFI_FILE_PROTOCOL* file = OpenUki(context, path);
  const UINTN size = UkiSize(file);
  std::uint8_t* buffer = ReadUkiOnce(file, size);
  file->Close(file);

  if (!context.ReadyToBootSignaled) {
    EfiEventGroupSignal(&gEfiEventReadyToBootGuid);
    context.ReadyToBootSignaled = true;
  }
  EFI_DEVICE_PATH_PROTOCOL* filePath = FileDevicePath(context.EspHandle, path);
  if (filePath == nullptr) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "device-path");
  }
  EFI_HANDLE image = nullptr;
  EFI_STATUS status = gBS->LoadImage(FALSE, gImageHandle, filePath, buffer, size, &image);
  FreePool(filePath);
  if (EFI_ERROR(status) || image == nullptr) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "load-image");
  }
  SealBeforeStart();
  if (EFI_ERROR(gBS->StartImage(image, nullptr, nullptr))) {
    Halt(kPostBootUki, HbError::BootUkiMissing, "start-image");
  }
  // Возврат из UKI не даёт права на другую опцию.
  Halt(kPostBootUki, HbError::BootUkiMissing, "returned");
}

} // namespace
} // namespace hb::m5

extern "C" EFI_STATUS EFIAPI M5BootGuardEntry(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE* systemTable)
{
  (void)systemTable;
  hb::m5::mContext = static_cast<hb::m5::Context*>(AllocateZeroPool(sizeof(hb::m5::Context)));
  if (hb::m5::mContext == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }
  hb::m5::mBootGuard.Context = hb::m5::mContext;
  // Ранняя блокировка: BdsDxe кеширует BootNext до BeforeConsole.
  const EFI_STATUS lockdown = hb::m5::LockdownBootPaths();
  if (EFI_ERROR(lockdown)) {
    DEBUG((DEBUG_ERROR, "M5: ранняя блокировка путей: %r\n", lockdown));
  }
  EFI_GUID guid = HB_BOOT_GUARD_GUID;
  const EFI_STATUS status = gBS->InstallProtocolInterface(&imageHandle, &guid,
                                                          EFI_NATIVE_INTERFACE,
                                                          &hb::m5::mBootGuard);
  if (EFI_ERROR(status)) {
    FreePool(hb::m5::mContext);
    hb::m5::mContext = nullptr;
    hb::m5::mBootGuard.Context = nullptr;
  }
  return status;
}

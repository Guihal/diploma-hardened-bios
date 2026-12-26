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
#include <HbUkiLoad.hpp>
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

// Перебор по *Order пропускает отдельные Driver#### и Boot####.
// SetVariable во время перечисления меняет курсор, поэтому удаляем
// только после успешного GetNextVariableName по всему пространству.
struct Option {
  Option* next;
  CHAR16 name[24];
};

bool IsBootOption(const CHAR16* name)
{
  const auto length = StrLen(name);
  if (length <= 4 || length >= 24) {
    return false;
  }
  for (UINTN i = length - 4; i < length; ++i) {
    if (!(name[i] >= '0' && name[i] <= '9') && !(name[i] >= 'a' && name[i] <= 'f') &&
        !(name[i] >= 'A' && name[i] <= 'F')) {
      return false;
    }
  }
  const CHAR16* prefixes[] = { (const CHAR16*)L"Boot", (const CHAR16*)L"Driver", (const CHAR16*)L"SysPrep",
                               (const CHAR16*)L"Key", (const CHAR16*)L"OsRecovery", (const CHAR16*)L"PlatformRecovery" };
  for (const auto* prefix : prefixes) {
    if (StrLen(prefix) == length - 4 && !StrnCmp(name, prefix, length - 4)) {
      return true;
    }
  }
  return false;
}

EFI_STATUS ClearBootOptions()
{
  Option* options = nullptr;
  EFI_GUID guid {};
  UINTN capacity = 256;
  auto* name = static_cast<CHAR16*>(AllocateZeroPool(capacity));
  if (!name) {
    return EFI_OUT_OF_RESOURCES;
  }
  EFI_STATUS status;
  for (;;) {
    UINTN size = capacity;
    status = gRT->GetNextVariableName(&size, name, &guid);
    if (status == EFI_BUFFER_TOO_SMALL && size > capacity && size <= 65536) {
      auto* resized = static_cast<CHAR16*>(ReallocatePool(capacity, size, name));
      if (!resized) {
        status = EFI_OUT_OF_RESOURCES;
        break;
      }
      name = resized;
      capacity = size;
      continue;
    }
    if (EFI_ERROR(status)) {
      break;
    }
    if (CompareGuid(&guid, &gEfiGlobalVariableGuid) && IsBootOption(name)) {
      auto* item = static_cast<Option*>(AllocatePool(sizeof(Option)));
      if (!item) {
        status = EFI_OUT_OF_RESOURCES;
        break;
      }
      item->next = options;
      CopyMem(item->name, name, StrSize(name));
      options = item;
    }
  }
  FreePool(name);
  if (status == EFI_NOT_FOUND) {
    status = EFI_SUCCESS;
  }
  while (options) {
    auto* item = options;
    options = item->next;
    if (!EFI_ERROR(status)) {
      status = DeleteVariable16(item->name, &gEfiGlobalVariableGuid);
    }
    FreePool(item);
  }
  const char* order[] = {"BootOrder", "DriverOrder", "SysPrepOrder", "KeyOrder", "OsRecoveryOrder"};
  for (const auto* variable : order) {
    if (EFI_ERROR(status)) {
      return status;
    }
    status = DeleteVariable(variable, &gEfiGlobalVariableGuid);
  }
  return status;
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
  status = ClearBootOptions();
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
  const EFI_STATUS status = ClearBootOptions();
  if (EFI_ERROR(status)) {
    Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "load-options");
  }
  audit::Boot(HbEventCode::BootStageBdsOk);
  DEBUG((DEBUG_INFO, "M5: собственный маршрут BDS, перебор загрузочных опций отключён\n"));
  return EFI_SUCCESS;
}

// --- UKI -------------------------------------------------------------------

[[noreturn]] void DenyUki(const char* reason)
{
  audit::Boot(HbEventCode::BootUkiDenied, HbError::BootUkiMissing);
  Halt(kPostBootUki, HbError::BootUkiMissing, reason);
}

EFI_FILE_PROTOCOL* OpenUki(Context& context, CHAR16* path)
{
  if (context.EspRoot == nullptr || !AsciiToUnicode(context.UkiPath, path, kMaxManifestPath)) {
    DenyUki("no-esp");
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
    DenyUki("open");
  }
  return file;
}

UINTN UkiSize(EFI_FILE_PROTOCOL* file)
{
  UINTN size = 0;
  EFI_STATUS status = file->GetInfo(file, &gEfiFileInfoGuid, &size, nullptr);
  if (status != EFI_BUFFER_TOO_SMALL || size == 0) {
    DenyUki("info-size");
  }
  EFI_FILE_INFO* info = static_cast<EFI_FILE_INFO*>(AllocatePool(size));
  if (info == nullptr) {
    DenyUki("info-alloc");
  }
  status = file->GetInfo(file, &gEfiFileInfoGuid, &size, info);
  const UINTN fileSize = EFI_ERROR(status) || size < SIZE_OF_EFI_FILE_INFO ? 0 : info->FileSize;
  FreePool(info);
  if (EFI_ERROR(status) || fileSize == 0 || fileSize > kMaxUkiSize) {
    DenyUki("info");
  }
  return fileSize;
}

std::uint8_t* ReadUkiOnce(EFI_FILE_PROTOCOL* file, UINTN size)
{
  std::uint8_t* buffer = static_cast<std::uint8_t*>(AllocatePool(size));
  if (buffer == nullptr) {
    DenyUki("alloc");
  }
  UINTN offset = 0;
  while (offset < size) {
    UINTN chunk = size - offset;
    if (EFI_ERROR(file->Read(file, &chunk, buffer + offset)) || chunk == 0) {
      FreePool(buffer);
      DenyUki("read");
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
  auto* journal = audit::Locate();
  if (!journal) {
    Halt(kPostBootUki, HbError::JournalCorrupt, "no-journal");
  }
  EFI_GUID storeGuid = GuidFromBytes(kSecureStoreProtocolGuid.bytes);
  SecureStoreProtocol* store = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&storeGuid, nullptr, (VOID**)&store)) ||
      store == nullptr || store->Signature != kSecureStoreProtocolSignature ||
      store->Store == nullptr) {
    Halt(kPostBootUki, HbError::TpmUnavailable, "no-store");
  }

  if (!journal->CheckMeasurementComplete()) {
    audit::Stop(HbError::TpmEventLogIncomplete);
  }
  const HbResult<void> exported = journal->Export();
  const bool exportSucceeded = static_cast<bool>(exported);
  bool journalVerified = true;
  if (!exportSucceeded) {
    journalVerified = static_cast<bool>(journal->Verify());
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
    if (EFI_ERROR(EfiEventGroupSignal(&gEfiEventReadyToBootGuid))) {
      DenyUki("ready-to-boot");
    }
    context.ReadyToBootSignaled = true;
  }
  EFI_DEVICE_PATH_PROTOCOL* filePath = FileDevicePath(context.EspHandle, path);
  if (filePath == nullptr) {
    DenyUki("device-path");
  }
  EFI_HANDLE image = nullptr;
  UkiLoad load{buffer, size, filePath, false};
  mBootGuard.Context = &load;
  EFI_STATUS status = gBS->LoadImage(FALSE, gImageHandle, filePath, buffer, size, &image);
  mBootGuard.Context = nullptr;
  FreePool(filePath);
  FreePool(buffer);
  if (status == EFI_SECURITY_VIOLATION || status == EFI_ACCESS_DENIED ||
      (!EFI_ERROR(status) && !load.verified)) {
    audit::Boot(HbEventCode::BootUkiDenied, HbError::BootUkiDigestMismatch);
    Halt(0x8A, HbError::BootUkiDigestMismatch, EFI_ERROR(status) ? "uki-signature" : "uki-unverified");
  }
  if (EFI_ERROR(status) || image == nullptr) {
    DenyUki("load-image");
  }
  audit::Boot(HbEventCode::BootUkiAllowed);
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

  // Ранняя блокировка: BdsDxe кеширует BootNext до BeforeConsole.
  const EFI_STATUS lockdown = hb::m5::LockdownBootPaths();
  if (EFI_ERROR(lockdown)) {
    DEBUG((DEBUG_ERROR, "M5: ранняя блокировка путей: %r\n", lockdown));
    HbTcgHalt(0x88, "HB-BOOT-01", "lockdown");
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

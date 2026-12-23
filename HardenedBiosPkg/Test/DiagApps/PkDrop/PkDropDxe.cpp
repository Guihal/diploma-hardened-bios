/** @file
  PkDrop: удаление ключей Secure Boot через переменные сервисы (только диагностика).

  Стенд передаёт fw_cfg opt/hb/pk-drop=1, иначе драйвер ничего не делает:
  диагностический образ используется и другими проверками, которые не должны
  терять ключи. Драйвер исполняется в DXE до EndOfDxe (политика переменных ещё
  не заблокирована) и выполняет тот же путь, что штатное средство обслуживания
  Secure Boot:

  1. CustomMode=1 (SetSecureBootMode CUSTOM): в Custom Mode при физическом
     присутствии AuthVariableLib разрешает удаление ключей без подписи;
  2. DeleteSecureBootVariables(): time-based auth-оболочка + SetVariable для
     PK, KEK, db, dbx, dbt (порядок и формат принадлежат SecureBootVariableLib);
  3. CustomMode=0: откат NVRAM выглядит как первый вход, без Custom Mode;
  4. останов: стенд сохраняет обновлённый Variable Store для следующего старта.

  Байты Variable Store не правятся, поэтому хранилище остаётся VSS-валидным.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/GlobalVariable.h>
#include <Guid/ImageAuthentication.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/QemuFwCfgLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <UefiSecureBoot.h>
#include <Library/SecureBootVariableLib.h>
}

namespace {

/// Имя fw_cfg-переключателя: стенд включает удаление только для --drop-pk.
constexpr char kFwCfgDropRequest[] = "opt/hb/pk-drop";

bool DropRequested()
{
  FIRMWARE_CONFIG_ITEM item;
  UINTN size = 0;
  if (EFI_ERROR(QemuFwCfgFindFile(kFwCfgDropRequest, &item, &size)) || size == 0 || size > 8) {
    return false;
  }
  CHAR8 value[8] = {};
  QemuFwCfgSelectItem(item);
  QemuFwCfgReadBytes(size, value);
  return value[0] == '1';
}

UINT8 ReadFlag(const CHAR16* name, const EFI_GUID* vendor)
{
  UINT8 value = 0xFF;
  UINTN size = sizeof(value);
  if (EFI_ERROR(gRT->GetVariable(const_cast<CHAR16*>(name), const_cast<EFI_GUID*>(vendor),
                                nullptr, &size, &value)) ||
      size != sizeof(value)) {
    return 0xFF;
  }
  return value;
}

} // namespace

extern "C" EFI_STATUS EFIAPI PkDropEntry(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE* systemTable)
{
  (void)imageHandle;
  (void)systemTable;
  if (!DropRequested()) {
    return EFI_SUCCESS;
  }
  EFI_STATUS status = SetSecureBootMode(CUSTOM_SECURE_BOOT_MODE);
  DEBUG((DEBUG_INFO, "HB-PKDROP custom=%r\n", status));
  if (!EFI_ERROR(status)) {
    status = DeleteSecureBootVariables();
    DEBUG((DEBUG_INFO, "HB-PKDROP delete=%r\n", status));
  }
  const EFI_STATUS restored = SetSecureBootMode(STANDARD_SECURE_BOOT_MODE);
  DEBUG((DEBUG_INFO, "HB-PKDROP restore=%r\n", restored));
  DEBUG((DEBUG_INFO, "HB-PKDROP-DONE ok=%d setup=%u secure=%u custom=%u\n",
         !EFI_ERROR(status) && !EFI_ERROR(restored),
         ReadFlag((const CHAR16*)L"SetupMode", &gEfiGlobalVariableGuid),
         ReadFlag((const CHAR16*)L"SecureBoot", &gEfiGlobalVariableGuid),
         ReadFlag((const CHAR16*)L"CustomMode", &gEfiCustomModeEnableGuid)));
  // Стенд видит кадр и останавливает ВМ; дальнейшая загрузка не нужна.
  CpuDeadLoop();
  return EFI_SUCCESS;
}

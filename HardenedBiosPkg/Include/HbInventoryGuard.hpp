/** @file
  Протокол M9 InventoryGuard для остальных модулей изделия.

  M9InventoryGuardDxe устанавливает протокол при входе. M5 вызывает
  RunInventoryCheck в PlatformBootManagerAfterConsole после подключения
  контроллеров и ДО собственных проверок носителя, поэтому изменение состава
  аппаратуры или идентификатора накопителя обнаруживает M9 (HB-HW-01/02),
  а не M5. Отсутствие протокола в рабочем образе — дефект сборки, а не выбор
  политики.

  POST-код M9 на стандартном порту 0x80: 0x8B (свободен; 0x80 SEC,
  0x81..0x84 TPM, 0x85 M2, 0x86 журнал, 0x87 BDS-guard, 0x88/0x89 M5, 0x8A M6).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <Uefi.h>

#define HB_INVENTORY_GUARD_GUID {0x5c4e8b27, 0x93a1, 0x4f6d, {0xb2, 0x58, 0x0e, 0x71, 0xd4, 0x6c, 0x9a, 0x33}}

#define HB_POST_INVENTORY 0x8B

typedef struct {
  EFI_STATUS (EFIAPI *RunInventoryCheck)(VOID);
  VOID *Context;
} HB_INVENTORY_GUARD;

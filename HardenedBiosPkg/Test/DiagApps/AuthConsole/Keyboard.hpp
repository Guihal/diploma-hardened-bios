// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Protocol/HbConsoleTest.h>
#include <Library/QemuFwCfgLib.h>
}
#include "../../../Modules/M3AuthProvider/Interactive.hpp"

namespace hb {
inline VOID EFIAPI TestKeyboard(VOID* context)
{
  auto& services = *static_cast<AuthServices*>(context);
  const auto outcome = SignIn(services);
  const bool reset = outcome == Outcome::Reset;
  const bool failed = outcome == Outcome::Error;
  const auto title = failed ? u"Вход недоступен" : reset ? u"Пароли сброшены" : u"Вход выполнен";
  const auto detail = failed ? u"Проверьте хранилище и консоль." :
                      reset ? u"Для настройки перезагрузите систему." :
                      outcome == Outcome::User ? u"Пользователь" : u"Администратор";
  const bool drawn = display::Show({title, detail, u"Диагностика завершена", nullptr, false});
  DEBUG((DEBUG_INFO, "AUTH-KEYBOARD %a\n", !drawn || failed ? "failed" :
         reset ? "reset" : outcome == Outcome::User ? "user" : "admin"));
}

inline EFI_STATUS RegisterKeyboard(EFI_HANDLE& handle, AuthServices* services)
{
  FIRMWARE_CONFIG_ITEM item;
  UINTN size = 0;
  if (RETURN_ERROR(QemuFwCfgFindFile("opt/hb/keyboard", &item, &size))) return EFI_SUCCESS;
  EFI_GUID guid = HB_CONSOLE_TEST_GUID;
  static HB_CONSOLE_TEST keyboard{TestKeyboard, nullptr};
  keyboard.Context = services;
  return gBS->InstallProtocolInterface(&handle, &guid, EFI_NATIVE_INTERFACE, &keyboard);
}
} // namespace hb

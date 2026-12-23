/** @file
  Диагностическая консоль M3: исполняет сценарий стенда из fw_cfg.

  Сценарий задаёт только входные данные; все решения принимает настоящее
  ядро HbAuthCore с настоящими M10/M7/M8. Это не второй путь проверки:
  в выпускной сборке файл пуст.

  fw_cfg:
    opt/hb/auth-script             login | provision | reset | change | unlock | end-session
    opt/hb/auth-keys               попытки входа через '|' (или новые пароли)
    opt/hb/auth-release-secret     секрет выпуска
    opt/hb/auth-user-password      пароль пользователя для первичной настройки
    opt/hb/auth-admin-password     пароль администратора для первичной настройки
    opt/hb/auth-role               user | admin
    opt/hb/auth-target             user | admin (для change)

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "AuthConsole.hpp"

#ifdef HB_DIAG_BUILD

extern "C" {
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/QemuFwCfgLib.h>
}

#include <cstddef>
#include <cstdint>

#include <HbErrorText.h>

#include "ScriptInput.hpp"
#include "ScriptLogin.hpp"
#include "ScriptAdmin.hpp"

namespace hb {
void RunAuthConsole(IAuthService& service)
{
  char script[64] = {};
  if (!ReadFwCfgText("opt/hb/auth-script", script, sizeof(script))) {
    return;
  }
  DEBUG((DEBUG_INFO, "AUTH-SCRIPT script=%a\n", script));
  if (AsciiStrCmp(script, "login") == 0) {
    RunLogin(service);
  } else if (AsciiStrCmp(script, "provision") == 0) {
    RunProvision(service);
  } else if (AsciiStrCmp(script, "reset") == 0) {
    RunReset(service);
  } else if (AsciiStrCmp(script, "change") == 0) {
    RunChange(service);
  } else if (AsciiStrCmp(script, "unlock") == 0) {
    RunUnlock(service);
  } else if (AsciiStrCmp(script, "end-session") == 0) {
    RunEndSession(service);
  } else {
    DEBUG((DEBUG_INFO, "AUTH-SCRIPT-UNKNOWN %a\n", script));
  }
}

} // namespace hb

#endif // HB_DIAG_BUILD

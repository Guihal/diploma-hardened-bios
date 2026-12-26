// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "AuthServices.hpp"
#include <HbTcg.hpp>

namespace hb {
// За пределами AuthCore буферы секрета уже очищены. При отказе M7 или
// M10 завершаем путь здесь, до повторного приглашения или записи о выходе.
inline AuthStatus CheckAuthServices(AuthStatus status)
{
  UINT8 post;
  switch (status) {
    case AuthStatus::TpmUnavailable: post = HB_POST_TPM_UNAVAILABLE; break;
    case AuthStatus::TpmBankMismatch: post = HB_POST_TPM_BANK_MISMATCH; break;
    case AuthStatus::TpmEventLogIncomplete: post = HB_POST_TPM_EVENTLOG; break;
    case AuthStatus::TpmAnchorMismatch:
    case AuthStatus::JournalCorrupt: post = 0x86; break;
    default: return status;
  }
  HbTcgHalt(post, BootLoginStatusCode(status), "auth-service");
  for (;;) CpuDeadLoop();
}

enum class Outcome { User, Admin, Reset, Error };

inline bool Cancelled(const ConsoleCredentialIo& io, AuthStatus status)
{
  return status == AuthStatus::AccessDenied && io.next == Navigation::Cancel;
}

// Диагностическая клавиатура и BDS используют один вход и один автомат M4.
inline Outcome SignIn(AuthServices& services)
{
  auto& io = services.console;
  io.active = AuthRole::User;
  io.feedback = AuthStatus::Success;
  for (;;) {
    io.next = Navigation::None;
    auto status = CheckAuthServices(services.core.BootLogin());
    if (status == AuthStatus::Success)
      return services.core.HasAdminSession() ? Outcome::Admin : Outcome::User;
    if (status == AuthStatus::AccessDenied && io.next == Navigation::Reset) {
      io.screen = Screen::Reset;
      status = CheckAuthServices(services.core.ResetInteractive());
      if (status == AuthStatus::AccessDenied && io.next == Navigation::Counters) {
        io.screen = Screen::Counters;
        status = CheckAuthServices(services.core.ResetCountersInteractive());
      }
      if (status == AuthStatus::Success) return Outcome::Reset;
      DEBUG((DEBUG_INFO, "M3-RESET-RETRY status=%a\n", AuthStatusName(status)));
    }
    if (Cancelled(io, status)) io.feedback = AuthStatus::Success;
    else if (status == AuthStatus::NotProvisioned && io.screen != Screen::Login)
      io.feedback = AuthStatus::NotProvisioned;
    else if (DecideBootLogin(status) == BootLoginDecision::Retry) io.feedback = status;
    else return Outcome::Error;
  }
}

inline AuthStatus Setup(AuthServices& services)
{
  auto& io = services.console;
  io.screen = Screen::Setup;
  for (;;) {
    const auto status = CheckAuthServices(services.core.ProvisionInteractive());
    if (status != AuthStatus::NotProvisioned && !Cancelled(io, status) &&
        DecideBootLogin(status) != BootLoginDecision::Retry) return status;
    io.feedback = Cancelled(io, status) ? AuthStatus::Success : status;
    DEBUG((DEBUG_INFO, "M3-SETUP-RETRY status=%a\n", AuthStatusName(status)));
  }
}

enum class AdminCommand { Boot, Logout, Unlock, ChangeUser, ChangeAdmin, Error };

inline AdminCommand AdminMenu(const char16_t* notice)
{
  if (!gST->ConIn || !display::Show({u"Администратор", u"1    Разблокировать пользователя",
        u"Enter   Запустить Linux       Esc   Выйти", notice, false,
        u"2    Сменить пароль пользователя", u"3    Сменить пароль администратора"}))
    return AdminCommand::Error;

  EFI_EVENT timer = nullptr;
  if (EFI_ERROR(gBS->CreateEvent(EVT_TIMER, TPL_CALLBACK, nullptr, nullptr, &timer)))
    return AdminCommand::Error;
  EFI_EVENT events[] = {timer, gST->ConIn->WaitForKey};
  UINTN index = 0;
  AdminCommand command = AdminCommand::Error;
  DEBUG((DEBUG_INFO, "M3-ADMIN-MENU\n"));
  if (!EFI_ERROR(gBS->SetTimer(timer, TimerRelative, 60ULL * 10000000ULL))) {
    while (!EFI_ERROR(gBS->WaitForEvent(2, events, &index))) {
      if (!index) { command = AdminCommand::Logout; break; }
      EFI_INPUT_KEY key{};
      const auto result = gST->ConIn->ReadKeyStroke(gST->ConIn, &key);
      if (result == EFI_NOT_READY) continue;
      if (EFI_ERROR(result)) break;
      if (key.ScanCode == SCAN_ESC || key.UnicodeChar == 0x1B) command = AdminCommand::Logout;
      else if (key.UnicodeChar == CHAR_CARRIAGE_RETURN) command = AdminCommand::Boot;
      else if (key.UnicodeChar == '1') command = AdminCommand::Unlock;
      else if (key.UnicodeChar == '2') command = AdminCommand::ChangeUser;
      else if (key.UnicodeChar == '3') command = AdminCommand::ChangeAdmin;
      else continue;
      break;
    }
  }
  gBS->CloseEvent(timer);
  return command;
}

inline AdminCommand AdminSession(AuthServices& services)
{
  auto& io = services.console;
  const char16_t* notice = nullptr;
  while (services.core.HasAdminSession()) {
    const auto command = AdminMenu(notice);
    if (command == AdminCommand::Boot || command == AdminCommand::Logout || command == AdminCommand::Error)
      return CheckAuthServices(services.core.EndSession()) == AuthStatus::Success ? command : AdminCommand::Error;
    io.screen = Screen::Change;
    io.feedback = AuthStatus::Success;
    const auto status = command == AdminCommand::Unlock ? services.core.UnlockUser() :
      services.core.ChangePasswordInteractive(command == AdminCommand::ChangeUser ?
                                             AuthRole::User : AuthRole::SecurityAdmin);
    CheckAuthServices(status);
    DEBUG((DEBUG_INFO, "M3-ADMIN-RESULT status=%a\n", AuthStatusName(status)));
    if (status == AuthStatus::IdleTimeout || (status != AuthStatus::Success &&
        status != AuthStatus::LengthViolation && !Cancelled(io, status))) {
      if (CheckAuthServices(services.core.EndSession()) != AuthStatus::Success) return AdminCommand::Error;
      return status == AuthStatus::IdleTimeout ? AdminCommand::Logout : AdminCommand::Error;
    }
    notice = status == AuthStatus::Success ? (command == AdminCommand::Unlock ?
             u"Пользователь разблокирован." : u"Пароль изменён.") : display::Feedback(status);
  }
  return AdminCommand::Error;
}
} // namespace hb

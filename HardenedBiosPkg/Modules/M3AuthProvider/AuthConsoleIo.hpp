// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "Display/Prompt.hpp"

namespace hb {
enum class Navigation { None, Switch, Reset, Cancel };

class ConsoleCredentialIo final : public IAuthCredentialIo {
 public:
  Navigation next = Navigation::None;
  AuthStatus feedback = AuthStatus::Success;
  AuthRole active = AuthRole::User;
  bool login = false;
  bool lockdown = false;
#ifdef HB_DIAG_BUILD
  bool scripted = false;
#endif

  void SetPromptMode(bool loginMode, bool lockdownMode) override
  {
    login = loginMode;
    lockdown = lockdownMode;
  }

  void SetFeedback(AuthStatus status) override { feedback = status; }

  AuthRole LoginRole(AuthRole fallback) override { return login ? active : fallback; }

  void SwitchLoginRole() override
  {
    if (login) active = active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
  }

  AuthStatus ReadSecret(AuthRole role, std::uint8_t* out, std::size_t max,
                        std::size_t& outLength) override
  {
    outLength = 0;
    if (!out || !max || !gST->ConIn) return AuthStatus::AccessDenied;
    auto prompt = display::LoginPrompt(role, feedback);
    if (!login && role != AuthRole::ReleaseSecret) {
      prompt.action = u"Задайте новый пароль. От 15 до 64 символов.";
      prompt.hint = u"Enter   Продолжить       Esc   Отмена";
    }
    if (lockdown) {
      // Lockdown запрещает сброс (F9), но смена роли доступна: счётчики ролей
      // раздельные, администратор входит со своей задержкой.
      prompt.hint = u"Tab   Сменить роль";
    }
    if (!display::Show(prompt)) return AuthStatus::AccessDenied;
#ifndef HB_DIAG_BUILD
    DEBUG((DEBUG_INFO, "M3-BOOT-INPUT role=%a\n",
           role == AuthRole::User ? "user" : role == AuthRole::SecurityAdmin ? "admin" : "release"));
#endif
#ifdef HB_DIAG_BUILD
    DEBUG((DEBUG_INFO, "AUTH-INPUT role=%a\n", role == AuthRole::ReleaseSecret ? "reset" :
           role == AuthRole::User ? "user" : "admin"));
#endif
    EFI_EVENT timer = nullptr;
    if (EFI_ERROR(gBS->CreateEvent(EVT_TIMER, TPL_CALLBACK, NULL, NULL, &timer)))
      return AuthStatus::AccessDenied;
    const auto status = Collect(timer, out, max, outLength);
    gBS->CloseEvent(timer);
    return status;
  }

  bool ShowDelay(std::uint32_t seconds) override
  {
#ifdef HB_DIAG_BUILD
    if (scripted) {
      if (seconds == 1 || seconds % 30 == 0)
        DEBUG((DEBUG_INFO, "AUTH-DELAY remaining=%u\n", (UINT32)seconds));
      return false;
    }
#endif
    char16_t line[64] = {};
    UnicodeSPrint((CHAR16*)line, sizeof(line), (CONST CHAR16*)L"Повторный ввод через %u с", (UINT32)seconds);
    auto prompt = display::LoginPrompt(active, AuthStatus::Success);
    prompt.input = false;
    prompt.hint = lockdown ? u"Tab   Сменить роль" : u"Tab   Сменить роль        F9   Сброс паролей";
    prompt.action = line;
    if (!display::Show(prompt) || !gST->ConIn) return true;
    EFI_INPUT_KEY key{};
    return !EFI_ERROR(gST->ConIn->ReadKeyStroke(gST->ConIn, &key)) && Navigate(key);
  }

 private:
  bool Navigate(EFI_INPUT_KEY key)
  {
    // Навигация относится к одному нажатию: старый итог не переносится.
    next = Navigation::None;
    if (key.ScanCode == SCAN_ESC || key.UnicodeChar == 0x001B) next = Navigation::Cancel;
    if (login && key.UnicodeChar == CHAR_TAB) {
      // Вход под Lockdown: владелец переключения роли - консоль, ядро входа
      // запрашивает её через LoginRole.
      if (lockdown) active = active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
      next = Navigation::Switch;
    }
    if (login && !lockdown && key.ScanCode == SCAN_F9) next = Navigation::Reset;
    return next != Navigation::None;
  }

  AuthStatus Collect(EFI_EVENT timer, std::uint8_t* out, std::size_t max, std::size_t& length)
  {
    EFI_EVENT events[] = {gST->ConIn->WaitForKey, timer};
    bool overflow = false;
    for (;;) {
      UINTN index = 0;
      if (EFI_ERROR(gBS->SetTimer(timer, TimerRelative, 60ULL * 10000000ULL)) ||
          EFI_ERROR(gBS->WaitForEvent(2, events, &index))) return AuthStatus::AccessDenied;
      if (index == 1) return AuthStatus::IdleTimeout;
      EFI_INPUT_KEY key{};
      const EFI_STATUS result = gST->ConIn->ReadKeyStroke(gST->ConIn, &key);
      if (result == EFI_NOT_READY) continue;
      if (EFI_ERROR(result) || Navigate(key)) return AuthStatus::AccessDenied;
      if (key.UnicodeChar == CHAR_CARRIAGE_RETURN)
        return overflow ? AuthStatus::LengthViolation : AuthStatus::Success;
      if (key.UnicodeChar == CHAR_BACKSPACE && length) out[--length] = 0;
      if (key.UnicodeChar >= 0x20 && key.UnicodeChar < 0x7F) {
        if (length == max) overflow = true;
        else out[length++] = static_cast<std::uint8_t>(key.UnicodeChar);
      }
    }
  }
};
} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "Display/Prompt.hpp"

namespace hb {
enum class Navigation { None, Switch, Reset, Counters, Cancel };
enum class Screen { Login, Setup, Reset, Counters, Change, Recovery };

class ConsoleCredentialIo final : public IAuthCredentialIo {
 public:
  Navigation next = Navigation::None;
  AuthStatus feedback = AuthStatus::Success;
  AuthRole active = AuthRole::User;
  Screen screen = Screen::Login;
#ifdef HB_DIAG_BUILD
  bool scripted = false;
#endif

  void BeginLogin() override { screen = Screen::Login; }

  void SetFeedback(AuthStatus status) override { feedback = status; }

  AuthRole LoginRole(AuthRole fallback) override { return screen == Screen::Login ? active : fallback; }

  void SwitchLoginRole() override
  {
    if (screen == Screen::Login) active = active == AuthRole::User ? AuthRole::SecurityAdmin : AuthRole::User;
  }

  AuthStatus ReadSecret(AuthRole role, std::uint8_t* out, std::size_t max,
                        std::size_t& outLength) override
  {
    outLength = 0;
    if (!out || !max || !gST->ConIn) return AuthStatus::AccessDenied;
    next = Navigation::None;
    auto prompt = display::LoginPrompt(role, feedback);
    if (screen == Screen::Recovery) {
      prompt = {u"Новая эпоха журнала", u"Сохраните копию. Введите секрет выпуска.",
                u"Enter   Начать новую эпоху       Esc   Отмена"};
    } else if (screen == Screen::Counters) {
      prompt = {u"Сброс счётчиков", u"Введите секрет выпуска. Пароли сохранятся.",
                u"Enter   Сбросить счётчики       Esc   Отмена"};
    } else if (screen == Screen::Setup && role == AuthRole::ReleaseSecret) {
      prompt = {u"Первая настройка", u"Введите секрет выпуска. Ввод скрыт.",
                u"Шаг 1 из 3       Enter   Продолжить", display::Feedback(feedback)};
    } else if (screen == Screen::Setup || screen == Screen::Change) {
      prompt.action = u"Задайте новый пароль. От 15 до 64 символов.";
      prompt.hint = screen == Screen::Change ? u"Enter   Сохранить       Esc   Отмена" :
                    role == AuthRole::User ? u"Шаг 2 из 3       Enter   Далее       Esc   Отмена" :
                    u"Шаг 3 из 3       Enter   Сохранить и перезапустить";
    }
    if (!display::Show(prompt)) return AuthStatus::AccessDenied;
#ifndef HB_DIAG_BUILD
    const auto* stage = screen == Screen::Login ? "BOOT" : screen == Screen::Setup ? "SETUP" :
                        screen == Screen::Change ? "CHANGE" : screen == Screen::Recovery ? "RECOVERY" :
                        screen == Screen::Counters ? "COUNTERS" : "RESET";
    DEBUG((DEBUG_INFO, "M3-%a-INPUT role=%a\n", stage,
           role == AuthRole::ReleaseSecret ? "release" : AuthRoleName(role)));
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
    // Переполнение при вводе секрета выпуска равно отказу пустого ввода.
    // Это не пароль роли, и подсказка о 15–64 символах здесь неприменима.
    if (role == AuthRole::ReleaseSecret && status == AuthStatus::LengthViolation) {
      outLength = 0;
      return AuthStatus::Success;
    }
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
    auto prompt = display::LoginPrompt(active, feedback);
    prompt.input = false;
    prompt.hint = u"Tab   Сменить роль        F9   Сброс паролей";
    prompt.action = line;
    if (!display::Show(prompt) || !gST->ConIn) return true;
    EFI_INPUT_KEY key{};
    // Ввод во время задержки не попадает в следующее приглашение.
    for (unsigned i = 0; i < 128; ++i) {
      const auto status = gST->ConIn->ReadKeyStroke(gST->ConIn, &key);
      if (status == EFI_NOT_READY) break;
      if (EFI_ERROR(status) || Navigate(key)) return true;
    }
    return false;
  }

 private:
  bool Navigate(EFI_INPUT_KEY key)
  {
    // Навигация относится к одному нажатию: старый итог не переносится.
    next = Navigation::None;
    if (key.ScanCode == SCAN_ESC || key.UnicodeChar == 0x001B) next = Navigation::Cancel;
    if (screen == Screen::Login && key.UnicodeChar == CHAR_TAB) {
      SwitchLoginRole();
      next = Navigation::Switch;
    }
    if (screen == Screen::Login && key.ScanCode == SCAN_F9) next = Navigation::Reset;
    if (screen == Screen::Reset && key.ScanCode == SCAN_F8) next = Navigation::Counters;
    return next != Navigation::None;
  }

  AuthStatus Collect(EFI_EVENT timer, std::uint8_t* out, std::size_t max, std::size_t& length)
  {
    EFI_EVENT events[] = {gST->ConIn->WaitForKey, timer};
    std::size_t overflow = 0;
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
      if (key.UnicodeChar == CHAR_BACKSPACE) {
        if (overflow) --overflow;
        else if (length) out[--length] = 0;
      }
      if (key.UnicodeChar >= 0x20 && key.UnicodeChar < 0x7F) {
        if (length == max) ++overflow;
        else out[length++] = static_cast<std::uint8_t>(key.UnicodeChar);
      }
    }
  }
};
} // namespace hb

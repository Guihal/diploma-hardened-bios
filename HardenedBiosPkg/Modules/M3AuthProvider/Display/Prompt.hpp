// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "Canvas.hpp"

namespace hb::display {

struct Prompt {
  const char16_t* title;
  const char16_t* action;
  const char16_t* hint;
  const char16_t* notice = nullptr;
  bool input = true;
  const char16_t* line2 = nullptr;
  const char16_t* line3 = nullptr;
};

inline bool Show(const Prompt& prompt)
{
  Canvas c;
  if (!c.Open()) return false;
  if (gST->ConOut) gST->ConOut->EnableCursor(gST->ConOut, FALSE);
  const UINTN margin = c.width / 14;
  const UINTN top = c.height / 12;
  const UINTN x = c.width > 840 ? (c.width - 660) / 2 : margin;
  const UINTN y = (c.height - 196) / 2;
  for (UINTN i = 0; i < 3; ++i) {
    c.Rect(margin + i * 7, top + 12 - i * 4, 4, 12 + i * 4, focus);
  }
  c.Text(margin + 34, top, u"Защищённая загрузка", ink);
  c.Text(c.width - margin - 47, top, u"БСВВ", muted);
  c.Text(x, y, prompt.title, ink, true);
  c.Text(x, y + 74, prompt.action, muted);
  if (prompt.line2) c.Text(x, y + 108, prompt.line2, muted);
  if (prompt.line3) c.Text(x, y + 142, prompt.line3, muted);
  if (prompt.input) {
    c.Rect(x, y + 127, 2, 24, focus);
    c.Rect(x, y + 164, c.width - 2 * x, 2, focus);
  }
  if (prompt.notice) c.Text(x, y + 183, prompt.notice, warning);
  const UINTN bottom = c.height - top - 26;
  c.Rect(margin, bottom - 19, c.width - 2 * margin, 1, divider);
  c.Text(margin, bottom, prompt.hint, muted);
  return c.Present();
}

inline const char16_t* Feedback(AuthStatus status)
{
  switch (status) {
    case AuthStatus::UserLockedOut: return u"HB-AUTH-04   Пользователь заблокирован.";
    case AuthStatus::IdleTimeout: return u"Время ожидания истекло. Повторите ввод.";
    case AuthStatus::InvalidSecret: return u"Неверный пароль. Повторите ввод.";
    case AuthStatus::LengthViolation: return u"Допустимая длина пароля — от 15 до 64 символов.";
    case AuthStatus::NotProvisioned: return u"Секрет выпуска не принят. Данные сохранены.";
    default: return nullptr;
  }
}

inline Prompt LoginPrompt(AuthRole role, AuthStatus status)
{
  if (role == AuthRole::ReleaseSecret)
    return {u"Сброс паролей", u"Секрет выпуска для сброса паролей и счётчиков.",
            u"Enter   Сброс     F8   Только счётчики     Esc   Отмена"};
  return {role == AuthRole::User ? u"Пользователь" : u"Администратор",
          u"Введите пароль. Символы скрыты.",
          u"Enter   Войти      Tab   Роль      F9   Сброс паролей", Feedback(status)};
}
} // namespace hb::display

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "VarStore.hpp"
#include <iostream>
#include <string_view>
#include <sys/ioctl.h>
#include <unistd.h>

namespace reader {
// В минимальном rootfs нет базы локалей. Проверяем UTF-8 и разрываем строки
// только между символами, в том числе в путях из недоверенного образа VARS.
inline char32_t nextCharacter(std::string_view &text) {
  constexpr auto invalid = "Некорректный UTF-8 в журнале";
  auto lead = static_cast<unsigned char>(text.front());
  text.remove_prefix(1);
  if (lead < 128)
    return lead;
  require(lead >= 0xc2 && lead <= 0xf4, invalid);
  size_t extra = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
  require(text.size() >= extra, invalid);
  char32_t c = lead & (0x3f >> extra);
  for (size_t i = 0; i < extra; ++i) {
    auto b = static_cast<unsigned char>(text[i]);
    require((b & 0xc0) == 0x80, invalid);
    c = (c << 6) | (b & 0x3f);
  }
  text.remove_prefix(extra);
  require((extra < 2 || c >= 0x800) && (extra < 3 || c >= 0x10000) &&
              !(c >= 0xd800 && c <= 0xdfff) && c <= 0x10ffff, invalid);
  return c;
}

inline void validateText(std::string_view text) {
  while (!text.empty()) {
    auto c = nextCharacter(text);
    require(c >= 32 && !(c >= 127 && c <= 159) && !(c >= 0x2028 && c <= 0x202e) &&
                !(c >= 0x2066 && c <= 0x2069), "Управляющий символ в тексте");
  }
}

inline std::string_view row(std::string_view &text, size_t columns) {
  auto rest = text;
  size_t cut = 0;
  while (!rest.empty()) {
    auto before = rest;
    auto c = nextCharacter(rest);
    if (c == '\n') {
      cut = text.size() - before.size();
      break;
    }
    // Русский текст, латиница и знаки пунктуации помещаются в одну ячейку.
    size_t width = c < 0x1100 || (c >= 0x2000 && c <= 0x206f) ? 1 : 2;
    if (width > columns) {
      rest = before;
      break;
    }
    columns -= width;
    if (c == ' ')
      cut = text.size() - rest.size();
  }
  if (rest.empty() && text.back() != '\n')
    cut = text.size();
  if (!cut && text.front() != '\n')
    cut = text.size() - rest.size();
  auto result = text.substr(0, cut);
  text.remove_prefix(cut);
  if (text.starts_with('\n'))
    text.remove_prefix(1);
  return result;
}

inline void display(std::string_view text) {
  if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
    std::cout << text << std::flush;
    return;
  }
  while (!text.empty()) {
    winsize size{};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);
    int rows = size.ws_row ? std::max(1, size.ws_row - 3) : 21;
    int columns = size.ws_col ? std::max(2, size.ws_col - 1) : 79;
    std::cout << "\033[2J\033[H";
    while (!text.empty() && rows-- > 0)
      std::cout << row(text, columns) << '\n';
    std::cout << (text.empty() ? "\nEnter   Выход" : "\nEnter   Далее    q + Enter   Выход") << std::flush;
    if (!std::cout) return;
    std::string reply;
    if (!std::getline(std::cin, reply) || reply == "q" || reply == "Q")
      break;
  }
}
} // namespace reader

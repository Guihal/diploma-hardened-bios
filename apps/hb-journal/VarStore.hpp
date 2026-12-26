// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <HbJournalFormat.hpp>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <span>
#include <stdexcept>
#include <vector>

namespace reader {
using Bytes = std::span<const uint8_t>;

inline void require(bool valid, const char *message) {
  if (!valid)
    throw std::runtime_error(message);
}

inline std::vector<uint8_t> readFile(const std::string &path, size_t limit) {
  std::ifstream in(path, std::ios::binary);
  require(in.good(), "Нет файла журнала или доступа к нему");
  std::vector<uint8_t> data(limit + 1);
  in.read(reinterpret_cast<char *>(data.data()), data.size());
  require(in.eof() && !in.bad(), "Ошибка чтения или превышен размер тома");
  data.resize(in.gcount());
  return data;
}

inline uint64_t number(Bytes data, size_t offset, size_t size = 4) {
  require(offset <= data.size() && size <= data.size() - offset, "Усечён заголовок");
  uint64_t value = 0;
  for (size_t i = 0; i < size; ++i)
    value |= uint64_t(data[offset + i]) << (8 * i);
  return value;
}

// MdeModulePkg/Include/Guid/VariableFormat.h, authenticated store в OVMF X64.
inline Bytes store(Bytes fd) {
  constexpr uint8_t systemNv[] = {0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c,
                                  0xa9, 0x85, 0x27, 0x47, 7,    0x5b, 0x4f, 0x50};
  constexpr uint8_t auth[] = {0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43,
                              0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92};
  size_t header = number(fd, 48, 2);
  require(header >= 64 && header % 4 == 0 && header <= fd.size() && fd.size() - header >= 28 &&
              number(fd, 32, 8) == fd.size() && number(fd, 40) == 0x4856465f &&
              !memcmp(fd.data() + 16, systemNv, 16),
          "Неверный том OVMF");
  unsigned sum = 0;
  for (size_t i = 0; i < header; i += 2)
    sum += number(fd, i, 2);
  auto vars = fd.subspan(header);
  size_t size = number(vars, 16);
  require(!(sum & 65535) && !memcmp(vars.data(), auth, 16) && number(vars, 20, 2) == 0xfe5a && size >= 28 &&
              size <= vars.size(),
          "Повреждён заголовок хранилища");
  return vars.subspan(28, size - 28);
}

inline Bytes original(Bytes fd) {
  Bytes vars = store(fd), found;
  std::u16string name;
  for (char c : hb::kJournalVariableName)
    name.push_back(c);
  while (!vars.empty() && vars.front() != 0xff) {
    require(vars.size() >= 60 && number(vars, 0, 2) == 0x55aa && !vars[3], "Повреждён заголовок переменной");
    // Добавлена, удаляется или удалена. Незавершённая запись заголовка
    // не даёт безопасно определить границу следующей переменной.
    require(vars[2] >= 0x3c && vars[2] <= 0x3f, "Неверное состояние переменной");
    size_t names = number(vars, 36), size = number(vars, 40);
    size_t next = (60 + names + size + 3) & ~size_t(3);
    require(names >= 2 && !(names % 2) && next <= vars.size() && !number(vars, 58 + names, 2),
            "Неверные границы переменной");
    for (size_t i = 0; i + 2 < names; i += 2)
      require(number(vars, 60 + i, 2) != 0, "Встроенный ноль в имени переменной");
    if (vars[2] == 0x3f && names == name.size() * 2 && !memcmp(vars.data() + 60, name.data(), names) &&
        !memcmp(vars.data() + 44, hb::kJournalVariableGuid.bytes, 16)) {
      require(found.empty() && number(vars, 4) == 3 && size == hb::kJournalRingSize,
              "Дубликат или неверные атрибуты HbJournal");
      found = vars.subspan(60 + names, size);
    }
    vars = vars.subspan(next);
  }
  require(std::ranges::all_of(vars, [](auto b) { return b == 255; }), "Неверный конец хранилища");
  require(!found.empty(), "Нет действующей HbJournal");
  return found;
}

inline std::string exportName() {
  std::string name = hb::kJournalExportVariableName;
  for (int i : {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}) {
    if (i == 3 || i == 5 || i == 7 || i == 8 || i == 10)
      name += '-';
    char hex[3];
    snprintf(hex, sizeof hex, "%02x", hb::kJournalVariableGuid.bytes[i]);
    name += hex;
  }
  return name;
}
} // namespace reader

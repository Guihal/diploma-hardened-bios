// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <cstddef>
#include <cstdint>

namespace hb {
namespace release_detail {

// Минимальный разборщик JSON без выделения памяти: спецификация выпуска плоская,
// строки ASCII, числа беззнаковые и канонические (без ведущих нулей). Всё, что
// выходит за этот формат, — отказ.
class Reader final {
 public:
  Reader(const char* data, std::size_t size) : p_(data), end_(data + size) {}

  bool Ok() const { return ok_; }
  bool Done() const
  {
    Reader copy = *this;
    copy.SkipSpace();
    return copy.ok_ && copy.p_ == copy.end_;
  }

  void Fail() { ok_ = false; }

  bool SkipSpace()
  {
    while (ok_ && p_ < end_ && (*p_ == ' ' || *p_ == '\n' || *p_ == '\r' || *p_ == '\t')) {
      ++p_;
    }
    return ok_;
  }

  bool Consume(char expected)
  {
    SkipSpace();
    if (!ok_ || p_ >= end_ || *p_ != expected) {
      return FailValue();
    }
    ++p_;
    return true;
  }

  bool Peek(char& value)
  {
    SkipSpace();
    if (!ok_ || p_ >= end_) {
      return FailValue();
    }
    value = *p_;
    return true;
  }

  // Строка в ASCII с поддержкой базовых escape-последовательностей.
  bool String(char* out, std::size_t capacity)
  {
    if (!Consume('"') || capacity == 0) {
      return false;
    }
    std::size_t length = 0;
    while (ok_ && p_ < end_) {
      char value = *p_++;
      if (value == '"') {
        out[length] = '\0';
        return true;
      }
      if (value == '\\') {
        if (p_ >= end_) {
          return FailValue();
        }
        value = *p_++;
        switch (value) {
          case '"': case '\\': case '/': break;
          case 'n': value = '\n'; break;
          case 'r': value = '\r'; break;
          case 't': value = '\t'; break;
          // \uXXXX в спецификации выпуска не используется: имена и пути ASCII.
          default: return FailValue();
        }
      }
      if (static_cast<unsigned char>(value) < 0x20 || length + 1 >= capacity) {
        return FailValue();
      }
      out[length++] = value;
    }
    return FailValue();
  }

  // Каноническое беззнаковое число: "0" или цифра 1-9 и далее цифры.
  // Ведущий ноль ("015") отвергается: у одного значения одно представление.
  bool U64(std::uint64_t& value)
  {
    SkipSpace();
    if (!ok_ || p_ >= end_ || *p_ < '0' || *p_ > '9') {
      return FailValue();
    }
    if (*p_ == '0' && p_ + 1 < end_ && p_[1] >= '0' && p_[1] <= '9') {
      return FailValue();
    }
    value = 0;
    while (p_ < end_ && *p_ >= '0' && *p_ <= '9') {
      const std::uint64_t digit = static_cast<std::uint64_t>(*p_ - '0');
      if (value > (UINT64_MAX - digit) / 10) {
        return FailValue();
      }
      value = value * 10 + digit;
      ++p_;
    }
    return true;
  }

  bool U32(std::uint32_t& value)
  {
    std::uint64_t wide = 0;
    if (!U64(wide) || wide > UINT32_MAX) {
      return FailValue();
    }
    value = static_cast<std::uint32_t>(wide);
    return true;
  }

  bool U16(std::uint16_t& value)
  {
    std::uint32_t wide = 0;
    if (!U32(wide) || wide > UINT16_MAX) {
      return FailValue();
    }
    value = static_cast<std::uint16_t>(wide);
    return true;
  }

  bool U8(std::uint8_t& value)
  {
    std::uint32_t wide = 0;
    if (!U32(wide) || wide > UINT8_MAX) {
      return FailValue();
    }
    value = static_cast<std::uint8_t>(wide);
    return true;
  }

  // Шестнадцатеричная строка: ровно capacity байт.
  bool HexFixed(std::uint8_t* out, std::size_t capacity)
  {
    std::size_t length = 0;
    if (!Hex(out, capacity, length)) {
      return false;
    }
    return length == capacity ? true : FailValue();
  }

  // Шестнадцатеричная строка: чётная длина, не больше capacity байт.
  bool Hex(std::uint8_t* out, std::size_t capacity, std::size_t& length)
  {
    if (!Consume('"')) {
      return false;
    }
    length = 0;
    int high = -1;
    while (ok_ && p_ < end_) {
      const char value = *p_++;
      if (value == '"') {
        return high < 0;
      }
      const int digit = HexDigit(value);
      if (digit < 0) {
        return FailValue();
      }
      if (high < 0) {
        high = digit;
      } else {
        if (length >= capacity) {
          return FailValue();
        }
        out[length++] = static_cast<std::uint8_t>((high << 4) | digit);
        high = -1;
      }
    }
    return FailValue();
  }

 private:
  static bool FailValue() { return false; }
  static int HexDigit(char value)
  {
    if (value >= '0' && value <= '9') {
      return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
      return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
      return value - 'A' + 10;
    }
    return -1;
  }

  const char* p_;
  const char* end_;
  bool ok_ = true;
};

} // namespace release_detail
} // namespace hb

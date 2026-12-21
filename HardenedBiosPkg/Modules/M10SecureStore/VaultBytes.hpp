// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <HbSecureStore.hpp>
namespace hb {
namespace {
// Затирание секрета, устойчивое к удалению «мёртвой» записи оптимизатором.
inline void WipeBytes(void* data, std::size_t size)
{
  volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = 0;
  }
}

inline void CopyBytes(std::uint8_t* target, const std::uint8_t* source, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    target[i] = source[i];
  }
}

inline bool EqualBytes(const std::uint8_t* left, const std::uint8_t* right, std::size_t size)
{
  std::uint8_t difference = 0;
  for (std::size_t i = 0; i < size; ++i) {
    difference |= static_cast<std::uint8_t>(left[i] ^ right[i]);
  }
  return difference == 0;
}

// Свежесозданный NV-индекс TPM читается как стёртая память (0xFF): записи ещё нет.
inline bool IsErased(const std::uint8_t* data, std::size_t size)
{
  std::uint8_t combined = 0xFF;
  for (std::size_t i = 0; i < size; ++i) {
    combined &= data[i];
  }
  return combined == 0xFF;
}

inline void PutU16(std::uint8_t* out, std::uint16_t value)
{
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}

inline void PutU32(std::uint8_t* out, std::uint32_t value)
{
  for (int i = 0; i < 4; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline std::uint16_t GetU16(const std::uint8_t* in)
{
  return static_cast<std::uint16_t>(in[0] | (in[1] << 8));
}

inline std::uint32_t GetU32(const std::uint8_t* in)
{
  std::uint32_t value = 0;
  for (int i = 3; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

} // namespace
} // namespace hb

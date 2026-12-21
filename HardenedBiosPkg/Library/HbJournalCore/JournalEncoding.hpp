// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <HbJournalFormat.hpp>

namespace hb {

namespace {

inline void CopyBytes(std::uint8_t* target, const std::uint8_t* source, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    target[i] = source[i];
  }
}

inline void PutU16(std::uint8_t* out, std::uint16_t value)
{
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}

inline std::uint16_t GetU16(const std::uint8_t* in)
{
  return static_cast<std::uint16_t>(in[0] | (static_cast<std::uint16_t>(in[1]) << 8));
}

inline void PutU32(std::uint8_t* out, std::uint32_t value)
{
  for (int i = 0; i < 4; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline std::uint32_t GetU32(const std::uint8_t* in)
{
  std::uint32_t value = 0;
  for (int i = 3; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

inline void PutU64(std::uint8_t* out, std::uint64_t value)
{
  for (int i = 0; i < 8; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline std::uint64_t GetU64(const std::uint8_t* in)
{
  std::uint64_t value = 0;
  for (int i = 7; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

inline void EncodeTime(std::uint8_t* out, const JournalTime& time)
{
  PutU16(out + 0, time.year);
  out[2] = time.month;
  out[3] = time.day;
  out[4] = time.hour;
  out[5] = time.minute;
  out[6] = time.second;
  out[7] = time.pad1;
  PutU32(out + 8, time.nanosecond);
  PutU16(out + 12, static_cast<std::uint16_t>(time.timeZone));
  out[14] = time.daylight;
  out[15] = time.pad2;
}

inline JournalTime DecodeTime(const std::uint8_t* in)
{
  JournalTime time;
  time.year = GetU16(in + 0);
  time.month = in[2];
  time.day = in[3];
  time.hour = in[4];
  time.minute = in[5];
  time.second = in[6];
  time.pad1 = in[7];
  time.nanosecond = GetU32(in + 8);
  time.timeZone = static_cast<std::int16_t>(GetU16(in + 12));
  time.daylight = in[14];
  time.pad2 = in[15];
  return time;
}

} // namespace

} // namespace hb

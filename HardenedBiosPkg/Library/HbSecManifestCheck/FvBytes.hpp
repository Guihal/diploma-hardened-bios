// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbSecCheckCore.hpp"

namespace hb {
namespace {
// --- Пределы и константы формата --------------------------------------------

constexpr std::uint32_t kFvSignature = 0x4856465Fu; // '_FVH'
constexpr std::size_t   kFvHeaderSize = 56;
constexpr std::size_t   kFfsHeaderSize = 24;
constexpr std::size_t   kFfsHeader2Size = 32;
constexpr std::size_t   kSectionHeaderSize = 4;
constexpr std::size_t   kSection2HeaderSize = 8;
constexpr std::uint32_t kSection2Marker = 0xFFFFFFu;
constexpr std::uint8_t  kFfsAttributeLargeFile = 0x01;
constexpr std::size_t   kMaxFvSize = 32u * 1024u * 1024u;

constexpr std::uint8_t kFileTypeFreeform = 0x02;
constexpr std::uint8_t kFileTypeFvImage = 0x0B;
constexpr std::uint8_t kSectionGuided = 0x02;
constexpr std::uint8_t kSectionRaw = 0x19;

// GUID в байтовом порядке EFI_GUID (Data1/Data2/Data3 little-endian).
constexpr std::uint8_t kFvMainFileGuid[16] = {
  0x93, 0xFD, 0x21, 0x9E, 0x72, 0x9C, 0x15, 0x4C,
  0x8C, 0x4B, 0xE7, 0x7F, 0x1D, 0xB2, 0xD7, 0x92,
};
constexpr std::uint8_t kGuidedSectionGuid[16] = {
  0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42,
  0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF,
};

// --- Чтение little-endian с уже проверенными границами ---------------------

inline std::uint16_t ReadU16 (const std::uint8_t* data)
{
  return static_cast<std::uint16_t> (data[0] | (static_cast<std::uint16_t> (data[1]) << 8));
}

inline std::uint32_t ReadU24 (const std::uint8_t* data)
{
  return static_cast<std::uint32_t> (data[0]) |
         (static_cast<std::uint32_t> (data[1]) << 8) |
         (static_cast<std::uint32_t> (data[2]) << 16);
}

inline std::uint32_t ReadU32 (const std::uint8_t* data)
{
  return static_cast<std::uint32_t> (data[0]) |
         (static_cast<std::uint32_t> (data[1]) << 8) |
         (static_cast<std::uint32_t> (data[2]) << 16) |
         (static_cast<std::uint32_t> (data[3]) << 24);
}

inline std::uint64_t ReadU64 (const std::uint8_t* data)
{
  return static_cast<std::uint64_t> (ReadU32 (data)) |
         (static_cast<std::uint64_t> (ReadU32 (data + 4)) << 32);
}

inline std::size_t AlignUp (std::size_t value, std::size_t alignment)
{
  return (value + alignment - 1) & ~(alignment - 1);
}

inline bool IsErased (const std::uint8_t* data, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    if (data[i] != 0xFF) {
      return false;
    }
  }
  return true;
}

inline bool IsPadding (const std::uint8_t* data, std::size_t size)
{
  bool allZero = true;
  bool allErased = true;
  for (std::size_t i = 0; i < size; ++i) {
    allZero = allZero && (data[i] == 0x00);
    allErased = allErased && (data[i] == 0xFF);
  }
  return allZero || allErased;
}

inline bool GuidEquals (const std::uint8_t* left, const std::uint8_t* right)
{
  for (std::size_t i = 0; i < 16; ++i) {
    if (left[i] != right[i]) {
      return false;
    }
  }
  return true;
}
} // namespace

} // namespace hb

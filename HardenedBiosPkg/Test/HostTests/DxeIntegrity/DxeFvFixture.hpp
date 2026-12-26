// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <HbCrypto.hpp>
#include <HbManifest.hpp>

namespace fixture {

constexpr std::uint32_t kFvSignature = 0x4856465F; // '_FVH'
constexpr std::size_t kFvHeaderSize = 56;
constexpr std::size_t kFfsHeaderSize = 24;
constexpr std::uint8_t kFfsHeaderValid = 0x02;
constexpr std::uint8_t kFfsDataValid = 0x04;

inline std::uint16_t ReadU16(const std::uint8_t* data)
{
  return static_cast<std::uint16_t>(data[0] | (static_cast<std::uint16_t>(data[1]) << 8));
}

inline void WriteU16(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint16_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

inline void WriteU24(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
  buffer[offset + 2] = static_cast<std::uint8_t>(value >> 16);
}

inline void WriteU32(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  for (std::size_t i = 0; i < 4; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline void WriteU64(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint64_t value)
{
  for (std::size_t i = 0; i < 8; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline std::size_t Align8(std::size_t value)
{
  return (value + 7) & ~static_cast<std::size_t>(7);
}

inline hb::DigestTriple Triple(const std::uint8_t* data, std::size_t size)
{
  hb::DigestTriple digest {};
  hb::Sha256(data, size, digest.sha256.bytes);
  hb::Sha512(data, size, digest.sha512.bytes);
  hb::Streebog256(data, size, digest.streebog256.bytes);
  return digest;
}

struct FileSpec {
  std::uint8_t guid[16];
  std::uint8_t type;
  std::vector<std::uint8_t> data;
};

/// Уникальный GUID файла по одному байту-семени.
inline FileSpec MakeFile(std::uint8_t seed, std::uint8_t type, std::size_t dataSize)
{
  FileSpec file {};
  for (std::size_t i = 0; i < sizeof(file.guid); ++i) {
    file.guid[i] = static_cast<std::uint8_t>(seed + i);
  }
  file.type = type;
  file.data.resize(dataSize);
  for (std::size_t i = 0; i < dataSize; ++i) {
    file.data[i] = static_cast<std::uint8_t>(seed * 7 + i);
  }
  return file;
}

struct Volume {
  std::vector<std::uint8_t> bytes;
  std::vector<hb::RangeDigest> ranges;
};

/// Собрать том и карту выпуска тем же правилом, что tools/hb/release.py:
/// выравнивание включается в следующий заголовок или остаток.
inline Volume MakeVolume(std::size_t size, const std::vector<FileSpec>& files)
{
  Volume volume;
  volume.bytes.assign(size, 0xFF);
  std::vector<std::uint8_t>& fv = volume.bytes;
  // Заголовок тома: поля, кроме размера/сигнатуры/длины/суммы, нулевые
  // (в частности ExtHeaderOffset=0).
  std::memset(fv.data(), 0, kFvHeaderSize);
  WriteU64(fv, 32, size);
  WriteU32(fv, 40, kFvSignature);
  WriteU16(fv, 48, static_cast<std::uint16_t>(kFvHeaderSize));
  WriteU32(fv, 44, 0x00000800); // EFI_FVB2_ERASE_POLARITY: стёртые биты = 1
  std::uint16_t sum = 0;
  for (std::size_t i = 0; i < kFvHeaderSize; i += 2) {
    sum = static_cast<std::uint16_t>(sum + ReadU16(fv.data() + i));
  }
  WriteU16(fv, 50, static_cast<std::uint16_t>(0u - sum));

  auto append = [&](std::size_t start, std::size_t end) {
    hb::RangeDigest range {};
    range.offset = start;
    range.length = end - start;
    range.digest = Triple(fv.data() + start, end - start);
    volume.ranges.push_back(range);
  };
  std::size_t offset = Align8(kFvHeaderSize);
  append(0, offset);
  for (const FileSpec& file : files) {
    const auto previous = offset;
    offset = Align8(offset);
    std::memcpy(fv.data() + offset, file.guid, sizeof(file.guid));
    fv[offset + 18] = file.type;
    fv[offset + 19] = 0;
    WriteU24(fv, offset + 20, static_cast<std::uint32_t>(kFfsHeaderSize + file.data.size()));
    // Состояние хранится инвертированным при erase polarity 1.
    fv[offset + 23] = static_cast<std::uint8_t>((kFfsHeaderValid | kFfsDataValid) ^ 0xFF);
    // Контрольная сумма заголовка: sum8(header) == State + Checksum.File.
    fv[offset + 16] = 0;
    fv[offset + 17] = 0;
    std::uint8_t headerSum = 0;
    for (std::size_t i = 0; i < kFfsHeaderSize; ++i) {
      headerSum = static_cast<std::uint8_t>(headerSum + fv[offset + i]);
    }
    fv[offset + 16] = static_cast<std::uint8_t>(fv[offset + 23] + fv[offset + 17] - headerSum);
    offset += kFfsHeaderSize;
    append(previous, offset);
    if (!file.data.empty()) {
      std::memcpy(fv.data() + offset, file.data.data(), file.data.size());
      append(offset, offset + file.data.size());
      offset += file.data.size();
    }
  }
  if (offset < size) append(offset, size);
  return volume;
}

/// Пересчитать контрольную сумму заголовка FFS после правки его полей.
inline void RecomputeHeaderChecksum(Volume& volume, std::size_t offset)
{
  std::uint8_t* header = volume.bytes.data() + offset;
  header[16] = 0;
  std::uint8_t sum = 0;
  for (std::size_t i = 0; i < kFfsHeaderSize; ++i) {
    sum = static_cast<std::uint8_t>(sum + header[i]);
  }
  header[16] = static_cast<std::uint8_t>(header[23] + header[17] - sum);
}

inline hb::DxeFvInput Input(const Volume& volume)
{
  hb::DxeFvInput input;
  input.fv = volume.bytes.data();
  input.fvSize = volume.bytes.size();
  input.ranges = volume.ranges.data();
  input.rangeCount = volume.ranges.size();
  return input;
}

} // namespace fixture

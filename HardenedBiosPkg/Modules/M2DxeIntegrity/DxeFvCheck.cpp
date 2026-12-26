/** @file
  M2 DxeIntegrity: пофайловая проверка распакованного DXE FV в памяти.

  Обход тома повторяет разметку PiFirmwareVolume/PiFirmwareFile и порядок
  инструмента выпуска (tools/hb/check_profile.py ffs_files): файлы идут с
  выравниванием 8, размер FFS включает заголовок, свободный хвост стёрт (0xFF).
  Карта выпуска непрерывна. Заголовок FV и непустой хвост имеют свои записи,
  выравнивание входит в следующий заголовок или хвост (.ledger/firmware.md).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "DxeIntegrityCore.hpp"

#include <cstring>

#include "HbCrypto.hpp"
#include "HbErrors.hpp"

namespace hb {
namespace {

constexpr std::uint32_t kFvSignature = 0x4856465Fu; // '_FVH'
constexpr std::size_t kFvHeaderSize = 56;
constexpr std::size_t kFfsHeaderSize = 24;
constexpr std::size_t kFfsHeader2Size = 32;
constexpr std::size_t kMaxDxeFvSize = 32u * 1024u * 1024u;
constexpr std::uint8_t kFfsAttributeLargeFile = 0x01;
constexpr std::uint8_t kFfsHeaderValid = 0x02;
constexpr std::uint8_t kFfsDataValid = 0x04;
constexpr std::uint8_t kFfsMarkedForUpdate = 0x08;
constexpr std::uint8_t kFfsDeleted = 0x10;
constexpr std::uint8_t kFfsTypePad = 0xF0;

std::uint16_t ReadU16(const std::uint8_t* data)
{
  return static_cast<std::uint16_t>(data[0] | (static_cast<std::uint16_t>(data[1]) << 8));
}

std::uint32_t ReadU24(const std::uint8_t* data)
{
  return static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8) |
         (static_cast<std::uint32_t>(data[2]) << 16);
}

std::uint32_t ReadU32(const std::uint8_t* data)
{
  return static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8) |
         (static_cast<std::uint32_t>(data[2]) << 16) |
         (static_cast<std::uint32_t>(data[3]) << 24);
}

std::uint64_t ReadU64(const std::uint8_t* data)
{
  return static_cast<std::uint64_t>(ReadU32(data)) |
         (static_cast<std::uint64_t>(ReadU32(data + 4)) << 32);
}

bool Align8(std::size_t value, std::size_t& aligned)
{
  if (value > static_cast<std::size_t>(-1) - 7) {
    return false;
  }
  aligned = (value + 7) & ~static_cast<std::size_t>(7);
  return true;
}

bool IsFilled(const std::uint8_t* data, std::size_t size, std::uint8_t value)
{
  for (std::size_t i = 0; i < size; ++i) {
    if (data[i] != value) {
      return false;
    }
  }
  return true;
}

bool IsPadding(const std::uint8_t* data, std::size_t size)
{
  bool allZero = true;
  bool allErased = true;
  for (std::size_t i = 0; i < size; ++i) {
    allZero = allZero && (data[i] == 0x00);
    allErased = allErased && (data[i] == 0xFF);
  }
  return allZero || allErased;
}

bool GuidEquals(const std::uint8_t* left, const std::uint8_t* right)
{
  return std::memcmp(left, right, 16) == 0;
}

// --- Заголовок тома ---------------------------------------------------------

struct FvInfo {
  std::size_t fvLength;
  std::size_t fileStart;
  std::uint8_t eraseByte; // свободное место тома при данной erase polarity
};

bool ParseFvHeader(const DxeFvInput& input, FvInfo& info)
{
  const std::uint8_t* fv = input.fv;
  if (fv == nullptr || input.fvSize < kFvHeaderSize || input.fvSize > kMaxDxeFvSize) {
    return false;
  }
  if (ReadU32(fv + 40) != kFvSignature) {
    return false;
  }
  const std::uint64_t length = ReadU64(fv + 32);
  if (length != input.fvSize) {
    return false;
  }
  const std::uint16_t headerLength = ReadU16(fv + 48);
  if (headerLength < kFvHeaderSize || headerLength > input.fvSize || (headerLength & 1) != 0) {
    return false;
  }
  // Контрольная сумма заголовка FV: сумма 16-битных слов равна нулю.
  std::uint16_t sum = 0;
  for (std::size_t i = 0; i < headerLength; i += 2) {
    sum = static_cast<std::uint16_t>(sum + ReadU16(fv + i));
  }
  if (sum != 0) {
    return false;
  }

  std::size_t start = headerLength;
  const std::uint16_t extOffset = ReadU16(fv + 52);
  if (extOffset != 0) {
    if (extOffset > input.fvSize || input.fvSize - extOffset < 20) {
      return false;
    }
    const std::uint32_t extSize = ReadU32(fv + extOffset + 16);
    if (extSize < 20 || extSize > input.fvSize - extOffset) {
      return false;
    }
    if (extOffset + extSize > start) {
      start = extOffset + extSize;
    }
  }
  if (!Align8(start, info.fileStart) || info.fileStart > input.fvSize) {
    return false;
  }
  info.fvLength = input.fvSize;
  // EFI_FVB2_ERASE_POLARITY (0x800): стёртые биты равны 1, иначе 0.
  info.eraseByte = (ReadU32(fv + 44) & 0x800u) != 0 ? 0xFF : 0x00;
  return true;
}

// --- Обход FFS -------------------------------------------------------------

struct FfsFile {
  std::size_t offset;
  std::size_t size;
  std::size_t headerSize;
  std::uint8_t type;
  std::uint8_t guid[16];
};

enum class WalkStep {
  Found,
  End,
  Error,
};

WalkStep NextFile(const std::uint8_t* fv, std::size_t fvLength, std::uint8_t eraseByte,
                  std::size_t& offset, FfsFile& file)
{
  if (offset > fvLength) {
    return WalkStep::Error;
  }
  const std::size_t remaining = fvLength - offset;
  if (remaining < kFfsHeaderSize) {
    return IsPadding(fv + offset, remaining) ? WalkStep::End : WalkStep::Error;
  }

  const std::uint8_t* header = fv + offset;
  if (IsFilled(header, kFfsHeaderSize, eraseByte)) {
    // Свободный хвост тома обязан быть стёрт целиком, а не только заголовок.
    return IsFilled(fv + offset, remaining, eraseByte) ? WalkStep::End : WalkStep::Error;
  }

  std::size_t headerSize = kFfsHeaderSize;
  std::uint64_t fileSize = ReadU24(header + 20);
  if ((header[19] & kFfsAttributeLargeFile) != 0) {
    if (remaining < kFfsHeader2Size) {
      return WalkStep::Error;
    }
    fileSize = ReadU64(header + 24);
    headerSize = kFfsHeader2Size;
  }
  if (fileSize < headerSize || fileSize > remaining) {
    return WalkStep::Error;
  }

  // Состояние хранится инвертированным при erase polarity 1 (PiFirmwareFile.h).
  const std::uint8_t state =
      static_cast<std::uint8_t>(header[23] ^ (eraseByte == 0xFF ? 0xFF : 0x00));
  if ((state & (kFfsHeaderValid | kFfsDataValid)) != (kFfsHeaderValid | kFfsDataValid)) {
    return WalkStep::Error;
  }
  if ((state & (kFfsMarkedForUpdate | kFfsDeleted)) != 0) {
    return WalkStep::Error;
  }
  // Сумма байт заголовка равна State + Checksum.File (VerifyHeaderChecksum).
  std::uint8_t headerSum = 0;
  for (std::size_t i = 0; i < headerSize; ++i) {
    headerSum = static_cast<std::uint8_t>(headerSum + header[i]);
  }
  if (static_cast<std::uint8_t>(headerSum - header[23] - header[17]) != 0) {
    return WalkStep::Error;
  }
  const std::uint8_t type = header[18];
  if (type != kFfsTypePad && (type == 0 || type > 0x0F)) {
    return WalkStep::Error;
  }

  file.offset = offset;
  file.size = static_cast<std::size_t>(fileSize);
  file.headerSize = headerSize;
  file.type = type;
  std::memcpy(file.guid, header, sizeof(file.guid));
  std::size_t next = 0;
  if (!Align8(offset + file.size, next) || next > fvLength) {
    return WalkStep::Error;
  }
  offset = next;
  return WalkStep::Found;
}

// --- Дайджесты -------------------------------------------------------------

bool DigestRange(const std::uint8_t* data, std::size_t size, DigestTriple& out)
{
  if (Sha256(data, size, out.sha256.bytes) && Sha512(data, size, out.sha512.bytes) &&
      Streebog256(data, size, out.streebog256.bytes)) {
    return true;
  }
  return false;
}

bool TripleEquals(const DigestTriple& left, const DigestTriple& right)
{
  return ConstTimeEqual(&left, &right, sizeof(DigestTriple));
}

bool Matches(const DxeFvInput& input, const RangeDigest& range)
{
  DigestTriple actual {};
  return DigestRange(input.fv + range.offset, static_cast<std::size_t>(range.length), actual) &&
         TripleEquals(actual, range.digest);
}

// Границы выводим из тома. Сначала проверяем всю структуру, включая
// дайджесты заголовков и заполнения, даже при изменении более раннего тела.
struct VolumeMap {
  const DxeFvInput& input;
  std::size_t index = 0;
  std::size_t start = 0;
  bool bodies[kMaxDxeRanges] {};

  bool Consume(std::size_t end, bool body = false)
  {
    if (index >= input.rangeCount || end <= start || end > input.fvSize) {
      return false;
    }
    const auto& range = input.ranges[index];
    if (range.offset != start || range.length != end - start || (!body && !Matches(input, range))) {
      return false;
    }
    bodies[index++] = body;
    start = end;
    return true;
  }
};

HbResult<void> CheckStructure(VolumeMap& map)
{
  const auto& input = map.input;
  FvInfo fv {};
  if (input.rangeCount > kMaxDxeRanges || input.ranges == nullptr ||
      !ParseFvHeader(input, fv) || !map.Consume(fv.fileStart)) {
    return HbResult<void>::Fail(HbError::DxeFvStructure);
  }

  std::uint8_t guids[kMaxDxeRanges][16] {};
  std::size_t count = 0;
  std::size_t offset = fv.fileStart;
  for (;;) {
    FfsFile file {};
    const WalkStep step = NextFile(input.fv, fv.fvLength, fv.eraseByte, offset, file);
    if (step == WalkStep::End) {
      break;
    }
    if (step == WalkStep::Error) {
      return HbResult<void>::Fail(HbError::DxeFvStructure);
    }
    const auto end = file.offset + file.size;
    if (!IsPadding(input.fv + end, offset - end) ||
        !map.Consume(file.offset + file.headerSize) ||
        (file.size > file.headerSize && !map.Consume(end, true))) {
      return HbResult<void>::Fail(HbError::DxeFvStructure);
    }
    for (std::size_t i = 0; i < count; ++i) {
      if (GuidEquals(guids[i], file.guid)) {
        return HbResult<void>::Fail(HbError::DxeFvStructure);
      }
    }
    std::memcpy(guids[count++], file.guid, sizeof(file.guid));
  }
  if (count == 0 || (map.start < fv.fvLength && !map.Consume(fv.fvLength)) ||
      map.index != input.rangeCount) {
    return HbResult<void>::Fail(HbError::DxeFvStructure);
  }
  return HbResult<void>::Ok();
}

} // namespace

HbResult<void> VerifyDxeFvStructure(const DxeFvInput& input)
{
  VolumeMap map {input};
  return CheckStructure(map);
}

HbResult<void> VerifyDxeFv(const DxeFvInput& input)
{
  VolumeMap map {input};
  const auto structure = CheckStructure(map);
  if (!structure) {
    return structure;
  }
  for (std::size_t i = 0; i < input.rangeCount; ++i) {
    if (map.bodies[i] && !Matches(input, input.ranges[i])) {
      return HbResult<void>::Fail(HbError::DxeFileModified);
    }
  }
  return HbResult<void>::Ok();
}

} // namespace hb

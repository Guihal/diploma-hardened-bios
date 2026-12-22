/** @file
  Ядро M5 BootGuard: разбор GPT, сверка копий, поиск ESP, разрешающий перечень.
  Не зависит от EDK II; общее с host-тестами. Контракт — BootGuardCore.hpp.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "BootGuardCore.hpp"

#include <cstring>

#include <HbDigestTriple.hpp>

namespace hb::bootguard {
namespace {

constexpr std::uint8_t kGptSignature[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};

// EFI System Partition: C12A7328-F81F-11D2-BA4B-00A0C93EC93B в раскладке GPT
// (первые три поля little-endian, остальные как есть).
constexpr std::uint8_t kEspTypeGuid[16] = {
  0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
  0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
};

constexpr std::uint8_t kMbrProtectiveType = 0xEE;

std::uint32_t ReadLe32(const std::uint8_t* data)
{
  return static_cast<std::uint32_t>(data[0]) | (static_cast<std::uint32_t>(data[1]) << 8) |
         (static_cast<std::uint32_t>(data[2]) << 16) | (static_cast<std::uint32_t>(data[3]) << 24);
}

std::uint64_t ReadLe64(const std::uint8_t* data)
{
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
  }
  return value;
}

bool GuidEqual(const Guid& left, const Guid& right)
{
  return std::memcmp(left.bytes, right.bytes, sizeof(left.bytes)) == 0;
}

char ToLowerAscii(char value)
{
  return value >= 'A' && value <= 'Z' ? static_cast<char>(value - 'A' + 'a') : value;
}

} // namespace

std::uint32_t Crc32(const void* data, std::size_t size)
{
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  std::uint32_t crc = 0xFFFFFFFFu;
  if (bytes == nullptr) {
    return 0;
  }
  for (std::size_t i = 0; i < size; ++i) {
    crc ^= bytes[i];
    for (int bit = 0; bit < 8; ++bit) {
      crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
  }
  return ~crc;
}

HbResult<GptView> ParseGpt(const std::uint8_t* header, std::size_t sectorSize,
                          const std::uint8_t* entries, std::size_t entriesSize,
                          GptCopy copy, std::uint64_t diskLastLba)
{
  if (header == nullptr || entries == nullptr || sectorSize < kGptHeaderMinSize ||
      diskLastLba < 2) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  if (std::memcmp(header, kGptSignature, sizeof(kGptSignature)) != 0 ||
      ReadLe32(header + kGptOffsetRevision) != kGptRevision ||
      ReadLe32(header + kGptOffsetReserved) != 0) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  const std::uint32_t headerSize = ReadLe32(header + kGptOffsetHeaderSize);
  if (headerSize < kGptHeaderMinSize || headerSize > sectorSize) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  // CRC заголовка считается по headerSize байтам с обнулённым полем CRC.
  std::uint8_t copyOfHeader[512];
  if (headerSize > sizeof(copyOfHeader)) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  std::memcpy(copyOfHeader, header, headerSize);
  const std::uint32_t storedHeaderCrc = ReadLe32(header + kGptOffsetHeaderCrc);
  std::memset(copyOfHeader + kGptOffsetHeaderCrc, 0, 4);
  if (Crc32(copyOfHeader, headerSize) != storedHeaderCrc) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }

  const std::uint64_t myLba = ReadLe64(header + kGptOffsetMyLba);
  const std::uint64_t alternateLba = ReadLe64(header + kGptOffsetAlternateLba);
  const std::uint64_t expectedMy = copy == GptCopy::Primary ? 1 : diskLastLba;
  const std::uint64_t expectedAlternate = copy == GptCopy::Primary ? diskLastLba : 1;
  if (myLba != expectedMy || alternateLba != expectedAlternate) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }

  GptView view {};
  view.myLba = myLba;
  view.alternateLba = alternateLba;
  view.firstUsableLba = ReadLe64(header + kGptOffsetFirstUsable);
  view.lastUsableLba = ReadLe64(header + kGptOffsetLastUsable);
  std::memcpy(view.diskGuid.bytes, header + kGptOffsetDiskGuid, sizeof(view.diskGuid.bytes));
  const std::uint64_t entriesLba = ReadLe64(header + kGptOffsetEntriesLba);
  view.entriesLba = entriesLba;
  view.entryCount = ReadLe32(header + kGptOffsetEntryCount);
  view.entrySize = ReadLe32(header + kGptOffsetEntrySize);
  view.entriesCrc = ReadLe32(header + kGptOffsetEntriesCrc);

  if (view.firstUsableLba < 2 || view.firstUsableLba > view.lastUsableLba ||
      view.lastUsableLba >= diskLastLba) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  if (view.entryCount == 0 || view.entryCount > kMaxGptEntries ||
      view.entrySize < kGptEntryMinSize || (view.entrySize % kGptEntryMinSize) != 0) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  const std::uint64_t entriesLength =
      static_cast<std::uint64_t>(view.entryCount) * view.entrySize;
  if (entriesLength > entriesSize) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  const std::uint64_t entriesSectors =
      (entriesLength + sectorSize - 1) / sectorSize;
  // Массив записей не пересекает ни MBR, ни заголовок своей копии.
  if (entriesLba < 2 || entriesLba > diskLastLba ||
      entriesSectors > diskLastLba - entriesLba) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }
  if (Crc32(entries, static_cast<std::size_t>(entriesLength)) != view.entriesCrc) {
    return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
  }

  for (std::uint32_t i = 0; i < view.entryCount; ++i) {
    const std::uint8_t* raw = entries + static_cast<std::size_t>(i) * view.entrySize;
    GptPartition& partition = view.entries[i];
    std::memcpy(partition.type.bytes, raw, 16);
    std::memcpy(partition.unique.bytes, raw + 16, 16);
    partition.firstLba = ReadLe64(raw + 32);
    partition.lastLba = ReadLe64(raw + 40);
    partition.attributes = ReadLe64(raw + 48);
    if (partition.type.bytes[0] == 0 && partition.type.bytes[1] == 0 &&
        partition.firstLba == 0 && partition.lastLba == 0) {
      continue; // неиспользуемая запись
    }
    if (partition.firstLba > partition.lastLba || partition.lastLba >= diskLastLba) {
      return HbResult<GptView>::Fail(HbError::BootRecordsMismatch);
    }
  }
  return HbResult<GptView>::Ok(view);
}

HbError VerifyGptCopies(const GptView& primary, const GptView& backup)
{
  if (primary.myLba != backup.alternateLba || backup.myLba != primary.alternateLba ||
      !GuidEqual(primary.diskGuid, backup.diskGuid) ||
      primary.entryCount != backup.entryCount || primary.entrySize != backup.entrySize ||
      primary.entriesCrc != backup.entriesCrc ||
      primary.firstUsableLba != backup.firstUsableLba ||
      primary.lastUsableLba != backup.lastUsableLba) {
    return HbError::BootRecordsMismatch;
  }
  for (std::uint32_t i = 0; i < primary.entryCount; ++i) {
    const GptPartition& left = primary.entries[i];
    const GptPartition& right = backup.entries[i];
    if (!GuidEqual(left.type, right.type) || !GuidEqual(left.unique, right.unique) ||
        left.firstLba != right.firstLba || left.lastLba != right.lastLba ||
        left.attributes != right.attributes) {
      return HbError::BootRecordsMismatch;
    }
  }
  return HbError::None;
}

HbResult<std::size_t> FindEspPartition(const GptView& gpt)
{
  std::size_t found = 0;
  std::size_t count = 0;
  for (std::uint32_t i = 0; i < gpt.entryCount; ++i) {
    if (std::memcmp(gpt.entries[i].type.bytes, kEspTypeGuid, sizeof(kEspTypeGuid)) != 0) {
      continue;
    }
    if (gpt.entries[i].firstLba < gpt.firstUsableLba ||
        gpt.entries[i].lastLba > gpt.lastUsableLba) {
      return HbResult<std::size_t>::Fail(HbError::BootRecordsMismatch);
    }
    found = i;
    ++count;
  }
  if (count == 0) {
    return HbResult<std::size_t>::Fail(HbError::BootDeviceUnavailable);
  }
  if (count > 1) {
    return HbResult<std::size_t>::Fail(HbError::BootRecordsMismatch);
  }
  return HbResult<std::size_t>::Ok(found);
}

HbError VerifyProtectiveMbr(const std::uint8_t* sector0, std::uint64_t diskLastLba)
{
  if (sector0 == nullptr || diskLastLba < 2) {
    return HbError::BootRecordsMismatch;
  }
  if (sector0[510] != 0x55 || sector0[511] != 0xAA) {
    return HbError::BootRecordsMismatch;
  }
  const std::uint64_t expectedSize = diskLastLba > 0xFFFFFFFFull ? 0xFFFFFFFFull : diskLastLba;
  bool protective = false;
  for (std::size_t i = 0; i < 4; ++i) {
    const std::uint8_t* entry = sector0 + 446 + 16 * i;
    bool empty = true;
    for (std::size_t j = 0; j < 16; ++j) {
      if (entry[j] != 0) {
        empty = false;
        break;
      }
    }
    if (empty) {
      continue;
    }
    if (entry[4] != kMbrProtectiveType || protective) {
      return HbError::BootRecordsMismatch;
    }
    if (ReadLe32(entry + 8) != 1 || ReadLe32(entry + 12) != expectedSize) {
      return HbError::BootRecordsMismatch;
    }
    protective = true;
  }
  return protective ? HbError::None : HbError::BootRecordsMismatch;
}

bool IsCanonicalEspPath(const char* path)
{
  if (path == nullptr) {
    return false;
  }
  std::size_t length = 0;
  while (length < kMaxManifestPath && path[length] != '\0') {
    ++length;
  }
  if (length == 0 || length >= kMaxManifestPath || path[0] != '/') {
    return false;
  }
  if (path[length - 1] == '/') {
    return false;
  }
  std::size_t segment = 1;
  for (std::size_t i = 1; i <= length; ++i) {
    if (i == length || path[i] == '/') {
      const std::size_t segmentLength = i - segment;
      if (segmentLength == 0) {
        return false;
      }
      if (segmentLength == 1 && path[segment] == '.') {
        return false;
      }
      if (segmentLength == 2 && path[segment] == '.' && path[segment + 1] == '.') {
        return false;
      }
      segment = i + 1;
    } else {
      const auto byte = static_cast<unsigned char>(path[i]);
      if (byte < 0x20 || byte == 0x7F || byte == '\\') {
        return false;
      }
    }
  }
  return true;
}

bool EspPathEquals(const char* left, const char* right)
{
  if (left == nullptr || right == nullptr) {
    return false;
  }
  while (*left != '\0' && *right != '\0') {
    if (ToLowerAscii(*left) != ToLowerAscii(*right)) {
      return false;
    }
    ++left;
    ++right;
  }
  return *left == '\0' && *right == '\0';
}

HbError MatchEspEntries(const EspEntry* expected, std::size_t expectedCount,
                        const EspItem* actual, std::size_t actualCount,
                        const char* ukiPath)
{
  if ((expected == nullptr && expectedCount != 0) || (actual == nullptr && actualCount != 0) ||
      ukiPath == nullptr || expectedCount > kMaxEspEntries) {
    return HbError::BootEspMismatch;
  }
  std::uint8_t hits[kMaxEspEntries] {};
  for (std::size_t i = 0; i < expectedCount; ++i) {
    if (!IsCanonicalEspPath(expected[i].path)) {
      return HbError::BootEspMismatch;
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (EspPathEquals(expected[j].path, expected[i].path)) {
        return HbError::BootEspMismatch;
      }
    }
    const bool directory = expected[i].attributes & kEfiFileDirectory;
    if ((expected[i].kind == EspEntryKind::Directory) != directory) {
      return HbError::BootEspMismatch;
    }
  }

  for (std::size_t i = 0; i < actualCount; ++i) {
    if (!IsCanonicalEspPath(actual[i].path)) {
      return HbError::BootEspMismatch;
    }
    std::size_t match = expectedCount;
    for (std::size_t j = 0; j < expectedCount; ++j) {
      if (EspPathEquals(expected[j].path, actual[i].path)) {
        if (match != expectedCount) {
          return HbError::BootEspMismatch; // неоднозначное имя в перечне
        }
        match = j;
      }
    }
    if (match == expectedCount || hits[match] != 0) {
      return HbError::BootEspMismatch; // лишний или повторный элемент
    }
    const EspItemKind expectedKind = expected[match].kind == EspEntryKind::Directory
                                       ? EspItemKind::Directory
                                       : EspItemKind::File;
    if (actual[i].kind != expectedKind ||
        actual[i].attributes != expected[match].attributes) {
      return HbError::BootEspMismatch;
    }
    hits[match] = 1;
  }

  // Порядок: сначала отсутствие UKI (05), затем прочие пропуски (04).
  for (std::size_t i = 0; i < expectedCount; ++i) {
    if (hits[i] == 0 && EspPathEquals(expected[i].path, ukiPath)) {
      return HbError::BootUkiMissing;
    }
  }
  for (std::size_t i = 0; i < expectedCount; ++i) {
    if (hits[i] == 0) {
      return HbError::BootEspMismatch;
    }
  }
  return HbError::None;
}

bool DigestMatches(const DigestTriple& expected, const DigestTriple& actual)
{
  return hb::DigestTripleMatches(expected, actual);
}

SealDecision DecideSeal(bool exportSucceeded, bool journalVerified, bool lockSucceeded)
{
  // Неподтверждённая основная запись запрещает запуск раньше, чем проверяется
  // Lock: в этом состоянии нельзя ни продолжать, ни опираться на закрытие TPM.
  if (!exportSucceeded && !journalVerified) {
    return SealDecision::HaltJournalCorrupt;
  }
  if (!lockSucceeded) {
    return SealDecision::HaltTpmUnavailable;
  }
  return exportSucceeded ? SealDecision::Proceed : SealDecision::WarnExportFailed;
}

} // namespace hb::bootguard

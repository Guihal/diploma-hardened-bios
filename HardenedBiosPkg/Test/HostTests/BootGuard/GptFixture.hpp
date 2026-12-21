// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstdint>
#include <cstring>

#include "../../../Modules/M5BootGuard/BootGuardCore.hpp"

namespace {

constexpr std::size_t kSector = 512;
constexpr std::size_t kEntrySize = 128;
constexpr std::size_t kEntryCount = 128;
constexpr std::size_t kEntriesBytes = kEntrySize * kEntryCount;
constexpr std::uint64_t kDiskLastLba = 4095;

// EFI System Partition C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
constexpr std::uint8_t kEspType[16] = {
  0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
  0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
};
constexpr std::uint8_t kDataPartitionType[16] = {
  0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
  0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
};

inline void Put32(std::uint8_t* data, std::uint32_t value)
{
  for (int i = 0; i < 4; ++i) {
    data[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

inline void Put64(std::uint8_t* data, std::uint64_t value)
{
  for (int i = 0; i < 8; ++i) {
    data[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

struct DiskFixture {
  std::uint8_t primaryHeader[kSector] {};
  std::uint8_t primaryEntries[kEntriesBytes] {};
  std::uint8_t backupHeader[kSector] {};
  std::uint8_t backupEntries[kEntriesBytes] {};
  std::uint64_t diskLastLba = kDiskLastLba;

  DiskFixture()
  {
    std::memset(primaryEntries, 0, sizeof(primaryEntries));
    WritePartition(primaryEntries, 0, kEspType, 34, 100);
    WritePartition(primaryEntries, 1, kDataPartitionType, 101, 200);
    std::memcpy(backupEntries, primaryEntries, sizeof(primaryEntries));
    WriteHeader(primaryHeader, 1, diskLastLba, 2);
    WriteHeader(backupHeader, diskLastLba, 1, diskLastLba - 32);
  }

  static void WritePartition(std::uint8_t* entries, std::size_t index,
                             const std::uint8_t (&type)[16], std::uint64_t first,
                             std::uint64_t last)
  {
    std::uint8_t* raw = entries + index * kEntrySize;
    std::memcpy(raw, type, 16);
    for (std::size_t i = 0; i < 16; ++i) {
      raw[16 + i] = static_cast<std::uint8_t>(0x40 + index + i);
    }
    Put64(raw + 32, first);
    Put64(raw + 40, last);
    Put64(raw + 48, 0);
  }

  void WriteHeader(std::uint8_t* sector, std::uint64_t myLba, std::uint64_t alternate,
                   std::uint64_t entriesLba) const
  {
    const std::uint8_t* entries =
        myLba == 1 ? primaryEntries : backupEntries;
    std::memset(sector, 0, kSector);
    std::memcpy(sector, "EFI PART", 8);
    Put32(sector + 8, 0x00010000);
    Put32(sector + 12, 92);
    Put32(sector + 20, 0);
    Put64(sector + 24, myLba);
    Put64(sector + 32, alternate);
    Put64(sector + 40, 34);
    Put64(sector + 48, diskLastLba - 34);
    for (std::size_t i = 0; i < 16; ++i) {
      sector[56 + i] = static_cast<std::uint8_t>(0x10 + i);
    }
    Put64(sector + 72, entriesLba);
    Put32(sector + 80, static_cast<std::uint32_t>(kEntryCount));
    Put32(sector + 84, static_cast<std::uint32_t>(kEntrySize));
    Put32(sector + 88, hb::bootguard::Crc32(entries, kEntriesBytes));
    Put32(sector + 16, 0);
    Put32(sector + 16, hb::bootguard::Crc32(sector, 92));
  }

  void RewriteHeaders()
  {
    WriteHeader(primaryHeader, 1, diskLastLba, 2);
    WriteHeader(backupHeader, diskLastLba, 1, diskLastLba - 32);
  }

  hb::HbError VerifyPair() const
  {
    const auto primary = hb::bootguard::ParseGpt(primaryHeader, kSector, primaryEntries,
                                                 kEntriesBytes, hb::bootguard::GptCopy::Primary,
                                                 diskLastLba);
    if (!primary) {
      return primary.Error();
    }
    const auto backup = hb::bootguard::ParseGpt(backupHeader, kSector, backupEntries,
                                                kEntriesBytes, hb::bootguard::GptCopy::Backup,
                                                diskLastLba);
    if (!backup) {
      return backup.Error();
    }
    return hb::bootguard::VerifyGptCopies(primary.Value(), backup.Value());
  }
};

} // namespace

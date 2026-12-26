// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "HbErrors.hpp"
#include "HbResult.hpp"

namespace hb {

inline constexpr std::uint32_t kManifestMagic = 0x464D4248u; // 'H','B','M','F' в little-endian
inline constexpr std::uint16_t kManifestAbiVersion = 3;

inline constexpr std::size_t kMaxManifestPath = 256;
inline constexpr std::size_t kMaxDxeRanges = 256;
inline constexpr std::size_t kMaxEspEntries = 32;
inline constexpr std::size_t kMaxPciDevices = 32;
inline constexpr std::size_t kMaxDisks = 8;
inline constexpr std::size_t kMaxKeyBlob = 2048;
inline constexpr std::size_t kMaxProductName = 64;
inline constexpr std::size_t kMaxProductVersion = 32;

inline constexpr std::uint64_t kEfiFileReadOnly = 0x0000000000000001ull;
inline constexpr std::uint64_t kEfiFileDirectory = 0x0000000000000010ull;

inline constexpr std::size_t kReleaseSaltSize = 16;
inline constexpr std::size_t kReleaseVerifierSize = 32;

// --- Дайджесты ---------------------------------------------------------------
// Разные типы не дают перепутать алгоритм: в тройку входят все три.

struct Sha256Digest {
  std::uint8_t bytes[32];
};

struct Sha512Digest {
  std::uint8_t bytes[64];
};

struct Streebog256Digest {
  std::uint8_t bytes[32];
};

struct DigestTriple {
  Sha256Digest sha256;
  Sha512Digest sha512;
  Streebog256Digest streebog256;
};

// Нулевой дайджест = «поле ещё не задано» (точка A) либо запись каталога ESP.
// Единственное определение: им пользуются проверка манифеста и инструменты выпуска.
inline bool IsZero(const Sha256Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

inline bool IsZero(const Sha512Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

inline bool IsZero(const Streebog256Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

inline bool IsZero(const DigestTriple& digest)
{
  return IsZero(digest.sha256) && IsZero(digest.sha512) && IsZero(digest.streebog256);
}

struct Guid {
  std::uint8_t bytes[16];
};

// --- Диапазоны ---------------------------------------------------------------

struct RangeDigest {
  std::uint64_t offset;
  std::uint64_t length;
  DigestTriple digest;
};

// --- ESP --------------------------------------------------------------------

enum class EspEntryKind : std::uint8_t {
  File = 1,
  Directory = 2,
};

struct EspEntry {
  EspEntryKind kind;
  std::uint8_t reserved[7];
  std::uint64_t attributes; // биты EFI_FILE_INFO Attribute
  char path[kMaxManifestPath]; // канонический UTF-8 путь от корня ESP: "/EFI/Linux/x.efi"
  DigestTriple digest;        // для файла; для каталога нули
};

// --- Инвентарь --------------------------------------------------------------

struct PciDeviceId {
  std::uint16_t vendorId;
  std::uint16_t deviceId;
  std::uint16_t subsystemVendorId;
  std::uint16_t subsystemDeviceId;
  std::uint8_t classCode[3];
  std::uint8_t revisionId;
};

enum class DiskBusKind : std::uint8_t {
  Ata = 1,
  Nvme = 2,
  Scsi = 3,
  Virtio = 4,
};

struct DiskId {
  DiskBusKind busKind;
  std::uint8_t reserved[3];
  std::uint16_t vendorId;          // PCI-идентификаторы контроллера
  std::uint16_t deviceId;
  std::uint16_t subsystemVendorId;
  std::uint16_t subsystemDeviceId;
  // ABI 2, общий слот идентичности. Virtio: DiskGUID GPT. ATA/NVMe/SCSI:
  // первые 16 байт SHA-256 заводского серийного номера (serialHash).
  Guid diskGuid;
};

struct HardwareInventory {
  std::uint32_t pciCount;
  std::uint32_t diskCount;
  PciDeviceId pciDevices[kMaxPciDevices];
  DiskId disks[kMaxDisks];
};

} // namespace hb

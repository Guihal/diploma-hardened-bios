/** @file
  Бинарный манифест выпуска: единый версионированный формат ABI v1.

  Манифест встроен в SEC FV (FREEFORM-файл) и описывает выпуск изделия:
  тройные дайджесты (Стрибог-256, SHA-256, SHA-512), карту DXE FV, UKI,
  загрузочные записи, разрешающий перечень ESP, эталонный инвентарь, точные
  значения ключей Secure Boot, верификатор секрета выпуска и константы политики.

  Формат: little-endian, стандартная раскладка (std::is_standard_layout),
  фиксированный размер с явной версией и полной длиной в заголовке. Все поля
  фиксированной ширины, без bool и битовых полей, поэтому двоичный образ
  одинаков для прошивки (MS x64 ABI) и host-инструментов (SysV x64 ABI).
  Размеры закреплены static_assert: любое изменение layout'а требует версии 2.

  Чтение на прошивке идёт без копирования всего манифеста (ManifestReader
  читает поля из буфера с проверкой границ); полная структура Manifest
  используется писателем и инструментами.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "HbErrors.hpp"
#include "HbResult.hpp"

namespace hb {

inline constexpr std::uint32_t kManifestMagic = 0x464D4248u; // 'H','B','M','F' в little-endian
inline constexpr std::uint16_t kManifestAbiVersion = 1;

inline constexpr std::size_t kMaxManifestPath = 256;
inline constexpr std::size_t kMaxDxeRanges = 16;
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
  Guid diskGuid;                  // GPT DiskGUID (LBA 1)
};

struct HardwareInventory {
  std::uint32_t pciCount;
  std::uint32_t diskCount;
  PciDeviceId pciDevices[kMaxPciDevices];
  DiskId disks[kMaxDisks];
};

// --- Ключи Secure Boot ------------------------------------------------------

enum class SecureBootKey : std::uint8_t {
  Pk = 0,
  Kek = 1,
  Db = 2,
  Dbt = 3,
  Dbx = 4,
};

inline constexpr std::size_t kSecureBootKeyCount = 5;

struct KeyBlob {
  std::uint32_t size;
  std::uint32_t reserved;
  std::uint8_t data[kMaxKeyBlob];
};

struct SecureBootKeys {
  KeyBlob pk;
  KeyBlob kek;
  KeyBlob db;
  KeyBlob dbt;
  KeyBlob dbx;
};

struct ReleaseSecretVerifier {
  std::uint8_t salt[kReleaseSaltSize];
  std::uint8_t verifier[kReleaseVerifierSize];
};

struct PolicyConstants {
  std::uint32_t passwordMinLength;
  std::uint32_t passwordMaxLength;
  std::uint32_t pbkdf2Iterations;
  std::uint32_t saltSize;
  std::uint32_t verifierSize;
  std::uint32_t lockoutBaseDelaySeconds;
  std::uint32_t lockoutDelayCapSeconds;
  std::uint32_t lockoutUserBlockCount;
  std::uint32_t journalSlotCount;
  std::uint32_t journalSlotSize;
  std::uint32_t espMaxEntries;
  std::uint32_t dxeMaxRanges;
};

// --- Заголовок и тело -------------------------------------------------------

struct ManifestHeader {
  std::uint32_t magic;
  std::uint16_t abiVersion;
  std::uint16_t headerSize;
  std::uint32_t totalSize;
  std::uint32_t reserved;
  char productName[kMaxProductName];
  char productVersion[kMaxProductVersion];
};

struct ManifestBody {
  DigestTriple secFvMainCompact; // дайджест GUIDED-секции сжатого FVMAIN_COMPACT
  std::uint32_t dxeRangeCount;
  std::uint32_t reservedDxe;
  RangeDigest dxeRanges[kMaxDxeRanges];
  DigestTriple uki;
  char ukiPath[kMaxManifestPath];
  DigestTriple diskSector0;
  DigestTriple diskGpt;
  std::uint32_t espEntryCount;
  std::uint32_t reservedEsp;
  EspEntry espEntries[kMaxEspEntries];
  HardwareInventory inventory;
  SecureBootKeys keys;
  ReleaseSecretVerifier releaseSecret;
  PolicyConstants policy;
};

struct Manifest {
  ManifestHeader header;
  ManifestBody body;
};

static_assert(std::is_standard_layout_v<Manifest>);
static_assert(std::is_trivially_copyable_v<Manifest>);
static_assert(sizeof(Sha256Digest) == 32);
static_assert(sizeof(Sha512Digest) == 64);
static_assert(sizeof(Streebog256Digest) == 32);
static_assert(sizeof(DigestTriple) == 128);
static_assert(sizeof(Guid) == 16);
static_assert(sizeof(RangeDigest) == 144);
static_assert(sizeof(EspEntry) == 400);
static_assert(sizeof(PciDeviceId) == 12);
static_assert(sizeof(DiskId) == 28);
static_assert(sizeof(HardwareInventory) == 616);
static_assert(sizeof(KeyBlob) == 2056);
static_assert(sizeof(SecureBootKeys) == kSecureBootKeyCount * sizeof(KeyBlob));
static_assert(sizeof(ReleaseSecretVerifier) == 48);
static_assert(sizeof(PolicyConstants) == 12 * 4);
static_assert(sizeof(ManifestHeader) == 112);
static_assert(sizeof(ManifestBody) == 26880);
static_assert(sizeof(Manifest) == sizeof(ManifestHeader) + sizeof(ManifestBody));
static_assert(sizeof(Manifest) == 26992);
static_assert(alignof(Manifest) == 8);

// --- Чтение без копирования -------------------------------------------------

class ManifestReader final {
 public:
  /// Пустой читатель: состояние до успешного Open, обращение к полям недопустимо.
  ManifestReader() = default;

  /// Проверяет заголовок, версию, длину и все записи; буфер должен жить, пока жив reader.
  static HbResult<ManifestReader> Open(const void* data, std::size_t size);

  ManifestHeader Header() const;
  DigestTriple SecFvMainCompact() const;

  std::size_t DxeRangeCount() const;
  RangeDigest DxeRange(std::size_t index) const;

  DigestTriple UkiDigest() const;
  const char* UkiPath() const;
  DigestTriple DiskSector0Digest() const;
  DigestTriple DiskGptDigest() const;

  std::size_t EspEntryCount() const;
  EspEntry EspEntryAt(std::size_t index) const;

  HardwareInventory Inventory() const;
  KeyBlob Key(SecureBootKey key) const;
  ReleaseSecretVerifier ReleaseSecret() const;
  PolicyConstants Policy() const;

  const std::uint8_t* Data() const { return data_; }
  std::size_t Size() const { return size_; }

 private:
  ManifestReader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

  template <typename T>
  T ReadAt(std::size_t offset) const
  {
    T value {};
    if (data_ == nullptr || offset > size_ || sizeof(T) > size_ - offset) {
      return value;
    }
    std::memcpy(&value, data_ + offset, sizeof(T));
    return value;
  }

  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

/// Полная семантическая проверка структуры (границы, счётчики, пути, политика).
HbError ValidateManifest(const Manifest& manifest);

/// Открыть и скопировать манифест целиком (для инструментов и тестов).
HbResult<Manifest> ReadManifest(const void* data, std::size_t size);

/// Проверить и сериализовать манифест. Возвращает длину записанного образа.
HbResult<std::size_t> WriteManifest(const Manifest& manifest, void* buffer, std::size_t capacity);

} // namespace hb

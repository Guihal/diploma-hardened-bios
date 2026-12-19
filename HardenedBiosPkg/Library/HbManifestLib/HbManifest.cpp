/** @file
  Разбор, проверка и сериализация манифеста выпуска (ABI v1).

  Один набор правил проверки используется и для байтового образа
  (ManifestReader), и для структуры в памяти (StructView): шаблон ValidateBody
  работает поверх обоих представлений, поэтому прошивка и инструменты не могут
  разойтись в трактовке формата.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HbManifest.hpp"

#include <limits>

namespace hb {
namespace {

constexpr std::uint64_t kEfiFileValidAttributes = 0x37; // EFI_FILE_VALID_ATTR

bool IsZero(const Sha256Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

bool IsZero(const Sha512Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

bool IsZero(const Streebog256Digest& digest)
{
  for (std::uint8_t byte : digest.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

bool IsZero(const DigestTriple& digest)
{
  return IsZero(digest.sha256) && IsZero(digest.sha512) && IsZero(digest.streebog256);
}

char ToLower(char value)
{
  if (value >= 'A' && value <= 'Z') {
    return static_cast<char>(value - 'A' + 'a');
  }
  return value;
}

bool EqualsNoCase(const char* left, const char* right)
{
  while (*left != '\0' && *right != '\0') {
    if (ToLower(*left) != ToLower(*right)) {
      return false;
    }
    ++left;
    ++right;
  }
  return *left == '\0' && *right == '\0';
}

/// Строка фиксированной ёмкости: непустая и завершённая нулём, без управляющих символов.
HbError ValidateText(const char* text, std::size_t capacity)
{
  for (std::size_t i = 0; i < capacity; ++i) {
    if (text[i] == '\0') {
      return i == 0 ? HbError::ManifestInvalidText : HbError::None;
    }
    const auto byte = static_cast<unsigned char>(text[i]);
    if (byte < 0x20 || byte == 0x7F) {
      return HbError::ManifestInvalidText;
    }
  }
  return HbError::ManifestInvalidText;
}

/// Канонический путь ESP: "/сегмент[/сегмент...]", без '\\', '//', '.', '..' и хвостового '/'.
HbError ValidatePath(const char* path)
{
  std::size_t length = 0;
  while (length < kMaxManifestPath && path[length] != '\0') {
    ++length;
  }
  if (length == 0 || length >= kMaxManifestPath || path[0] != '/') {
    return HbError::ManifestInvalidPath;
  }
  if (path[length - 1] == '/') {
    return HbError::ManifestInvalidPath;
  }
  std::size_t segment = 1;
  for (std::size_t i = 1; i <= length; ++i) {
    if (i == length || path[i] == '/') {
      const std::size_t segmentLength = i - segment;
      if (segmentLength == 0) {
        return HbError::ManifestInvalidPath;
      }
      if (segmentLength == 1 && path[segment] == '.') {
        return HbError::ManifestInvalidPath;
      }
      if (segmentLength == 2 && path[segment] == '.' && path[segment + 1] == '.') {
        return HbError::ManifestInvalidPath;
      }
      segment = i + 1;
    } else {
      const auto byte = static_cast<unsigned char>(path[i]);
      if (byte < 0x20 || byte == 0x7F || byte == '\\') {
        return HbError::ManifestInvalidPath;
      }
    }
  }
  return HbError::None;
}

HbError ValidateRange(const RangeDigest& range)
{
  if (range.length == 0) {
    return HbError::ManifestRangeOrder;
  }
  if (range.offset > std::numeric_limits<std::uint64_t>::max() - range.length) {
    return HbError::ManifestRangeOverflow;
  }
  return HbError::None;
}

HbError ValidateEspEntry(const EspEntry& entry)
{
  for (std::uint8_t byte : entry.reserved) {
    if (byte != 0) {
      return HbError::ManifestReservedNotZero;
    }
  }
  HbError error = ValidatePath(entry.path);
  if (error != HbError::None) {
    return error;
  }
  if ((entry.attributes & ~kEfiFileValidAttributes) != 0) {
    return HbError::ManifestInvalidAttribute;
  }
  const bool isDirectoryBit = (entry.attributes & kEfiFileDirectory) != 0;
  switch (entry.kind) {
    case EspEntryKind::File:
      if (isDirectoryBit) {
        return HbError::ManifestInvalidAttribute;
      }
      break;
    case EspEntryKind::Directory:
      if (!isDirectoryBit) {
        return HbError::ManifestInvalidAttribute;
      }
      if (!IsZero(entry.digest)) {
        return HbError::ManifestInvalidAttribute;
      }
      break;
    default:
      return HbError::ManifestInvalidAttribute;
  }
  return HbError::None;
}

HbError ValidateInventory(const HardwareInventory& inventory)
{
  if (inventory.pciCount > kMaxPciDevices || inventory.diskCount > kMaxDisks) {
    return HbError::ManifestCountOutOfRange;
  }
  for (std::uint32_t i = 0; i < inventory.pciCount; ++i) {
    const PciDeviceId& device = inventory.pciDevices[i];
    for (std::uint32_t j = 0; j < i; ++j) {
      const PciDeviceId& other = inventory.pciDevices[j];
      if (device.vendorId == other.vendorId && device.deviceId == other.deviceId
          && device.subsystemVendorId == other.subsystemVendorId
          && device.subsystemDeviceId == other.subsystemDeviceId
          && device.classCode[0] == other.classCode[0]
          && device.classCode[1] == other.classCode[1]
          && device.classCode[2] == other.classCode[2]
          && device.revisionId == other.revisionId) {
        return HbError::ManifestDuplicateEntry;
      }
    }
  }
  for (std::uint32_t i = 0; i < inventory.diskCount; ++i) {
    const DiskId& disk = inventory.disks[i];
    if (disk.busKind < DiskBusKind::Ata || disk.busKind > DiskBusKind::Virtio) {
      return HbError::ManifestInvalidAttribute;
    }
    for (std::uint8_t byte : disk.reserved) {
      if (byte != 0) {
        return HbError::ManifestReservedNotZero;
      }
    }
    for (std::uint32_t j = 0; j < i; ++j) {
      const DiskId& other = inventory.disks[j];
      if (disk.busKind == other.busKind && disk.vendorId == other.vendorId
          && disk.deviceId == other.deviceId && disk.subsystemVendorId == other.subsystemVendorId
          && disk.subsystemDeviceId == other.subsystemDeviceId
          && std::memcmp(disk.diskGuid.bytes, other.diskGuid.bytes, sizeof(disk.diskGuid.bytes)) == 0) {
        return HbError::ManifestDuplicateEntry;
      }
    }
  }
  return HbError::None;
}

HbError ValidateKey(const KeyBlob& key)
{
  if (key.size > kMaxKeyBlob) {
    return HbError::ManifestKeyTooLarge;
  }
  if (key.reserved != 0) {
    return HbError::ManifestReservedNotZero;
  }
  for (std::size_t i = key.size; i < kMaxKeyBlob; ++i) {
    if (key.data[i] != 0) {
      return HbError::ManifestReservedNotZero;
    }
  }
  return HbError::None;
}

HbError ValidatePolicy(const PolicyConstants& policy)
{
  if (policy.passwordMinLength == 0 || policy.passwordMaxLength < policy.passwordMinLength) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.pbkdf2Iterations == 0) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.saltSize != kReleaseSaltSize
      || policy.verifierSize != kReleaseVerifierSize) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.lockoutBaseDelaySeconds == 0 || policy.lockoutDelayCapSeconds < policy.lockoutBaseDelaySeconds
      || policy.lockoutUserBlockCount == 0) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.journalSlotCount == 0 || policy.journalSlotSize < 64) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.espMaxEntries > kMaxEspEntries || policy.dxeMaxRanges > kMaxDxeRanges) {
    return HbError::ManifestPolicyInvalid;
  }
  return HbError::None;
}

HbError ValidateHeader(const ManifestHeader& header, std::size_t size)
{
  if (header.magic != kManifestMagic) {
    return HbError::ManifestBadMagic;
  }
  if (header.abiVersion != kManifestAbiVersion) {
    return HbError::ManifestUnsupportedVersion;
  }
  if (header.headerSize != sizeof(ManifestHeader)) {
    return HbError::ManifestSizeMismatch;
  }
  if (size != sizeof(Manifest) || header.totalSize != size) {
    return HbError::ManifestSizeMismatch;
  }
  if (header.reserved != 0) {
    return HbError::ManifestReservedNotZero;
  }
  HbError error = ValidateText(header.productName, kMaxProductName);
  if (error != HbError::None) {
    return error;
  }
  return ValidateText(header.productVersion, kMaxProductVersion);
}

/// Общие правила тела для байтового представления и структуры в памяти.
template <typename View>
HbError ValidateBody(const View& view)
{
  const std::size_t rangeCount = view.DxeRangeCount();
  if (rangeCount > kMaxDxeRanges) {
    return HbError::ManifestCountOutOfRange;
  }
  std::uint64_t previousEnd = 0;
  for (std::size_t i = 0; i < rangeCount; ++i) {
    const RangeDigest range = view.DxeRange(i);
    const HbError error = ValidateRange(range);
    if (error != HbError::None) {
      return error;
    }
    if (i > 0 && range.offset < previousEnd) {
      return HbError::ManifestRangeOrder;
    }
    previousEnd = range.offset + range.length;
  }

  const char* ukiPath = view.UkiPath();
  HbError error = ValidatePath(ukiPath);
  if (error != HbError::None) {
    return error;
  }

  const std::size_t espCount = view.EspEntryCount();
  if (espCount > kMaxEspEntries) {
    return HbError::ManifestCountOutOfRange;
  }
  bool ukiListed = false;
  for (std::size_t i = 0; i < espCount; ++i) {
    const EspEntry entry = view.EspEntryAt(i);
    error = ValidateEspEntry(entry);
    if (error != HbError::None) {
      return error;
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (EqualsNoCase(view.EspEntryAt(j).path, entry.path)) {
        return HbError::ManifestDuplicateEntry;
      }
    }
    if (entry.kind == EspEntryKind::File && EqualsNoCase(entry.path, ukiPath)) {
      ukiListed = true;
    }
    if (EqualsNoCase(entry.path, "/loader/random-seed")) {
      if (entry.kind != EspEntryKind::File || (entry.attributes & kEfiFileReadOnly) == 0) {
        return HbError::ManifestInvalidAttribute;
      }
    }
  }
  if (!ukiListed) {
    return HbError::ManifestUkiMissing;
  }

  error = ValidateInventory(view.Inventory());
  if (error != HbError::None) {
    return error;
  }

  for (std::uint8_t index = 0; index < kSecureBootKeyCount; ++index) {
    error = ValidateKey(view.Key(static_cast<SecureBootKey>(index)));
    if (error != HbError::None) {
      return error;
    }
  }
  const SecureBootKeys keys = {
    view.Key(SecureBootKey::Pk), view.Key(SecureBootKey::Kek), view.Key(SecureBootKey::Db),
    view.Key(SecureBootKey::Dbt), view.Key(SecureBootKey::Dbx),
  };
  if (keys.pk.size == 0 || keys.kek.size == 0 || keys.db.size == 0) {
    return HbError::ManifestKeyEmpty;
  }

  return ValidatePolicy(view.Policy());
}

/// Представление структуры в памяти для общих правил ValidateBody.
class StructView {
 public:
  explicit StructView(const Manifest& manifest) : manifest_(manifest) {}

  ManifestHeader Header() const { return manifest_.header; }
  DigestTriple SecFvMainCompact() const { return manifest_.body.secFvMainCompact; }
  std::size_t DxeRangeCount() const { return manifest_.body.dxeRangeCount; }
  RangeDigest DxeRange(std::size_t index) const { return manifest_.body.dxeRanges[index]; }
  DigestTriple UkiDigest() const { return manifest_.body.uki; }
  const char* UkiPath() const { return manifest_.body.ukiPath; }
  DigestTriple DiskSector0Digest() const { return manifest_.body.diskSector0; }
  DigestTriple DiskGptDigest() const { return manifest_.body.diskGpt; }
  std::size_t EspEntryCount() const { return manifest_.body.espEntryCount; }
  EspEntry EspEntryAt(std::size_t index) const { return manifest_.body.espEntries[index]; }
  HardwareInventory Inventory() const { return manifest_.body.inventory; }
  ReleaseSecretVerifier ReleaseSecret() const { return manifest_.body.releaseSecret; }
  PolicyConstants Policy() const { return manifest_.body.policy; }

  KeyBlob Key(SecureBootKey key) const
  {
    switch (key) {
      case SecureBootKey::Pk: return manifest_.body.keys.pk;
      case SecureBootKey::Kek: return manifest_.body.keys.kek;
      case SecureBootKey::Db: return manifest_.body.keys.db;
      case SecureBootKey::Dbt: return manifest_.body.keys.dbt;
      case SecureBootKey::Dbx: return manifest_.body.keys.dbx;
    }
    return KeyBlob {};
  }

 private:
  const Manifest& manifest_;
};

constexpr std::size_t MemberOffset(std::size_t bodyMember)
{
  return offsetof(Manifest, body) + bodyMember;
}

} // namespace

// --- ManifestReader ---------------------------------------------------------

HbResult<ManifestReader> ManifestReader::Open(const void* data, std::size_t size)
{
  if (data == nullptr) {
    return HbResult<ManifestReader>::Fail(HbError::InvalidArgument);
  }
  if (size < sizeof(ManifestHeader)) {
    return HbResult<ManifestReader>::Fail(HbError::ManifestTruncated);
  }
  const ManifestReader reader(static_cast<const std::uint8_t*>(data), size);
  const ManifestHeader header = reader.Header();
  HbError error = ValidateHeader(header, size);
  if (error != HbError::None) {
    return HbResult<ManifestReader>::Fail(error);
  }
  error = ValidateBody(reader);
  if (error != HbError::None) {
    return HbResult<ManifestReader>::Fail(error);
  }
  return HbResult<ManifestReader>::Ok(reader);
}

ManifestHeader ManifestReader::Header() const
{
  return ReadAt<ManifestHeader>(offsetof(Manifest, header));
}

DigestTriple ManifestReader::SecFvMainCompact() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, secFvMainCompact)));
}

std::size_t ManifestReader::DxeRangeCount() const
{
  return ReadAt<std::uint32_t>(MemberOffset(offsetof(ManifestBody, dxeRangeCount)));
}

RangeDigest ManifestReader::DxeRange(std::size_t index) const
{
  if (index >= DxeRangeCount()) {
    return RangeDigest {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, dxeRanges));
  return ReadAt<RangeDigest>(base + index * sizeof(RangeDigest));
}

DigestTriple ManifestReader::UkiDigest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, uki)));
}

const char* ManifestReader::UkiPath() const
{
  if (data_ == nullptr) {
    return nullptr;
  }
  return reinterpret_cast<const char*>(data_ + MemberOffset(offsetof(ManifestBody, ukiPath)));
}

DigestTriple ManifestReader::DiskSector0Digest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, diskSector0)));
}

DigestTriple ManifestReader::DiskGptDigest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, diskGpt)));
}

std::size_t ManifestReader::EspEntryCount() const
{
  return ReadAt<std::uint32_t>(MemberOffset(offsetof(ManifestBody, espEntryCount)));
}

EspEntry ManifestReader::EspEntryAt(std::size_t index) const
{
  if (index >= EspEntryCount()) {
    return EspEntry {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, espEntries));
  return ReadAt<EspEntry>(base + index * sizeof(EspEntry));
}

HardwareInventory ManifestReader::Inventory() const
{
  return ReadAt<HardwareInventory>(MemberOffset(offsetof(ManifestBody, inventory)));
}

KeyBlob ManifestReader::Key(SecureBootKey key) const
{
  const std::size_t index = static_cast<std::size_t>(key);
  if (index >= kSecureBootKeyCount) {
    return KeyBlob {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, keys));
  return ReadAt<KeyBlob>(base + index * sizeof(KeyBlob));
}

ReleaseSecretVerifier ManifestReader::ReleaseSecret() const
{
  return ReadAt<ReleaseSecretVerifier>(MemberOffset(offsetof(ManifestBody, releaseSecret)));
}

PolicyConstants ManifestReader::Policy() const
{
  return ReadAt<PolicyConstants>(MemberOffset(offsetof(ManifestBody, policy)));
}

// --- Операции полного образа ------------------------------------------------

HbError ValidateManifest(const Manifest& manifest)
{
  const HbError error = ValidateHeader(manifest.header, sizeof(Manifest));
  if (error != HbError::None) {
    return error;
  }
  return ValidateBody(StructView(manifest));
}

HbResult<Manifest> ReadManifest(const void* data, std::size_t size)
{
  const HbResult<ManifestReader> opened = ManifestReader::Open(data, size);
  if (!opened) {
    return HbResult<Manifest>::Fail(opened.Error());
  }
  Manifest manifest {};
  std::memcpy(&manifest, data, sizeof(Manifest));
  return HbResult<Manifest>::Ok(manifest);
}

HbResult<std::size_t> WriteManifest(const Manifest& manifest, void* buffer, std::size_t capacity)
{
  if (buffer == nullptr) {
    return HbResult<std::size_t>::Fail(HbError::InvalidArgument);
  }
  const HbError error = ValidateManifest(manifest);
  if (error != HbError::None) {
    return HbResult<std::size_t>::Fail(error);
  }
  if (capacity < sizeof(Manifest)) {
    return HbResult<std::size_t>::Fail(HbError::BufferTooSmall);
  }
  std::memcpy(buffer, &manifest, sizeof(Manifest));
  return HbResult<std::size_t>::Ok(sizeof(Manifest));
}

} // namespace hb

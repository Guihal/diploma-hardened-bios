// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifest.hpp"
#include "HbAuthPolicyBounds.hpp"
#include <limits>
#include "ManifestFields.hpp"

namespace hb::manifest {

/// Политика манифеста: границы M3 (ValidatePolicyBounds) плюс пределы
/// ёмкостей манифеста (журнал, ESP, карта DXE).
inline HbError ValidateManifestPolicy(const PolicyConstants& policy)
{
  const HbError error = ValidatePolicyBounds(policy);
  if (error != HbError::None) {
    return error;
  }
  if (policy.journalSlotCount == 0 || policy.journalSlotSize < 64) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.espMaxEntries > kMaxEspEntries || policy.dxeMaxRanges > kMaxDxeRanges) {
    return HbError::ManifestPolicyInvalid;
  }
  return HbError::None;
}

inline HbError ValidateHeader(const ManifestHeader& header, std::size_t size)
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
inline HbError ValidateBody(const View& view)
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

  return ValidateManifestPolicy(view.Policy());
}
} // namespace hb::manifest

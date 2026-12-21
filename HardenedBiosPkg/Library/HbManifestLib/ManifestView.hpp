// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifest.hpp"
#include <limits>

namespace hb::manifest {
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
} // namespace hb::manifest

// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <HbReleaseSpec.hpp>

#include <cstring>

#include "ReleaseSpecInternal.hpp"

namespace hb {

bool IsCompleteReleaseManifest(const Manifest& manifest)
{
  // Полный манифест выпуска: UKI и оба дайджеста диска заданы. Нули означают
  // точку A (промежуточную проверку SEC), а не выпуск.
  return !IsZero(manifest.body.uki) && !IsZero(manifest.body.diskSector0) &&
         !IsZero(manifest.body.diskGpt);
}

HbResult<Manifest> BuildReleaseManifest(const char* json, std::size_t size, bool allowIncomplete)
{
  if (json == nullptr) {
    return HbResult<Manifest>::Fail(HbError::InvalidArgument);
  }
  Manifest manifest {};
  manifest.header.magic = kManifestMagic;
  manifest.header.abiVersion = kManifestAbiVersion;
  manifest.header.headerSize = sizeof(ManifestHeader);
  manifest.header.totalSize = sizeof(Manifest);

  release_detail::Reader reader(json, size);
  if (!reader.Consume('{')) {
    return HbResult<Manifest>::Fail(HbError::InvalidArgument);
  }
  bool seenName = false;
  bool seenVersion = false;
  bool seenSecret = false;
  bool seenPolicy = false;
  bool seenKeys = false;
  bool seenUki = false;
  bool seenDisk = false;
  bool seenInventory = false;
  bool seenRanges = false;
  for (;;) {
    char key[32];
    if (!reader.String(key, sizeof(key)) || !reader.Consume(':')) {
      return HbResult<Manifest>::Fail(HbError::InvalidArgument);
    }
    bool parsed = false;
    if (std::strcmp(key, "productName") == 0 && !seenName) {
      seenName = parsed = reader.String(manifest.header.productName, kMaxProductName);
    } else if (std::strcmp(key, "productVersion") == 0 && !seenVersion) {
      seenVersion = parsed = reader.String(manifest.header.productVersion, kMaxProductVersion);
    } else if (std::strcmp(key, "releaseSecret") == 0 && !seenSecret) {
      seenSecret = true;
      parsed = reader.Consume('{') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "salt") == 0 &&
               reader.HexFixed(manifest.body.releaseSecret.salt, kReleaseSaltSize) &&
               reader.Consume(',') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "verifier") == 0 &&
               reader.HexFixed(manifest.body.releaseSecret.verifier, kReleaseVerifierSize) &&
               reader.Consume('}');
    } else if (std::strcmp(key, "policy") == 0 && !seenPolicy) {
      seenPolicy = parsed = release_detail::ParsePolicy(reader, manifest.body.policy);
    } else if (std::strcmp(key, "keys") == 0 && !seenKeys) {
      seenKeys = parsed = release_detail::ParseKeys(reader, manifest.body.keys);
    } else if (std::strcmp(key, "uki") == 0 && !seenUki) {
      seenUki = true;
      parsed = reader.Consume('{') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "path") == 0 &&
               reader.String(manifest.body.ukiPath, kMaxManifestPath) &&
               reader.Consume(',') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "digest") == 0 &&
               release_detail::ParseDigest(reader, manifest.body.uki) &&
               reader.Consume('}');
    } else if (std::strcmp(key, "disk") == 0 && !seenDisk) {
      seenDisk = true;
      parsed = reader.Consume('{') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "sector0") == 0 &&
               release_detail::ParseDigest(reader, manifest.body.diskSector0) &&
               reader.Consume(',') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "gpt") == 0 &&
               release_detail::ParseDigest(reader, manifest.body.diskGpt) &&
               reader.Consume(',') &&
               reader.String(key, sizeof(key)) && reader.Consume(':') &&
               std::strcmp(key, "esp") == 0 &&
               release_detail::ParseEsp(reader, manifest.body) &&
               reader.Consume('}');
    } else if (std::strcmp(key, "inventory") == 0 && !seenInventory) {
      seenInventory = parsed = release_detail::ParseInventory(reader, manifest.body.inventory);
    } else if (std::strcmp(key, "dxeRanges") == 0 && !seenRanges) {
      seenRanges = parsed = release_detail::ParseDxeRanges(reader, manifest.body);
    }
    if (!parsed) {
      return HbResult<Manifest>::Fail(HbError::InvalidArgument);
    }
    char next = '\0';
    if (!reader.Peek(next)) {
      return HbResult<Manifest>::Fail(HbError::InvalidArgument);
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    if (!reader.Consume('}') || !reader.Done()) {
      return HbResult<Manifest>::Fail(HbError::InvalidArgument);
    }
    break;
  }
  const bool complete = seenName && seenVersion && seenSecret && seenPolicy && seenKeys && seenUki &&
                        seenDisk && seenInventory && seenRanges;
  if (!complete) {
    return HbResult<Manifest>::Fail(HbError::InvalidArgument);
  }
  if (!allowIncomplete && !IsCompleteReleaseManifest(manifest)) {
    return HbResult<Manifest>::Fail(HbError::ManifestIncomplete);
  }
  return HbResult<Manifest>::Ok(manifest);
}

} // namespace hb

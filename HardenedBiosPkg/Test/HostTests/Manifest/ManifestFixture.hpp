// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
template <typename Digest>
void FillDigest(Digest& digest, std::uint8_t seed)
{
  for (std::size_t i = 0; i < sizeof(digest.bytes); ++i) {
    digest.bytes[i] = static_cast<std::uint8_t>(seed + i);
  }
}

void FillTriple(DigestTriple& digest, std::uint8_t seed)
{
  FillDigest(digest.sha256, seed);
  FillDigest(digest.sha512, static_cast<std::uint8_t>(seed + 1));
  FillDigest(digest.streebog256, static_cast<std::uint8_t>(seed + 2));
}

void SetPath(char (&target)[kMaxManifestPath], const char* value)
{
  std::memset(target, 0, sizeof(target));
  std::strncpy(target, value, sizeof(target) - 1);
}

void SetText(char* target, std::size_t capacity, const char* value)
{
  std::memset(target, 0, capacity);
  std::strncpy(target, value, capacity - 1);
}

void SetKey(KeyBlob& key, std::uint32_t size, std::uint8_t seed)
{
  key.size = size;
  key.reserved = 0;
  std::memset(key.data, 0, sizeof(key.data));
  for (std::uint32_t i = 0; i < size; ++i) {
    key.data[i] = static_cast<std::uint8_t>(seed + i);
  }
}

EspEntry MakeEspEntry(EspEntryKind kind, const char* path, std::uint64_t attributes, std::uint8_t digestSeed)
{
  EspEntry entry {};
  entry.kind = kind;
  entry.attributes = attributes;
  SetPath(entry.path, path);
  if (kind == EspEntryKind::File) {
    FillTriple(entry.digest, digestSeed);
  }
  return entry;
}

/// Эталонный фикстурный манифест: все разделы заполнены корректно.
Manifest ReferenceManifest()
{
  Manifest manifest {};
  manifest.header.magic = kManifestMagic;
  manifest.header.abiVersion = kManifestAbiVersion;
  manifest.header.headerSize = sizeof(ManifestHeader);
  manifest.header.totalSize = sizeof(Manifest);
  manifest.header.reserved = 0;
  SetText(manifest.header.productName, kMaxProductName, "Hardened BIOS");
  SetText(manifest.header.productVersion, kMaxProductVersion, "1.0.0");

  FillTriple(manifest.body.secFvMainCompact, 0x10);

  manifest.body.dxeRangeCount = 2;
  manifest.body.dxeRanges[0].offset = 0;
  manifest.body.dxeRanges[0].length = 0x1000;
  FillTriple(manifest.body.dxeRanges[0].digest, 0x20);
  manifest.body.dxeRanges[1].offset = 0x1000;
  manifest.body.dxeRanges[1].length = 0x2000;
  FillTriple(manifest.body.dxeRanges[1].digest, 0x30);

  FillTriple(manifest.body.uki, 0x40);
  SetPath(manifest.body.ukiPath, "/EFI/Linux/hb-linux.efi");
  FillTriple(manifest.body.diskSector0, 0x50);
  FillTriple(manifest.body.diskGpt, 0x60);

  manifest.body.espEntryCount = 4;
  manifest.body.espEntries[0] = MakeEspEntry(EspEntryKind::Directory, "/EFI", kEfiFileDirectory, 0);
  manifest.body.espEntries[1] = MakeEspEntry(EspEntryKind::Directory, "/EFI/Linux", kEfiFileDirectory, 0);
  manifest.body.espEntries[2] = MakeEspEntry(EspEntryKind::File, "/EFI/Linux/hb-linux.efi", 0, 0x70);
  manifest.body.espEntries[3] = MakeEspEntry(EspEntryKind::File, "/loader/random-seed", kEfiFileReadOnly, 0x80);

  manifest.body.inventory.pciCount = 2;
  manifest.body.inventory.pciDevices[0] = { 0x8086, 0x29C0, 0x1AF4, 0x1100, { 0x06, 0x00, 0x00 }, 0x00 };
  manifest.body.inventory.pciDevices[1] = { 0x1AF4, 0x1001, 0x1AF4, 0x0001, { 0x01, 0x00, 0x00 }, 0x00 };
  manifest.body.inventory.diskCount = 1;
  manifest.body.inventory.disks[0].busKind = DiskBusKind::Virtio;
  manifest.body.inventory.disks[0].vendorId = 0x1AF4;
  manifest.body.inventory.disks[0].deviceId = 0x1001;
  manifest.body.inventory.disks[0].subsystemVendorId = 0x1AF4;
  manifest.body.inventory.disks[0].subsystemDeviceId = 0x0001;
  for (std::size_t i = 0; i < sizeof(manifest.body.inventory.disks[0].diskGuid.bytes); ++i) {
    manifest.body.inventory.disks[0].diskGuid.bytes[i] = static_cast<std::uint8_t>(0x90 + i);
  }

  SetKey(manifest.body.keys.pk, 32, 0xA0);
  SetKey(manifest.body.keys.kek, 32, 0xB0);
  SetKey(manifest.body.keys.db, 64, 0xC0);
  SetKey(manifest.body.keys.dbt, 32, 0xD0);
  SetKey(manifest.body.keys.dbx, 16, 0xE0);

  for (std::size_t i = 0; i < kReleaseSaltSize; ++i) {
    manifest.body.releaseSecret.salt[i] = static_cast<std::uint8_t>(i);
  }
  for (std::size_t i = 0; i < kReleaseVerifierSize; ++i) {
    manifest.body.releaseSecret.verifier[i] = static_cast<std::uint8_t>(0x40 + i);
  }

  manifest.body.policy.passwordMinLength = 15;
  manifest.body.policy.passwordMaxLength = 64;
  manifest.body.policy.pbkdf2Iterations = 600000;
  manifest.body.policy.saltSize = 16;
  manifest.body.policy.verifierSize = 32;
  manifest.body.policy.lockoutBaseDelaySeconds = 30;
  manifest.body.policy.lockoutDelayCapSeconds = 3600;
  manifest.body.policy.lockoutUserBlockCount = 12;
  manifest.body.policy.journalSlotCount = 128;
  manifest.body.policy.journalSlotSize = 256;
  manifest.body.policy.espMaxEntries = kMaxEspEntries;
  manifest.body.policy.dxeMaxRanges = kMaxDxeRanges;
  return manifest;
}

std::uint16_t Code(HbError error)
{
  return static_cast<std::uint16_t>(error);
}

bool Serialize(const Manifest& manifest, std::uint8_t (&buffer)[sizeof(Manifest)])
{
  const HbResult<std::size_t> written = WriteManifest(manifest, buffer, sizeof(buffer));
  return written.IsOk() && written.Value() == sizeof(buffer);
}
} // namespace

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
void FillDigest(std::uint8_t* bytes, std::size_t size, std::uint8_t seed)
{
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = static_cast<std::uint8_t>(seed + i);
  }
}

void FillTriple(DigestTriple& digest, std::uint8_t seed)
{
  FillDigest(digest.sha256.bytes, sizeof(digest.sha256.bytes), seed);
  FillDigest(digest.sha512.bytes, sizeof(digest.sha512.bytes), static_cast<std::uint8_t>(seed + 1));
  FillDigest(digest.streebog256.bytes, sizeof(digest.streebog256.bytes), static_cast<std::uint8_t>(seed + 2));
}

void SetPath(char (&target)[kMaxManifestPath], const char* value)
{
  std::memset(target, 0, sizeof(target));
  std::strncpy(target, value, sizeof(target) - 1);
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

EspEntry MakeEspEntry(EspEntryKind kind, const char* path, std::uint64_t attributes, std::uint8_t seed)
{
  EspEntry entry {};
  entry.kind = kind;
  entry.attributes = attributes;
  SetPath(entry.path, path);
  if (kind == EspEntryKind::File) {
    FillTriple(entry.digest, seed);
  }
  return entry;
}

Manifest ReferenceFixture()
{
  Manifest manifest {};
  manifest.header.magic = kManifestMagic;
  manifest.header.abiVersion = kManifestAbiVersion;
  manifest.header.headerSize = sizeof(ManifestHeader);
  manifest.header.totalSize = sizeof(Manifest);
  std::strncpy(manifest.header.productName, "Hardened BIOS", kMaxProductName - 1);
  std::strncpy(manifest.header.productVersion, "1.0.0", kMaxProductVersion - 1);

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
  FillDigest(manifest.body.inventory.disks[0].diskGuid.bytes,
             sizeof(manifest.body.inventory.disks[0].diskGuid.bytes), 0x90);

  SetKey(manifest.body.keys.pk, 32, 0xA0);
  SetKey(manifest.body.keys.kek, 32, 0xB0);
  SetKey(manifest.body.keys.db, 64, 0xC0);
  SetKey(manifest.body.keys.dbt, 32, 0xD0);
  SetKey(manifest.body.keys.dbx, 16, 0xE0);

  FillDigest(manifest.body.releaseSecret.salt, kReleaseSaltSize, 0x01);
  FillDigest(manifest.body.releaseSecret.verifier, kReleaseVerifierSize, 0x40);

  manifest.body.policy = {
    15, 64, 600000, 16, 32, 30, 3600, 12, 128, 256,
    static_cast<std::uint32_t>(kMaxEspEntries), static_cast<std::uint32_t>(kMaxDxeRanges),
  };
  return manifest;
}


} // namespace

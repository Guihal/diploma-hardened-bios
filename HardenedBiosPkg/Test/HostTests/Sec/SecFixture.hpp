// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
std::vector<std::uint8_t> MakeFvMain(
  const std::vector<std::uint8_t>& guidedSection,
  bool secondSection = false,
  bool largeFile = false
)
{
  std::vector<std::uint8_t> fv = MakeFv();
  std::vector<std::uint8_t> data = guidedSection;
  if (secondSection) {
    const std::vector<std::uint8_t> extra = MakeGuidedSection(kGuidedSectionGuid, {0x01, 0x02, 0x03});
    data.insert(data.end(), extra.begin(), extra.end());
  }
  AppendFile(fv, kFvHeaderSize, kFvMainFileGuid, 0x0B, data, largeFile);
  return fv;
}

DigestTriple DigestOf(const std::vector<std::uint8_t>& data)
{
  DigestTriple digest {};
  const HbResult<void> sha256 = hb::Sha256(data.data(), data.size(), digest.sha256.bytes);
  const HbResult<void> sha512 = hb::Sha512(data.data(), data.size(), digest.sha512.bytes);
  const HbResult<void> streebog = hb::Streebog256(data.data(), data.size(), digest.streebog256.bytes);
  ASSERT(sha256.IsOk() && sha512.IsOk() && streebog.IsOk());
  return digest;
}

Manifest ReferenceManifest(const DigestTriple& secDigest)
{
  Manifest manifest {};
  manifest.header.magic = kManifestMagic;
  manifest.header.abiVersion = kManifestAbiVersion;
  manifest.header.headerSize = sizeof(ManifestHeader);
  manifest.header.totalSize = sizeof(Manifest);
  std::strncpy(manifest.header.productName, "Hardened BIOS", kMaxProductName - 1);
  std::strncpy(manifest.header.productVersion, "1.0.0", kMaxProductVersion - 1);

  manifest.body.secFvMainCompact = secDigest;
  manifest.body.dxeRangeCount = 0;
  manifest.body.espEntryCount = 1;
  manifest.body.espEntries[0].kind = EspEntryKind::File;
  manifest.body.espEntries[0].attributes = 0;
  std::strncpy(manifest.body.espEntries[0].path, "/EFI/Linux/hb.efi", kMaxManifestPath - 1);
  manifest.body.espEntries[0].digest = secDigest;
  std::strncpy(manifest.body.ukiPath, "/EFI/Linux/hb.efi", kMaxManifestPath - 1);

  manifest.body.inventory.pciCount = 0;
  manifest.body.inventory.diskCount = 0;

  for (std::uint32_t i = 0; i < 32; ++i) {
    manifest.body.keys.pk.data[i] = static_cast<std::uint8_t>(0x10 + i);
    manifest.body.keys.kek.data[i] = static_cast<std::uint8_t>(0x20 + i);
    manifest.body.keys.db.data[i] = static_cast<std::uint8_t>(0x30 + i);
  }
  manifest.body.keys.pk.size = 32;
  manifest.body.keys.kek.size = 32;
  manifest.body.keys.db.size = 32;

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

std::vector<std::uint8_t> Serialize(const Manifest& manifest)
{
  std::vector<std::uint8_t> buffer(sizeof(Manifest), 0);
  const HbResult<std::size_t> written = WriteManifest(manifest, buffer.data(), buffer.size());
  ASSERT(written.IsOk() && written.Value() == buffer.size());
  return buffer;
}

/// SEC FV с манифестом: RAW-секция внутри FREEFORM-файла либо данные файла целиком.
std::vector<std::uint8_t> MakeSecFv(
  const std::vector<std::uint8_t>& manifestImage,
  bool rawSection = true,
  std::size_t extraFiles = 0,
  bool largeFile = false
)
{
  std::vector<std::uint8_t> fv = MakeFv(0x34000); // размер SECFV, включая тест дубликата
  const std::uint8_t freeformGuid[16] = {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                                        0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50};
  const std::vector<std::uint8_t> payload = rawSection ? MakeRawSection(manifestImage) : manifestImage;
  std::size_t offset = AppendFile(fv, kFvHeaderSize, freeformGuid, 0x02, payload, largeFile);
  for (std::size_t i = 0; i < extraFiles; ++i) {
    offset = AppendFile(fv, offset, freeformGuid, 0x02, MakeRawSection(manifestImage));
  }
  return fv;
}

std::uint16_t Code(HbError error)
{
  return static_cast<std::uint16_t>(error);
}

/// Собрать валидную пару (SEC FV, FVMAIN) с манифестом на реальный дайджест секции.
struct Fixture {
  std::vector<std::uint8_t> secFv;
  std::vector<std::uint8_t> fvMain;
  std::size_t sectionOffset;
  std::size_t sectionSize;
};

Fixture MakeFixture()
{
  const std::vector<std::uint8_t> body = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05};
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, body);
  Fixture fixture {};
  fixture.fvMain = MakeFvMain(section);
  fixture.secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));
  fixture.sectionOffset = kFvHeaderSize + kFfsHeaderSize;
  fixture.sectionSize = section.size();
  return fixture;
}
} // namespace

/** @file
  Host-тесты ядра M1 PlatformSec: структурный разбор SEC FV и FVMAIN_COMPACT.

  Каждый тест строит реальный байтовый образ FV/FFS/секции и проверяет
  наблюдаемое свойство контракта: положительный разбор, отказ на каждом классе
  повреждения (тип, GUID, границы, длина, повтор секции, манифест, дайджест).
  Собирается и исполняется tools/hb/test.py --suite sec.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <HbCrypto.hpp>
#include <HbErrors.hpp>
#include <HbManifest.hpp>
#include <HbResult.hpp>

#include "../../../Library/HbSecManifestCheck/HbSecCheckCore.hpp"

#define UNIT_TEST_NAME     "Hardened BIOS SEC FV check"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

namespace {

constexpr std::uint32_t kFvSignature = 0x4856465Fu;
constexpr std::size_t   kFvHeaderSize = 56;
constexpr std::size_t   kFfsHeaderSize = 24;
constexpr std::size_t   kFfsHeader2Size = 32;
constexpr std::size_t   kImageSize = 0x10000;

constexpr std::uint8_t kFvMainFileGuid[16] = {
  0x93, 0xFD, 0x21, 0x9E, 0x72, 0x9C, 0x15, 0x4C,
  0x8C, 0x4B, 0xE7, 0x7F, 0x1D, 0xB2, 0xD7, 0x92,
};
constexpr std::uint8_t kGuidedSectionGuid[16] = {
  0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42,
  0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF,
};

void WriteU16(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint16_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

void WriteU24(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
  buffer[offset + 2] = static_cast<std::uint8_t>(value >> 16);
}

void WriteU32(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  for (std::size_t i = 0; i < 4; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

void WriteU64(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint64_t value)
{
  for (std::size_t i = 0; i < 8; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

std::size_t Align8(std::size_t value)
{
  return (value + 7) & ~static_cast<std::size_t>(7);
}

std::vector<std::uint8_t> MakeFv(std::size_t size = kImageSize)
{
  std::vector<std::uint8_t> fv(size, 0xFF);
  WriteU64(fv, 32, size);
  WriteU32(fv, 40, kFvSignature);
  WriteU16(fv, 48, static_cast<std::uint16_t>(kFvHeaderSize));
  return fv;
}

std::size_t AppendFile(
  std::vector<std::uint8_t>& fv,
  std::size_t offset,
  const std::uint8_t guid[16],
  std::uint8_t type,
  const std::vector<std::uint8_t>& data,
  bool large = false
)
{
  offset = Align8(offset);
  const std::size_t headerSize = large ? kFfsHeader2Size : kFfsHeaderSize;
  const std::size_t fileSize = headerSize + data.size();
  for (std::size_t i = 0; i < 16; ++i) {
    fv[offset + i] = guid[i];
  }
  fv[offset + 18] = type;
  fv[offset + 19] = large ? 0x01 : 0x00;
  if (large) {
    WriteU24(fv, offset + 20, 0);
    WriteU64(fv, offset + 24, fileSize);
  } else {
    WriteU24(fv, offset + 20, static_cast<std::uint32_t>(fileSize));
  }
  std::memcpy(fv.data() + offset + headerSize, data.data(), data.size());
  return Align8(offset + fileSize);
}

std::vector<std::uint8_t> MakeRawSection(const std::vector<std::uint8_t>& body)
{
  std::vector<std::uint8_t> section(4 + body.size(), 0);
  WriteU24(section, 0, static_cast<std::uint32_t>(section.size()));
  section[3] = 0x19;
  std::memcpy(section.data() + 4, body.data(), body.size());
  return section;
}

std::vector<std::uint8_t> MakeGuidedSection(
  const std::uint8_t guid[16],
  const std::vector<std::uint8_t>& body,
  bool extended = false
)
{
  const std::size_t common = extended ? 8 : 4;
  const std::size_t guidedHeader = common + 16 + 2 + 2;
  const std::size_t total = guidedHeader + body.size();
  std::vector<std::uint8_t> section(total, 0);
  if (extended) {
    WriteU24(section, 0, 0xFFFFFF);
    section[3] = 0x02;
    WriteU32(section, 4, static_cast<std::uint32_t>(total));
  } else {
    WriteU24(section, 0, static_cast<std::uint32_t>(total));
    section[3] = 0x02;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    section[common + i] = guid[i];
  }
  WriteU16(section, common + 16, static_cast<std::uint16_t>(guidedHeader));
  WriteU16(section, common + 18, 0x0001);
  std::memcpy(section.data() + guidedHeader, body.data(), body.size());
  return section;
}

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
  // Манифест ABI v2 занимает ~43120 Б: под N+1 копий (основной файл + extraFiles)
  // нужен буфер больше одной страницы 64K, иначе AppendFile выходит за границы.
  std::vector<std::uint8_t> fv = MakeFv(kImageSize * (1 + extraFiles));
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

STATIC
UNIT_TEST_STATUS
EFIAPI
AcceptsReferenceImage(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const Fixture fixture = MakeFixture();
  SecFvMainCheck input {};
  input.secFv = fixture.secFv.data();
  input.secFvSize = fixture.secFv.size();
  input.fvMain = fixture.fvMain.data();
  input.fvMainSize = fixture.fvMain.size();

  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_TRUE(report.IsOk());
  UT_ASSERT_EQUAL(report.Value().section.offset, fixture.sectionOffset);
  UT_ASSERT_EQUAL(report.Value().section.size, fixture.sectionSize);
  UT_ASSERT_TRUE(report.Value().manifest.offset > 0);
  UT_ASSERT_EQUAL(report.Value().manifest.size, sizeof(Manifest));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
AcceptsDirectManifestPayload(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> body = {0x11, 0x22, 0x33};
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, body);
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))), false);

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  UT_ASSERT_TRUE(VerifyFvMainCompact(input).IsOk());
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
AcceptsExtendedSection(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> body = {0x51, 0x52, 0x53, 0x54};
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, body, true);
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_TRUE(report.IsOk());
  UT_ASSERT_EQUAL(report.Value().section.size, section.size());
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
AcceptsLargeManifestFile(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x61});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv =
    MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))), true, 0, true);

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  UT_ASSERT_TRUE(VerifyFvMainCompact(input).IsOk());
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsForeignFvImageFile(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x71});
  std::vector<std::uint8_t> fvMain = MakeFv();
  std::uint8_t foreignGuid[16] = {0};
  foreignGuid[0] = 0xAA;
  std::size_t offset = AppendFile(fvMain, kFvHeaderSize, foreignGuid, 0x0B,
                                 MakeGuidedSection(kGuidedSectionGuid, {0x72}));
  AppendFile(fvMain, offset, kFvMainFileGuid, 0x0B, section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsMissingManifest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x01});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeFv();

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecManifestInvalid));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsAmbiguousManifest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x01});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(
    Serialize(ReferenceManifest(DigestOf(section))),
    true,
    1
  );

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecManifestInvalid));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsCorruptManifest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x01});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  std::vector<std::uint8_t> manifest = Serialize(ReferenceManifest(DigestOf(section)));
  manifest[0] = 'H';
  manifest[1] = 'B';
  manifest[2] = 'M';
  manifest[3] = 'F';
  manifest.resize(manifest.size() - 1); // магия верна, длина неверна
  const std::vector<std::uint8_t> secFv = MakeSecFv(manifest);

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecManifestInvalid));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsWrongGuidedGuid(
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t wrongGuid[16];
  std::memcpy(wrongGuid, kGuidedSectionGuid, sizeof(wrongGuid));
  wrongGuid[15] ^= 0xFF;
  const std::vector<std::uint8_t> section = MakeGuidedSection(wrongGuid, {0x01});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsDuplicateGuidedSection(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x01});
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section, true);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsSectionBeyondFile(
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, {0x01, 0x02});
  WriteU24(section, 0, static_cast<std::uint32_t>(section.size() + 0x100));
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestOf(section))));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fvMain.data();
  input.fvMainSize = fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsNonGuidedSection(
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::vector<std::uint8_t> fv = MakeFv();
  AppendFile(fv, kFvHeaderSize, kFvMainFileGuid, 0x0B, MakeRawSection({0x01, 0x02}));
  const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(ReferenceManifest(DigestTriple {})));

  SecFvMainCheck input {};
  input.secFv = secFv.data();
  input.secFvSize = secFv.size();
  input.fvMain = fv.data();
  input.fvMainSize = fv.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsChangedVolumeByte(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Fixture fixture = MakeFixture();
  fixture.fvMain[fixture.sectionOffset + fixture.sectionSize - 1] ^= 0x01;

  SecFvMainCheck input {};
  input.secFv = fixture.secFv.data();
  input.secFvSize = fixture.secFv.size();
  input.fvMain = fixture.fvMain.data();
  input.fvMainSize = fixture.fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsEachWrongDigest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const std::vector<std::uint8_t> body = {0x77, 0x66, 0x55};
  const std::vector<std::uint8_t> section = MakeGuidedSection(kGuidedSectionGuid, body);
  const std::vector<std::uint8_t> fvMain = MakeFvMain(section);
  const DigestTriple correct = DigestOf(section);

  for (int algorithm = 0; algorithm < 3; ++algorithm) {
    Manifest manifest = ReferenceManifest(correct);
    if (algorithm == 0) {
      manifest.body.secFvMainCompact.sha256.bytes[0] ^= 0xFF;
    } else if (algorithm == 1) {
      manifest.body.secFvMainCompact.sha512.bytes[0] ^= 0xFF;
    } else {
      manifest.body.secFvMainCompact.streebog256.bytes[0] ^= 0xFF;
    }
    const std::vector<std::uint8_t> secFv = MakeSecFv(Serialize(manifest));

    SecFvMainCheck input {};
    input.secFv = secFv.data();
    input.secFvSize = secFv.size();
    input.fvMain = fvMain.data();
    input.fvMainSize = fvMain.size();
    const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
    UT_ASSERT_FALSE(report.IsOk());
    UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));
  }
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsMalformedFvHeader(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Fixture fixture = MakeFixture();
  WriteU32(fixture.fvMain, 40, 0); // нет сигнатуры FV
  SecFvMainCheck input {};
  input.secFv = fixture.secFv.data();
  input.secFvSize = fixture.secFv.size();
  input.fvMain = fixture.fvMain.data();
  input.fvMainSize = fixture.fvMain.size();
  const HbResult<SecFvMainReport> report = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(report.IsOk());
  UT_ASSERT_EQUAL(Code(report.Error()), Code(HbError::SecDigestMismatch));

  WriteU32(fixture.fvMain, 40, kFvSignature); // восстановить FVMAIN
  WriteU32(fixture.secFv, 40, 0);
  input.fvMain = fixture.fvMain.data();
  input.fvMainSize = fixture.fvMain.size();
  const HbResult<SecFvMainReport> manifestReport = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(manifestReport.IsOk());
  UT_ASSERT_EQUAL(Code(manifestReport.Error()), Code(HbError::SecManifestInvalid));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsTruncatedBuffers(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Fixture fixture = MakeFixture();
  SecFvMainCheck input {};
  input.secFv = fixture.secFv.data();
  input.secFvSize = fixture.secFv.size() - 1;
  input.fvMain = fixture.fvMain.data();
  input.fvMainSize = fixture.fvMain.size();
  const HbResult<SecFvMainReport> shortSec = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(shortSec.IsOk());
  UT_ASSERT_EQUAL(Code(shortSec.Error()), Code(HbError::SecManifestInvalid));

  input.secFvSize = fixture.secFv.size();
  input.fvMainSize = fixture.fvMain.size() - 1;
  const HbResult<SecFvMainReport> shortMain = VerifyFvMainCompact(input);
  UT_ASSERT_FALSE(shortMain.IsOk());
  UT_ASSERT_EQUAL(Code(shortMain.Error()), Code(HbError::SecDigestMismatch));
  return UNIT_TEST_PASSED;
}

EFI_STATUS
EFIAPI
UefiTestMain (
  VOID
  )
{
  UNIT_TEST_FRAMEWORK_HANDLE framework = NULL;
  UNIT_TEST_SUITE_HANDLE     secSuite  = NULL;

  EFI_STATUS status = InitUnitTestFramework(&framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(status)) {
    return status;
  }

  status = CreateUnitTestSuite(&secSuite, framework, "SEC FV check", "HbSec", NULL, NULL);
  if (EFI_ERROR(status)) {
    FreeUnitTestFramework(framework);
    return status;
  }

  AddTestCase(secSuite, "Reference image accepted", "sec-ok", AcceptsReferenceImage, NULL, NULL, NULL);
  AddTestCase(secSuite, "Direct manifest payload", "sec-direct", AcceptsDirectManifestPayload, NULL, NULL, NULL);
  AddTestCase(secSuite, "Extended section", "sec-ext", AcceptsExtendedSection, NULL, NULL, NULL);
  AddTestCase(secSuite, "Large manifest file", "sec-large", AcceptsLargeManifestFile, NULL, NULL, NULL);
  AddTestCase(secSuite, "Foreign FV image file", "sec-foreign", RejectsForeignFvImageFile, NULL, NULL, NULL);
  AddTestCase(secSuite, "Missing manifest", "sec-no-manifest", RejectsMissingManifest, NULL, NULL, NULL);
  AddTestCase(secSuite, "Ambiguous manifest", "sec-ambiguous", RejectsAmbiguousManifest, NULL, NULL, NULL);
  AddTestCase(secSuite, "Corrupt manifest", "sec-corrupt", RejectsCorruptManifest, NULL, NULL, NULL);
  AddTestCase(secSuite, "Wrong guided GUID", "sec-guid", RejectsWrongGuidedGuid, NULL, NULL, NULL);
  AddTestCase(secSuite, "Duplicate guided section", "sec-dup", RejectsDuplicateGuidedSection, NULL, NULL, NULL);
  AddTestCase(secSuite, "Section beyond file", "sec-length", RejectsSectionBeyondFile, NULL, NULL, NULL);
  AddTestCase(secSuite, "Non-guided section", "sec-type", RejectsNonGuidedSection, NULL, NULL, NULL);
  AddTestCase(secSuite, "Changed volume byte", "sec-byte", RejectsChangedVolumeByte, NULL, NULL, NULL);
  AddTestCase(secSuite, "Each wrong digest", "sec-digests", RejectsEachWrongDigest, NULL, NULL, NULL);
  AddTestCase(secSuite, "Malformed FV header", "sec-fv", RejectsMalformedFvHeader, NULL, NULL, NULL);
  AddTestCase(secSuite, "Truncated buffers", "sec-truncated", RejectsTruncatedBuffers, NULL, NULL, NULL);

  status = RunAllTestSuites(framework);
  FreeUnitTestFramework(framework);
  return status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain();
}

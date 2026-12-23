/** @file
  Host-тесты контракта U2: манифест выпуска, каталог событий, коды отказа, HbResult.

  Каждый тест проверяет наблюдаемое свойство контракта: round-trip, отказ на
  конкретном классе повреждения, целостность таблиц. Собирается и исполняется
  tools/hb/test.py --suite manifest.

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

#include <HbErrors.hpp>
#include <HbErrorText.h>
#include <HbEventCatalog.hpp>
#include <HbManifest.hpp>
#include <HbResult.hpp>

#define UNIT_TEST_NAME     "Hardened BIOS manifest"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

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

STATIC
UNIT_TEST_STATUS
EFIAPI
LayoutIsPinned(
  IN UNIT_TEST_CONTEXT Context
  )
{
  UT_ASSERT_EQUAL(sizeof(Manifest), 43120u);
  UT_ASSERT_EQUAL(sizeof(ManifestHeader), 112u);
  UT_ASSERT_EQUAL(sizeof(DigestTriple), 128u);
  UT_ASSERT_EQUAL(sizeof(RangeDigest), 144u);
  UT_ASSERT_EQUAL(sizeof(EspEntry), 400u);
  UT_ASSERT_EQUAL(sizeof(KeyBlob), 2056u);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RoundTripPreservesManifest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const Manifest source = ReferenceManifest();
  std::uint8_t buffer[sizeof(Manifest)];
  UT_ASSERT_TRUE(Serialize(source, buffer));

  const HbResult<Manifest> read = ReadManifest(buffer, sizeof(buffer));
  UT_ASSERT_TRUE(read.IsOk());
  UT_ASSERT_EQUAL(std::memcmp(&source, &read.Value(), sizeof(Manifest)), 0);

  const HbResult<ManifestReader> view = ManifestReader::Open(buffer, sizeof(buffer));
  UT_ASSERT_TRUE(view.IsOk());
  UT_ASSERT_EQUAL(view.Value().DxeRangeCount(), 2u);
  UT_ASSERT_EQUAL(view.Value().EspEntryCount(), 4u);
  UT_ASSERT_TRUE(std::strcmp(view.Value().UkiPath(), source.body.ukiPath) == 0);
  UT_ASSERT_EQUAL(view.Value().Key(SecureBootKey::Db).size, 64u);
  UT_ASSERT_EQUAL(view.Value().Policy().pbkdf2Iterations, 600000u);
  UT_ASSERT_EQUAL(view.Value().Inventory().diskCount, 1u);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsBadMagic(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.header.magic ^= 1u;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestBadMagic));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsUnsupportedVersion(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.header.abiVersion = kManifestAbiVersion + 1;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestUnsupportedVersion));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsTruncatedInput(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const Manifest source = ReferenceManifest();
  std::uint8_t buffer[sizeof(Manifest)];
  UT_ASSERT_TRUE(Serialize(source, buffer));

  const HbResult<ManifestReader> headerOnly = ManifestReader::Open(buffer, sizeof(ManifestHeader) - 1);
  UT_ASSERT_FALSE(headerOnly.IsOk());
  UT_ASSERT_EQUAL(Code(headerOnly.Error()), Code(HbError::ManifestTruncated));

  const HbResult<ManifestReader> shortBody = ManifestReader::Open(buffer, sizeof(Manifest) - 1);
  UT_ASSERT_FALSE(shortBody.IsOk());
  UT_ASSERT_EQUAL(Code(shortBody.Error()), Code(HbError::ManifestSizeMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsSizeMismatch(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.header.totalSize += 8;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestSizeMismatch));

  manifest = ReferenceManifest();
  manifest.header.headerSize -= 4;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestSizeMismatch));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsCountOutOfRange(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.espEntryCount = kMaxEspEntries + 1;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestCountOutOfRange));

  manifest = ReferenceManifest();
  manifest.body.dxeRangeCount = kMaxDxeRanges + 1;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestCountOutOfRange));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsRangeOverflowAndOrder(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.dxeRanges[0].offset = ~std::uint64_t { 0 } - 1;
  manifest.body.dxeRanges[0].length = 8;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestRangeOverflow));

  manifest = ReferenceManifest();
  manifest.body.dxeRanges[1].offset = 0x800; // пересекается с [0, 0x1000)
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestRangeOrder));

  manifest = ReferenceManifest();
  manifest.body.dxeRanges[0].length = 0;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestRangeOrder));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsNonCanonicalPaths(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const char* badPaths[] = {
    "EFI/Linux/hb-linux.efi",
    "/EFI//hb-linux.efi",
    "/EFI/./hb-linux.efi",
    "/EFI/../hb-linux.efi",
    "/EFI/Linux/",
    "/EFI\\Linux\\hb-linux.efi",
  };
  for (const char* bad : badPaths) {
    Manifest manifest = ReferenceManifest();
    SetPath(manifest.body.espEntries[2].path, bad);
    UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestInvalidPath));
  }
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsDuplicateEspEntry(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  SetPath(manifest.body.espEntries[3].path, "/efi/linux/HB-LINUX.EFI");
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestDuplicateEntry));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsUkiNotInEspList(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  SetPath(manifest.body.ukiPath, "/EFI/Linux/other.efi");
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestUkiMissing));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsWritableRandomSeed(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.espEntries[3].attributes = 0;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestInvalidAttribute));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsDirectoryWithDigest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.espEntries[0].digest.sha256.bytes[0] = 1;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestInvalidAttribute));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsKeyViolations(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.keys.db.size = static_cast<std::uint32_t>(kMaxKeyBlob + 1);
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestKeyTooLarge));

  manifest = ReferenceManifest();
  manifest.body.keys.db.data[kMaxKeyBlob - 1] = 1; // хвост за пределами size
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestReservedNotZero));

  manifest = ReferenceManifest();
  manifest.body.keys.pk.size = 0;
  std::memset(manifest.body.keys.pk.data, 0, sizeof(manifest.body.keys.pk.data));
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestKeyEmpty));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsInvalidPolicy(
  IN UNIT_TEST_CONTEXT Context
  )
{
  Manifest manifest = ReferenceManifest();
  manifest.body.policy.passwordMinLength = 0;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestPolicyInvalid));

  manifest = ReferenceManifest();
  manifest.body.policy.passwordMaxLength = 14;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestPolicyInvalid));

  manifest = ReferenceManifest();
  manifest.body.policy.saltSize = 8;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestPolicyInvalid));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
RejectsSmallBuffer(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const Manifest manifest = ReferenceManifest();
  std::uint8_t buffer[sizeof(Manifest)];
  const HbResult<std::size_t> written = WriteManifest(manifest, buffer, sizeof(buffer) - 1);
  UT_ASSERT_FALSE(written.IsOk());
  UT_ASSERT_EQUAL(Code(written.Error()), Code(HbError::BufferTooSmall));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
EventCatalogIsConsistent(
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::size_t count = 0;
  const EventInfo* catalog = EventCatalog(count);
  UT_ASSERT_TRUE(catalog != nullptr);
  UT_ASSERT_TRUE(count > 0);
  for (std::size_t i = 0; i < count; ++i) {
    UT_ASSERT_TRUE(catalog[i].name != nullptr);
    UT_ASSERT_TRUE(catalog[i].name[0] != '\0');
    UT_ASSERT_TRUE(static_cast<std::uint8_t>(catalog[i].severity)
                   <= static_cast<std::uint8_t>(EventSeverity::Debug));
    const HbResult<EventInfo> lookup = LookupEvent(static_cast<std::uint16_t>(catalog[i].code));
    UT_ASSERT_TRUE(lookup.IsOk());
    UT_ASSERT_EQUAL(static_cast<std::uint16_t>(lookup.Value().code),
                    static_cast<std::uint16_t>(catalog[i].code));
    for (std::size_t j = i + 1; j < count; ++j) {
      UT_ASSERT_TRUE(catalog[i].code != catalog[j].code);
    }
  }
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
EventLookupKnownAndUnknown(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const HbResult<EventInfo> known = LookupEvent(static_cast<std::uint16_t>(HbEventCode::AuthLoginFailure));
  UT_ASSERT_TRUE(known.IsOk());
  UT_ASSERT_TRUE(std::strcmp(known.Value().name, "Неуспешная попытка входа") == 0);
  UT_ASSERT_TRUE(known.Value().table == GostEventTable::Authentication);
  UT_ASSERT_TRUE(known.Value().severity == EventSeverity::High);

  const HbResult<EventInfo> unknown = LookupEvent(0xFFFF);
  UT_ASSERT_FALSE(unknown.IsOk());
  UT_ASSERT_EQUAL(Code(unknown.Error()), Code(HbError::EventUnknown));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ErrorTableIsComplete(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const auto last = static_cast<std::uint16_t>(HbError::InvalidArgument);
  for (std::uint16_t value = 0; value <= last; ++value) {
    const HbError error = static_cast<HbError>(value);
    const char* code = HbErrorCode(error);
    const char* text = HbErrorText(error);
    UT_ASSERT_TRUE(code != nullptr && code[0] != '\0');
    UT_ASSERT_TRUE(text != nullptr && text[0] != '\0');
    const bool productCode = std::strncmp(code, "HB-", 3) == 0;
    UT_ASSERT_TRUE(productCode == IsProductError(error));
    UT_ASSERT_TRUE(IsProductError(error) == (value != 0 && value <= static_cast<std::uint16_t>(HbError::SecureBootEnrollConflict)));
  }
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::SecDigestMismatch), "HB-SEC-01") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::JournalCorrupt), "HB-JRN-01") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::TpmBankMismatch), "HB-TPM-03") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::BootUkiDigestMismatch), "HB-BOOT-02") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::SecureBootEnrollConflict), "HB-SB-01") == 0);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ErrorTextLookupByCode(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const auto last = static_cast<std::uint16_t>(HbError::InvalidArgument);
  for (std::uint16_t value = 0; value <= last; ++value) {
    const HbError error = static_cast<HbError>(value);
    const char* code = HbErrorCode(error);
    const char* text = HbErrorText(error);
    // Каждый известный код находит ровно свой текст из единой таблицы.
    UT_ASSERT_TRUE(HbErrorTextByCode(code) != nullptr);
    UT_ASSERT_TRUE(std::strcmp(HbErrorTextByCode(code), text) == 0);
    UT_ASSERT_TRUE(HbErrorTextByCode(code)[0] != '\0');
  }

  // Неизвестный код не маскируется под известный: нейтральный текст с кодом.
  const char* unknown = HbErrorTextByCode("HB-NO-SUCH-CODE");
  UT_ASSERT_TRUE(unknown != nullptr);
  UT_ASSERT_TRUE(unknown[0] != '\0');
  UT_ASSERT_TRUE(std::strstr(unknown, "HB-NO-SUCH-CODE") != nullptr);
  UT_ASSERT_TRUE(std::strcmp(unknown, HbErrorText(HbError::None)) != 0);
  UT_ASSERT_TRUE(HbErrorTextByCode(nullptr) != nullptr);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ResultCarriesValueOrError(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const HbResult<int> ok = HbResult<int>::Ok(42);
  UT_ASSERT_TRUE(ok.IsOk());
  UT_ASSERT_EQUAL(ok.Value(), 42);
  UT_ASSERT_EQUAL(ok.ValueOr(7), 42);

  const HbResult<int> failed = HbResult<int>::Fail(HbError::ManifestBadMagic);
  UT_ASSERT_FALSE(failed.IsOk());
  UT_ASSERT_EQUAL(Code(failed.Error()), Code(HbError::ManifestBadMagic));
  UT_ASSERT_EQUAL(failed.ValueOr(7), 7);

  const HbResult<void> done = HbResult<void>::Ok();
  UT_ASSERT_TRUE(done.IsOk());
  const HbResult<void> undone = HbResult<void>::Fail(HbError::TpmUnavailable);
  UT_ASSERT_FALSE(undone.IsOk());
  UT_ASSERT_EQUAL(Code(undone.Error()), Code(HbError::TpmUnavailable));
  return UNIT_TEST_PASSED;
}

EFI_STATUS
EFIAPI
UefiTestMain(
  VOID
  )
{
  EFI_STATUS                 Status;
  UNIT_TEST_FRAMEWORK_HANDLE Framework;
  UNIT_TEST_SUITE_HANDLE     ManifestFormat;
  UNIT_TEST_SUITE_HANDLE     Catalogs;

  Framework = NULL;

  DEBUG ((DEBUG_INFO, "%a v%a\n", UNIT_TEST_NAME, UNIT_TEST_VERSION));

  Status = InitUnitTestFramework(&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(Status)) {
    DEBUG ((DEBUG_ERROR, "InitUnitTestFramework: %r\n", Status));
    return Status;
  }

  Status = CreateUnitTestSuite(&ManifestFormat, Framework, "Manifest format", "Manifest.Format", NULL, NULL);
  if (EFI_ERROR(Status)) {
    DEBUG ((DEBUG_ERROR, "CreateUnitTestSuite: %r\n", Status));
    FreeUnitTestFramework(Framework);
    return EFI_OUT_OF_RESOURCES;
  }
  Status = CreateUnitTestSuite(&Catalogs, Framework, "Error and event catalogs", "Manifest.Catalogs", NULL, NULL);
  if (EFI_ERROR(Status)) {
    DEBUG ((DEBUG_ERROR, "CreateUnitTestSuite: %r\n", Status));
    FreeUnitTestFramework(Framework);
    return EFI_OUT_OF_RESOURCES;
  }

  AddTestCase(ManifestFormat, "ABI layout is pinned", "Layout", LayoutIsPinned, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "round-trip preserves manifest", "RoundTrip", RoundTripPreservesManifest, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "bad magic is rejected", "BadMagic", RejectsBadMagic, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "unsupported version is rejected", "Version", RejectsUnsupportedVersion, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "truncated input is rejected", "Truncated", RejectsTruncatedInput, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "size mismatch is rejected", "Size", RejectsSizeMismatch, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "count out of range is rejected", "Count", RejectsCountOutOfRange, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "range overflow and order are rejected", "Range", RejectsRangeOverflowAndOrder, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "non-canonical paths are rejected", "Path", RejectsNonCanonicalPaths, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "duplicate ESP entry is rejected", "Duplicate", RejectsDuplicateEspEntry, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "UKI must be in ESP list", "UkiListed", RejectsUkiNotInEspList, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "random-seed must be read-only", "RandomSeed", RejectsWritableRandomSeed, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "directory digest must be zero", "DirectoryDigest", RejectsDirectoryWithDigest, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "key violations are rejected", "Keys", RejectsKeyViolations, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "invalid policy is rejected", "Policy", RejectsInvalidPolicy, NULL, NULL, NULL);
  AddTestCase(ManifestFormat, "small buffer is rejected", "Buffer", RejectsSmallBuffer, NULL, NULL, NULL);

  AddTestCase(Catalogs, "event catalog is consistent", "Events", EventCatalogIsConsistent, NULL, NULL, NULL);
  AddTestCase(Catalogs, "event lookup known and unknown", "Lookup", EventLookupKnownAndUnknown, NULL, NULL, NULL);
  AddTestCase(Catalogs, "error table is complete", "Errors", ErrorTableIsComplete, NULL, NULL, NULL);
  AddTestCase(Catalogs, "error text lookup by code", "ErrorText", ErrorTextLookupByCode, NULL, NULL, NULL);
  AddTestCase(Catalogs, "result carries value or error", "Result", ResultCarriesValueOrError, NULL, NULL, NULL);

  Status = RunAllTestSuites(Framework);
  FreeUnitTestFramework(Framework);
  return Status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain();
}

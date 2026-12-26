// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
STATIC
UNIT_TEST_STATUS
EFIAPI
LayoutIsPinned(
  IN UNIT_TEST_CONTEXT Context
  )
{
  UT_ASSERT_EQUAL(sizeof(Manifest), 61552u);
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
} // namespace

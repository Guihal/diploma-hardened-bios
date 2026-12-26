// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
STATIC UNIT_TEST_STATUS EFIAPI FullDxeMap(IN UNIT_TEST_CONTEXT Context)
{
  Manifest manifest = ReferenceManifest();
  manifest.body.dxeRangeCount = kMaxDxeRanges;
  for (std::size_t i = 0; i < kMaxDxeRanges; ++i) {
    auto& range = manifest.body.dxeRanges[i];
    range.offset = i * 0x1000;
    range.length = 0x1000;
    FillTriple(range.digest, static_cast<std::uint8_t>(i));
  }
  std::uint8_t bytes[sizeof(Manifest)];
  UT_ASSERT_TRUE(Serialize(manifest, bytes));
  auto reader = ManifestReader::Open(bytes, sizeof(bytes));
  UT_ASSERT_TRUE(reader.IsOk());
  UT_ASSERT_EQUAL(reader.Value().DxeRangeCount(), 256u);
  UT_ASSERT_EQUAL(reader.Value().DxeRange(255).offset, 255u * 0x1000);
  manifest.header.abiVersion = 2;
  UT_ASSERT_EQUAL(Code(ValidateManifest(manifest)), Code(HbError::ManifestUnsupportedVersion));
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
} // namespace

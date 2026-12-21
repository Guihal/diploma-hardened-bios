// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

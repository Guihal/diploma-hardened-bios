// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

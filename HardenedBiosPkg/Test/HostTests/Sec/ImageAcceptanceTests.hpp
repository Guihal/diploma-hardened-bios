// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

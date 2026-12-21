// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

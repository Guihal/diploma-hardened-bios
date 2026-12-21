// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

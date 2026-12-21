// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
STATIC
UNIT_TEST_STATUS
EFIAPI
StreebogMatchesRfc6986 (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t digest[kStreebog256DigestSize];

  UT_ASSERT_TRUE(Streebog256(kStreebogM1, sizeof(kStreebogM1), digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogM1Digest, sizeof(kStreebogM1Digest));

  UT_ASSERT_TRUE(Streebog256(kStreebogM2, sizeof(kStreebogM2), digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogM2Digest, sizeof(kStreebogM2Digest));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
StreebogBoundaryLengths (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t data[65];
  for (std::size_t i = 0; i < sizeof(data); ++i) {
    data[i] = static_cast<std::uint8_t>('0' + (i % 10));
  }

  std::uint8_t digest[kStreebog256DigestSize];
  UT_ASSERT_TRUE(Streebog256(data, 0, digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogLen0Digest, sizeof(kStreebogLen0Digest));
  UT_ASSERT_TRUE(Streebog256(data, 63, digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogLen63Digest, sizeof(kStreebogLen63Digest));
  UT_ASSERT_TRUE(Streebog256(data, 64, digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogLen64Digest, sizeof(kStreebogLen64Digest));
  UT_ASSERT_TRUE(Streebog256(data, 65, digest).IsOk());
  UT_ASSERT_MEM_EQUAL(digest, kStreebogLen65Digest, sizeof(kStreebogLen65Digest));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ShaMatchesReferenceVectors (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t sha256[kSha256DigestSize];
  std::uint8_t sha512[kSha512DigestSize];

  UT_ASSERT_TRUE(Sha256("", 0, sha256).IsOk());
  UT_ASSERT_MEM_EQUAL(sha256, kSha256Empty, sizeof(kSha256Empty));
  UT_ASSERT_TRUE(Sha256("abc", 3, sha256).IsOk());
  UT_ASSERT_MEM_EQUAL(sha256, kSha256Abc, sizeof(kSha256Abc));

  UT_ASSERT_TRUE(Sha512("", 0, sha512).IsOk());
  UT_ASSERT_MEM_EQUAL(sha512, kSha512Empty, sizeof(kSha512Empty));
  UT_ASSERT_TRUE(Sha512("abc", 3, sha512).IsOk());
  UT_ASSERT_MEM_EQUAL(sha512, kSha512Abc, sizeof(kSha512Abc));
  return UNIT_TEST_PASSED;
}

} // namespace

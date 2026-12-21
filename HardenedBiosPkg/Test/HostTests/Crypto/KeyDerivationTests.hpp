// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
STATIC
UNIT_TEST_STATUS
EFIAPI
Pbkdf2MatchesRfc7914 (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t out[64];

  UT_ASSERT_TRUE(Pbkdf2("passwd", 6, "salt", 4, 1, out, sizeof(out)).IsOk());
  UT_ASSERT_MEM_EQUAL(out, kPbkdf2PasswdSalt, sizeof(kPbkdf2PasswdSalt));

  UT_ASSERT_TRUE(Pbkdf2("Password", 8, "NaCl", 4, 80000, out, sizeof(out)).IsOk());
  UT_ASSERT_MEM_EQUAL(out, kPbkdf2PasswordNacl, sizeof(kPbkdf2PasswordNacl));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
HkdfMatchesRfc5869 (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t ikm[22];
  for (std::size_t i = 0; i < sizeof(ikm); ++i) {
    ikm[i] = 0x0b;
  }

  std::uint8_t out[42];
  UT_ASSERT_TRUE(Hkdf(ikm, sizeof(ikm), kHkdfSalt, sizeof(kHkdfSalt),
                      kHkdfInfo, sizeof(kHkdfInfo), out, sizeof(out)).IsOk());
  UT_ASSERT_MEM_EQUAL(out, kHkdfOkm, sizeof(kHkdfOkm));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ConstTimeEqualComparesEveryByte (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t left[64];
  std::uint8_t right[64];
  for (std::size_t i = 0; i < sizeof(left); ++i) {
    left[i] = static_cast<std::uint8_t>(i);
    right[i] = static_cast<std::uint8_t>(i);
  }

  UT_ASSERT_TRUE(ConstTimeEqual(left, right, sizeof(left)));
  UT_ASSERT_TRUE(ConstTimeEqual(nullptr, nullptr, 0));
  UT_ASSERT_FALSE(ConstTimeEqual(nullptr, right, sizeof(right)));

  // Любой различающийся байт (и первый, и последний) даёт неравенство.
  for (std::size_t i = 0; i < sizeof(left); ++i) {
    right[i] ^= 0xFF;
    UT_ASSERT_FALSE(ConstTimeEqual(left, right, sizeof(left)));
    right[i] ^= 0xFF;
    UT_ASSERT_TRUE(ConstTimeEqual(left, right, sizeof(left)));
  }
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
InvalidArgumentsAreRejected (
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::uint8_t digest[kSha512DigestSize];

  UT_ASSERT_FALSE(Hash(HashAlgorithm::Sha256, "x", 1, digest, kSha256DigestSize - 1).IsOk());
  UT_ASSERT_FALSE(Hash(HashAlgorithm::Sha256, nullptr, 1, digest, kSha256DigestSize).IsOk());
  UT_ASSERT_FALSE(Hash(static_cast<HashAlgorithm>(0), "x", 1, digest, kSha256DigestSize).IsOk());

  UT_ASSERT_FALSE(Pbkdf2("p", 1, "s", 1, 0, digest, 32).IsOk());
  UT_ASSERT_FALSE(Pbkdf2("p", 0, "s", 1, 1, digest, 32).IsOk());
  UT_ASSERT_FALSE(Pbkdf2("p", 1, "s", 0, 1, digest, 32).IsOk());
  UT_ASSERT_FALSE(Pbkdf2("p", 1, "s", 1, 1, digest, 0).IsOk());

  // Предел RFC 5869: 255 * HashLen.
  UT_ASSERT_FALSE(Hkdf("k", 1, nullptr, 0, nullptr, 0, digest, 255 * kSha256DigestSize + 1).IsOk());
  UT_ASSERT_FALSE(Hkdf(nullptr, 1, nullptr, 0, nullptr, 0, digest, 32).IsOk());
  return UNIT_TEST_PASSED;
}

} // namespace

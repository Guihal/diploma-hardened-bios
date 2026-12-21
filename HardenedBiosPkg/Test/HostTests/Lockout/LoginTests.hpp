// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
UNIT_TEST_STATUS
EFIAPI
ProvisioningRequiresReleaseSecret(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  const std::uint8_t wrong[] = "wrong-release-secret";
  const AuthStatus status = fixture.core.Provision(
    wrong, sizeof(wrong) - 1,
    reinterpret_cast<const std::uint8_t*>(kUserPassword), std::strlen(kUserPassword),
    reinterpret_cast<const std::uint8_t*>(kAdminPassword), std::strlen(kAdminPassword));
  UT_ASSERT_EQUAL((int)status, (int)AuthStatus::NotProvisioned);
  UT_ASSERT_FALSE(fixture.vault.records[0].defined);
  UT_ASSERT_FALSE(fixture.vault.records[1].defined);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::AuthReleaseSecretFailure), 1);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::SecuritySecretsProvisioned), 0);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
ProvisioningThenLogin(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  UT_ASSERT_TRUE(fixture.vault.records[0].defined);
  UT_ASSERT_TRUE(fixture.vault.records[1].defined);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::SecuritySecretsProvisioned), 1);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, kUserPassword), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::AuthLoginSuccess), 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
WrongPasswordIncrementsCounter(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, "wrong-password-123456"),
                  (int)AuthStatus::InvalidSecret);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 1u);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::AuthLoginFailure), 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
UserBlockedAfterTwelveFailures(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  for (int attempt = 1; attempt <= 11; ++attempt) {
    UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, "wrong-password-123456"),
                    (int)AuthStatus::InvalidSecret);
  }
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 11u);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, "wrong-password-123456"),
                  (int)AuthStatus::UserLockedOut);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 12u);
  const auto readCount = fixture.io.next;
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, kUserPassword), (int)AuthStatus::UserLockedOut);
  UT_ASSERT_EQUAL(fixture.io.next, readCount);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 12u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
AdminIsDelayedButNotBlocked(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  for (int attempt = 1; attempt <= 12; ++attempt) {
    const AuthStatus status = fixture.Login(AuthRole::SecurityAdmin, "wrong-password-123456");
    UT_ASSERT_EQUAL((int)status, (int)AuthStatus::InvalidSecret);
    if (attempt == 6) {
      UT_ASSERT_EQUAL(fixture.io.delaysAtPrompt, 30);
      UT_ASSERT_EQUAL(fixture.io.delays, 30);
    }
  }
  UT_ASSERT_EQUAL(fixture.vault.counts[1], 12u);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::SecurityAdmin, kAdminPassword),
                  (int)AuthStatus::Success);
  UT_ASSERT_EQUAL(fixture.vault.counts[1], 0u);
  UT_ASSERT_TRUE(fixture.clock.sleptMilliseconds >= 3600ULL * 1000ULL);
  fixture.clock.failed = true;
  fixture.vault.counts[1] = 5;
  const auto reads = fixture.io.next;
  UT_ASSERT_TRUE(fixture.Login(AuthRole::SecurityAdmin, kAdminPassword) == AuthStatus::ClockFailure);
  UT_ASSERT_EQUAL(fixture.io.next, reads);
  UT_ASSERT_EQUAL(fixture.vault.counts[1], 5u);
  return UNIT_TEST_PASSED;
}

} // namespace

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
UNIT_TEST_STATUS
EFIAPI
AdminUnlocksUserAndChangesPassword(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.vault.counts[0] = 12;
  UT_ASSERT_EQUAL((int)fixture.core.UnlockUser(), (int)AuthStatus::AccessDenied);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::SecurityAdmin, kAdminPassword),
                  (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.core.UnlockUser(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::AuthUserUnblocked), 1);

  const char* newPassword = "new-user-password-9876";
  UT_ASSERT_EQUAL((int)fixture.core.ChangePassword(
                    AuthRole::User, reinterpret_cast<const std::uint8_t*>(newPassword),
                    std::strlen(newPassword)),
                  (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, kUserPassword),
                  (int)AuthStatus::InvalidSecret);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, newPassword), (int)AuthStatus::Success);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
SessionEndsAdminRights(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::SecurityAdmin, kAdminPassword),
                  (int)AuthStatus::Success);
  UT_ASSERT_TRUE(fixture.core.HasAdminSession());
  UT_ASSERT_EQUAL((int)fixture.core.EndSession(), (int)AuthStatus::Success);
  UT_ASSERT_FALSE(fixture.core.HasAdminSession());
  const char* newPassword = "new-admin-password-9876";
  UT_ASSERT_EQUAL((int)fixture.core.ChangePassword(
                    AuthRole::SecurityAdmin, reinterpret_cast<const std::uint8_t*>(newPassword),
                    std::strlen(newPassword)),
                  (int)AuthStatus::AccessDenied);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
ResetRequiresReleaseSecretAndKeepsJournal(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.vault.counts[0] = 7;
  const std::uint8_t wrong[] = "wrong-release-secret";
  UT_ASSERT_EQUAL((int)fixture.core.ResetByReleaseSecret(wrong, sizeof(wrong) - 1),
                  (int)AuthStatus::NotProvisioned);
  UT_ASSERT_TRUE(fixture.vault.records[0].defined);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 7u);

  const std::size_t secretLength = std::strlen(kReleaseSecret);
  UT_ASSERT_EQUAL((int)fixture.core.ResetByReleaseSecret(
                    reinterpret_cast<const std::uint8_t*>(kReleaseSecret), secretLength),
                  (int)AuthStatus::Success);
  UT_ASSERT_FALSE(fixture.vault.records[0].defined);
  UT_ASSERT_FALSE(fixture.vault.records[1].defined);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  UT_ASSERT_EQUAL(fixture.journal.Count(HbEventCode::SecurityProductReset), 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI CounterResetPreservesPasswords(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  Fixture f;
  UT_ASSERT_TRUE(f.Provision() == AuthStatus::Success);
  f.vault.counts[0] = f.vault.counts[1] = 12;
  f.io.inputs = {{"bad", AuthStatus::Success}, {kReleaseSecret, AuthStatus::Success}};
  UT_ASSERT_TRUE(f.core.ResetCountersInteractive() == AuthStatus::NotProvisioned);
  UT_ASSERT_EQUAL(f.vault.counts[0], 12u);
  UT_ASSERT_EQUAL(f.vault.counts[1], 12u);
  UT_ASSERT_TRUE(f.core.ResetCountersInteractive() == AuthStatus::Success);
  UT_ASSERT_EQUAL(f.vault.counts[0], 0u);
  UT_ASSERT_EQUAL(f.vault.counts[1], 0u);
  UT_ASSERT_EQUAL(f.journal.Count(HbEventCode::SecurityCountersReset), 1);
  UT_ASSERT_TRUE(f.Login(AuthRole::User, kUserPassword) == AuthStatus::Success);
  UT_ASSERT_TRUE(f.Login(AuthRole::SecurityAdmin, kAdminPassword) == AuthStatus::Success);
  return UNIT_TEST_PASSED;
}

} // namespace

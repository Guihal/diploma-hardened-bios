// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
UNIT_TEST_STATUS
EFIAPI
LengthRuleDoesNotConsumeAttempt(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, "short"), (int)AuthStatus::LengthViolation);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  std::string longPassword(65, 'x');
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, longPassword),
                  (int)AuthStatus::LengthViolation);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
IdleTimeoutDoesNotConsumeAttempt(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.io.inputs.push_back(FakeIo::Input { "", AuthStatus::IdleTimeout });
  UT_ASSERT_EQUAL((int)fixture.core.Login(AuthRole::User), (int)AuthStatus::IdleTimeout);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
JournalFailureIsNotHidden(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.journal.failNext = HbError::JournalCorrupt;
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, kUserPassword),
                  (int)AuthStatus::JournalCorrupt);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI SetupRequiresCompleteInput(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  Fixture f;
  f.io.inputs = {{"", AuthStatus::Success}, {"bad", AuthStatus::Success},
                 {kReleaseSecret, AuthStatus::Success}, {kUserPassword, AuthStatus::Success},
                 {"", AuthStatus::IdleTimeout}};
  UT_ASSERT_TRUE(f.core.ProvisionInteractive() == AuthStatus::NotProvisioned);
  UT_ASSERT_EQUAL(f.io.next, 1);
  UT_ASSERT_TRUE(f.core.ProvisionInteractive() == AuthStatus::NotProvisioned);
  UT_ASSERT_EQUAL(f.io.next, 2);
  UT_ASSERT_TRUE(f.core.ProvisionInteractive() == AuthStatus::IdleTimeout);
  UT_ASSERT_FALSE(f.vault.records[0].defined || f.vault.records[1].defined);
  f.vault.failReplace = true;
  UT_ASSERT_TRUE(f.Provision() == AuthStatus::TpmUnavailable);
  UT_ASSERT_FALSE(f.vault.records[0].defined || f.vault.records[1].defined);
  f.vault.failReplace = false;
  f.io.inputs.push_back({kReleaseSecret, AuthStatus::Success});
  f.io.inputs.push_back({"short", AuthStatus::Success});
  f.io.inputs.push_back({kUserPassword, AuthStatus::Success});
  f.io.inputs.push_back({kAdminPassword, AuthStatus::Success});
  UT_ASSERT_TRUE(f.core.ProvisionInteractive() == AuthStatus::Success);
  UT_ASSERT_TRUE(f.core.ProvisionInteractive() == AuthStatus::AccessDenied);
  UT_ASSERT_TRUE(f.Login(AuthRole::User, kUserPassword) == AuthStatus::Success);
  UT_ASSERT_TRUE(f.Login(AuthRole::SecurityAdmin, kAdminPassword) == AuthStatus::Success);
  UT_ASSERT_EQUAL(f.journal.Count(HbEventCode::AuthLoginStarted), 2);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RecoveryIsNotLogin(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  Fixture f;
  f.io.inputs = {{"bad", AuthStatus::Success}, {kReleaseSecret, AuthStatus::Success}};
  UT_ASSERT_FALSE(f.core.AuthorizeJournalRecovery());
  UT_ASSERT_TRUE(f.core.AuthorizeJournalRecovery());
  UT_ASSERT_FALSE(f.core.HasAdminSession());
  UT_ASSERT_FALSE(f.vault.Ready().Value());
  UT_ASSERT_TRUE(f.journal.events.empty());
  return UNIT_TEST_PASSED;
}

} // namespace

UNIT_TEST_STATUS EFIAPI ServiceFailureCodes(IN UNIT_TEST_CONTEXT context)
{
  (void)context;
  Fixture f;
  f.io.inputs = {{kReleaseSecret, AuthStatus::Success}, {kUserPassword, AuthStatus::Success},
                 {kAdminPassword, AuthStatus::Success}};
  f.entropy.unavailable = true;
  auto status = f.core.ProvisionInteractive();
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(status), "HB-TPM-01") == 0);
  UT_ASSERT_TRUE(DecideBootLogin(status) == BootLoginDecision::Refused);
  UT_ASSERT_FALSE(f.vault.records[0].defined || f.vault.records[1].defined);
  f.entropy.unavailable = false;
  UT_ASSERT_TRUE(f.Provision() == AuthStatus::Success);
  f.journal.failNext = HbError::TpmEventLogIncomplete;
  status = f.Login(AuthRole::User, kUserPassword);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(status), "HB-TPM-04") == 0);
  UT_ASSERT_TRUE(DecideBootLogin(status) == BootLoginDecision::Refused);
  UT_ASSERT_EQUAL(f.vault.counts[0], 0u);
  f.vault.failNextWriteCount = true;
  UT_ASSERT_TRUE(f.Login(AuthRole::User, kUserPassword) == AuthStatus::TpmUnavailable);
  UT_ASSERT_TRUE(f.Login(AuthRole::SecurityAdmin, kAdminPassword) == AuthStatus::Success);
  f.entropy.unavailable = true;
  f.io.inputs.push_back({kAdminPassword, AuthStatus::Success});
  UT_ASSERT_TRUE(f.core.ChangePasswordInteractive(AuthRole::User) == AuthStatus::TpmUnavailable);
  f.entropy.unavailable = false;
  f.journal.failNext = HbError::TpmEventLogIncomplete;
  f.io.inputs.push_back({kAdminPassword, AuthStatus::Success});
  UT_ASSERT_TRUE(f.core.ChangePasswordInteractive(AuthRole::User) == AuthStatus::TpmEventLogIncomplete);
  f.io.inputs.push_back({kReleaseSecret, AuthStatus::Success});
  f.journal.skipEvents = 1;
  f.journal.failNext = HbError::TpmEventLogIncomplete;
  UT_ASSERT_TRUE(f.core.ResetCountersInteractive() == AuthStatus::TpmEventLogIncomplete);
  f.io.inputs.push_back({kReleaseSecret, AuthStatus::Success});
  f.journal.skipEvents = 1;
  f.journal.failNext = HbError::TpmEventLogIncomplete;
  UT_ASSERT_TRUE(f.core.ResetInteractive() == AuthStatus::TpmEventLogIncomplete);
  return UNIT_TEST_PASSED;
}

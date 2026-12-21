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
  fixture.journal.failNext = true;
  UT_ASSERT_EQUAL((int)fixture.Login(AuthRole::User, kUserPassword),
                  (int)AuthStatus::StorageCorrupt);
  return UNIT_TEST_PASSED;
}

} // namespace

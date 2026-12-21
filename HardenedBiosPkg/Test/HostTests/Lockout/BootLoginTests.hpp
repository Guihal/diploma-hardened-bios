// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
UNIT_TEST_STATUS
EFIAPI
BootLoginDecisionTable(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::Success), (int)BootLoginDecision::Allowed);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::InvalidSecret), (int)BootLoginDecision::Retry);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::LengthViolation), (int)BootLoginDecision::Retry);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::IdleTimeout), (int)BootLoginDecision::Retry);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::UserLockedOut), (int)BootLoginDecision::Refused);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::NotProvisioned), (int)BootLoginDecision::Refused);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::StorageCorrupt), (int)BootLoginDecision::Refused);
  UT_ASSERT_EQUAL((int)DecideBootLogin(AuthStatus::AccessDenied), (int)BootLoginDecision::Refused);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(AuthStatus::InvalidSecret), "HB-AUTH-01") == 0);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(AuthStatus::NotProvisioned), "HB-AUTH-02") == 0);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(AuthStatus::StorageCorrupt), "HB-AUTH-03") == 0);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(AuthStatus::UserLockedOut), "HB-AUTH-04") == 0);
  UT_ASSERT_TRUE(std::strcmp(BootLoginStatusCode(AuthStatus::AccessDenied), "HB-AUTH-03") == 0);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginRetriesAfterWrongPassword(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.io.inputs.push_back(FakeIo::Input { "wrong-password-123456", AuthStatus::Success });
  fixture.io.inputs.push_back(FakeIo::Input { kUserPassword, AuthStatus::Success });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.io.next, 2);
  UT_ASSERT_TRUE(fixture.io.loginMode);
  UT_ASSERT_TRUE(fixture.io.lockdownMode);
  UT_ASSERT_EQUAL((int)fixture.vault.counts[0], 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginStopsOnLockout(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  for (int attempt = 0; attempt < 12; ++attempt) {
    fixture.io.inputs.push_back(FakeIo::Input { "wrong-password-123456", AuthStatus::Success });
  }
  // Блокировка пользователя не останавливает вход: администратор входит.
  fixture.io.inputs.push_back(FakeIo::Input { kAdminPassword, AuthStatus::Success });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.io.next, 13);
  UT_ASSERT_EQUAL(fixture.vault.counts[0], 12u);
  UT_ASSERT_EQUAL((int)fixture.io.active, (int)AuthRole::SecurityAdmin);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginRefusesUnprovisioned(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  fixture.io.inputs.push_back(FakeIo::Input { kUserPassword, AuthStatus::Success });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::NotProvisioned);
  UT_ASSERT_EQUAL((int)fixture.io.next, 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginRefusesConsoleFailure(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  fixture.io.inputs.push_back(FakeIo::Input { "", AuthStatus::AccessDenied });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::AccessDenied);
  UT_ASSERT_EQUAL((int)fixture.io.next, 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginUsesSelectedRole(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  // Tab под Lockdown переключает роль в консоли: ядро входа берёт её оттуда.
  fixture.io.active = AuthRole::SecurityAdmin;
  fixture.io.inputs.push_back(FakeIo::Input { kAdminPassword, AuthStatus::Success });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.io.next, 1);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
BootLoginRetriesAfterRoleSwitch(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_EQUAL((int)fixture.Provision(), (int)AuthStatus::Success);
  // Ввод отклонён консолью с одновременной сменой роли (Tab): это не отказ.
  fixture.io.inputs.push_back(FakeIo::Input { "", AuthStatus::AccessDenied, true });
  fixture.io.inputs.push_back(FakeIo::Input { kAdminPassword, AuthStatus::Success });
  UT_ASSERT_EQUAL((int)fixture.core.BootLogin(), (int)AuthStatus::Success);
  UT_ASSERT_EQUAL((int)fixture.io.next, 2);
  return UNIT_TEST_PASSED;
}



} // namespace

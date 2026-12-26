/** @file
  Host-тесты U7: чистое ядро M4 LockoutEnforcer и ядро M3 AuthProvider.

  Оба ядра собираются из тех же исходных файлов, что и в прошивке:
  второй копии логики нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <HbAuthProvider.hpp>
#include <HbLockoutCore.hpp>

#define UNIT_TEST_NAME     "Hardened BIOS auth and lockout"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

#include "FakeStorage.hpp"
#include "FakePlatform.hpp"
#include "AuthFixture.hpp"
#include "LoginTests.hpp"
#include "BootLoginTests.hpp"
#include "AdministrationTests.hpp"
#include "InputTests.hpp"

namespace {
UNIT_TEST_STATUS
EFIAPI
LockoutDelayTable(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  const std::uint32_t expected[] = { 0, 0, 0, 0, 0, 30, 60, 120, 240, 480, 960, 1920, 3600, 3600 };
  for (std::uint32_t n = 0; n < sizeof(expected) / sizeof(expected[0]); ++n) {
    UT_ASSERT_EQUAL(LockoutDelaySeconds(n), expected[n]);
  }
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
LockoutUserBlocksOnTwelfthFailure(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  UT_ASSERT_EQUAL((int)LockoutBeforeInput(AuthRole::User, 11).action, (int)LockoutAction::Delay);
  const LockoutDecision blocked = LockoutBeforeInput(AuthRole::User, 12);
  UT_ASSERT_EQUAL((int)blocked.action, (int)LockoutAction::BlockUser);
  const LockoutDecision admin = LockoutBeforeInput(AuthRole::SecurityAdmin, 12);
  UT_ASSERT_EQUAL((int)admin.action, (int)LockoutAction::Delay);
  UT_ASSERT_EQUAL(admin.delaySeconds, 3600u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
LockoutReservationAndFinish(IN UNIT_TEST_CONTEXT Context)
{
  (void)Context;
  UT_ASSERT_EQUAL(LockoutReservedCount(0), 1u);
  UT_ASSERT_EQUAL(LockoutReservedCount(11), 12u);
  UT_ASSERT_EQUAL(LockoutReservedCount(50), 12u);
  UT_ASSERT_TRUE(LockoutResetsCounter(AuthRole::User, true));
  UT_ASSERT_FALSE(LockoutResetsCounter(AuthRole::User, false));
  UT_ASSERT_TRUE(LockoutResetsCounter(AuthRole::SecurityAdmin, true));
  return UNIT_TEST_PASSED;
}

} // namespace

EFI_STATUS
EFIAPI
UefiTestMain (
  VOID
  )
{
  EFI_STATUS             Status;
  UNIT_TEST_FRAMEWORK_HANDLE Framework;
  UNIT_TEST_SUITE_HANDLE LockoutSuite;
  UNIT_TEST_SUITE_HANDLE AuthSuite;
  UNIT_TEST_SUITE_HANDLE BootSuite;

  Framework = NULL;
  DEBUG((DEBUG_INFO, "%a v%a\n", UNIT_TEST_NAME, UNIT_TEST_VERSION));

  Status = InitUnitTestFramework(&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "InitUnitTestFramework: %r\n", Status));
    return Status;
  }
  if (EFI_ERROR(CreateUnitTestSuite(&LockoutSuite, Framework, "Lockout automaton",
                                   "Lockout.Automaton", NULL, NULL)) ||
      EFI_ERROR(CreateUnitTestSuite(&AuthSuite, Framework, "Auth provider",
                                    "Auth.Provider", NULL, NULL)) ||
      EFI_ERROR(CreateUnitTestSuite(&BootSuite, Framework, "Boot pipeline",
                                    "Auth.Boot", NULL, NULL))) {
    FreeUnitTestFramework(Framework);
    return EFI_OUT_OF_RESOURCES;
  }

  AddTestCase(LockoutSuite, "delay table", "DelayTable", LockoutDelayTable, NULL, NULL, NULL);
  AddTestCase(LockoutSuite, "user blocks on twelfth failure", "BlockTwelve",
              LockoutUserBlocksOnTwelfthFailure, NULL, NULL, NULL);
  AddTestCase(LockoutSuite, "reservation and finish", "Reservation",
              LockoutReservationAndFinish, NULL, NULL, NULL);

  AddTestCase(AuthSuite, "provisioning requires release secret", "ProvisionSecret",
              ProvisioningRequiresReleaseSecret, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "provisioning then login", "ProvisionLogin",
              ProvisioningThenLogin, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "wrong password increments counter", "WrongPassword",
              WrongPasswordIncrementsCounter, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "user blocked after twelve failures", "UserBlocked",
              UserBlockedAfterTwelveFailures, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "admin delayed but not blocked", "AdminDelayed",
              AdminIsDelayedButNotBlocked, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "admin unlocks and changes password", "AdminOperations",
              AdminUnlocksUserAndChangesPassword, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "session end removes admin rights", "SessionEnd",
              SessionEndsAdminRights, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "reset requires release secret", "Reset",
              ResetRequiresReleaseSecretAndKeepsJournal, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "length rule does not consume attempt", "Length",
              LengthRuleDoesNotConsumeAttempt, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "idle timeout does not consume attempt", "Idle",
              IdleTimeoutDoesNotConsumeAttempt, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "journal failure is not hidden", "JournalFailure",
              JournalFailureIsNotHidden, NULL, NULL, NULL);

  AddTestCase(BootSuite, "boot decision table", "DecisionTable",
              BootLoginDecisionTable, NULL, NULL, NULL);
  AddTestCase(BootSuite, "wrong password retries", "Retry",
              BootLoginRetriesAfterWrongPassword, NULL, NULL, NULL);
  AddTestCase(BootSuite, "lockout switches to admin", "Lockout",
              BootLoginStopsOnLockout, NULL, NULL, NULL);
  AddTestCase(BootSuite, "unprovisioned refuses", "Unprovisioned",
              BootLoginRefusesUnprovisioned, NULL, NULL, NULL);
  AddTestCase(BootSuite, "console failure refuses", "Console",
              BootLoginRefusesConsoleFailure, NULL, NULL, NULL);
  AddTestCase(BootSuite, "selected role is used", "Role",
              BootLoginUsesSelectedRole, NULL, NULL, NULL);
  AddTestCase(BootSuite, "role switch retries", "Switch",
              BootLoginRetriesAfterRoleSwitch, NULL, NULL, NULL);

  AddTestCase(AuthSuite, "TPM and measurement errors", "ServiceErrors", ServiceFailureCodes, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "setup requires complete input", "Setup", SetupRequiresCompleteInput, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "journal recovery gives no session", "Recovery", RecoveryIsNotLogin, NULL, NULL, NULL);
  AddTestCase(AuthSuite, "reset counters only", "Counters", CounterResetPreservesPasswords, NULL, NULL, NULL);
  Status = RunAllTestSuites(Framework);
  FreeUnitTestFramework(Framework);
  return Status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain();
}

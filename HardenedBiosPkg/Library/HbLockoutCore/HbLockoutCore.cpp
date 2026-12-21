/** @file
  Реализация чистого ядра M4 LockoutEnforcer.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HbLockoutCore.hpp"

namespace hb {

const char* AuthRoleName(AuthRole role)
{
  switch (role) {
    case AuthRole::User: return "user";
    case AuthRole::SecurityAdmin: return "admin";
    case AuthRole::ReleaseSecret: return "release-secret";
    case AuthRole::Undefined:
    default: return "undefined";
  }
}

bool AuthRoleHasPassword(AuthRole role)
{
  return role == AuthRole::User || role == AuthRole::SecurityAdmin;
}

LockoutDecision LockoutBeforeInput(AuthRole role, std::uint32_t failures)
{
  LockoutDecision decision = { LockoutAction::Allow, 0, failures };
  if (role == AuthRole::User && failures >= kLockoutUserBlockCount) {
    decision.action = LockoutAction::BlockUser;
    return decision;
  }
  decision.delaySeconds = LockoutDelaySeconds(failures);
  if (decision.delaySeconds != 0) {
    decision.action = LockoutAction::Delay;
  }
  return decision;
}

} // namespace hb

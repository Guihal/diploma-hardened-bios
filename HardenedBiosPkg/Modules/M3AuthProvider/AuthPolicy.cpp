// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "AuthInternal.hpp"

namespace hb {

const char* AuthStatusName(AuthStatus status)
{
  switch (status) {
    case AuthStatus::Success: return "success";
    case AuthStatus::InvalidSecret: return "invalid-secret";
    case AuthStatus::NotProvisioned: return "not-provisioned";
    case AuthStatus::StorageCorrupt: return "storage-corrupt";
    case AuthStatus::UserLockedOut: return "user-locked-out";
    case AuthStatus::LengthViolation: return "length-violation";
    case AuthStatus::IdleTimeout: return "idle-timeout";
    case AuthStatus::AccessDenied: return "access-denied";
    case AuthStatus::ClockFailure: return "clock-failure";
    default: return "unknown";
  }
}

const char* AuthStatusCode(AuthStatus status)
{
  switch (status) {
    case AuthStatus::InvalidSecret: return "HB-AUTH-01";
    case AuthStatus::NotProvisioned: return "HB-AUTH-02";
    case AuthStatus::StorageCorrupt: return "HB-AUTH-03";
    case AuthStatus::UserLockedOut: return "HB-AUTH-04";
    default: return nullptr;
  }
}

JournalSubject AuthJournalSubject(AuthRole role)
{
  switch (role) {
    case AuthRole::User: return JournalSubject::User;
    case AuthRole::SecurityAdmin: return JournalSubject::Administrator;
    case AuthRole::ReleaseSecret: return JournalSubject::ReleaseSecret;
    case AuthRole::Undefined:
    default: return JournalSubject::Unspecified;
  }
}

HbError ValidateAuthPolicy(const PolicyConstants& policy)
{
  return ValidatePolicyBounds(policy);
}

} // namespace hb

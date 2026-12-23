// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace hb {
namespace {
AuthStatus VerifyAttempts(IAuthService& service, AuthRole role, char* keys)
{
  char* parts[kAuthMaxParts] = {};
  const std::size_t count = Split(keys, parts);
  if (count == 0) {
    return AuthStatus::AccessDenied;
  }
  AuthStatus status = AuthStatus::AccessDenied;
  for (std::size_t i = 0; i < count; ++i) {
    const std::size_t length = AsciiStrLen(parts[i]);
    status = service.Verify(role, reinterpret_cast<const std::uint8_t*>(parts[i]), length);
    DEBUG((DEBUG_INFO, "AUTH-ATTEMPT index=%u status=%a\n", (UINT32)i, AuthStatusName(status)));
    if (status == AuthStatus::Success || status == AuthStatus::UserLockedOut) {
      break;
    }
  }
  return status;
}

void RunLogin(IAuthService& service)
{
  char keys[kAuthTextMax] = {};
  char release[kAuthTextMax] = {};
  char user[kAuthTextMax] = {};
  char admin[kAuthTextMax] = {};
  char roleText[32] = {};
  if (!ReadFwCfgText("opt/hb/auth-keys", keys, sizeof(keys))) {
    DEBUG((DEBUG_INFO, "AUTH-FAIL status=no-keys\n"));
    return;
  }
  const bool hasRelease = ReadFwCfgText("opt/hb/auth-release-secret", release, sizeof(release));
  const bool hasUser = ReadFwCfgText("opt/hb/auth-user-password", user, sizeof(user));
  const bool hasAdmin = ReadFwCfgText("opt/hb/auth-admin-password", admin, sizeof(admin));
  (void)ReadFwCfgText("opt/hb/auth-role", roleText, sizeof(roleText));
  const AuthRole role = ParseRole(roleText, AuthRole::User);

  if (hasRelease && hasUser && hasAdmin) {
    const AuthStatus provisioned = service.Provision(
      reinterpret_cast<const std::uint8_t*>(release), AsciiStrLen(release),
      reinterpret_cast<const std::uint8_t*>(user), AsciiStrLen(user),
      reinterpret_cast<const std::uint8_t*>(admin), AsciiStrLen(admin));
    if (provisioned == AuthStatus::Success) {
      DEBUG((DEBUG_INFO, "AUTH-PROVISION-OK\n"));
    } else {
      ReportStatus("AUTH-PROVISION-FAIL", provisioned);
      return;
    }
  }

  const AuthStatus status = VerifyAttempts(service, role, keys);
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-OK role=%a\n", AuthRoleName(role)));
  } else if (status == AuthStatus::UserLockedOut) {
    DEBUG((DEBUG_INFO, "AUTH-LOCKOUT code=HB-AUTH-04 text=%a role=%a\n", HbErrorTextByCode("HB-AUTH-04"), AuthRoleName(role)));
  } else {
    ReportStatus("AUTH-FAIL", status);
  }
}

void RunProvision(IAuthService& service)
{
  char keys[kAuthTextMax] = {};
  char release[kAuthTextMax] = {};
  char* parts[kAuthMaxParts] = {};
  if (!ReadFwCfgText("opt/hb/auth-release-secret", release, sizeof(release))) {
    DEBUG((DEBUG_INFO, "AUTH-PROVISION-FAIL code=HB-AUTH-02 text=%a\n", HbErrorTextByCode("HB-AUTH-02")));
    return;
  }
  if (!ReadFwCfgText("opt/hb/auth-keys", keys, sizeof(keys))) {
    DEBUG((DEBUG_INFO, "AUTH-PROVISION-FAIL status=no-passwords\n"));
    return;
  }
  const std::size_t count = Split(keys, parts);
  const char* user = count > 0 ? parts[0] : "";
  const char* admin = count > 1 ? parts[1] : user;
  const AuthStatus status = service.Provision(
    reinterpret_cast<const std::uint8_t*>(release), AsciiStrLen(release),
    reinterpret_cast<const std::uint8_t*>(user), AsciiStrLen(user),
    reinterpret_cast<const std::uint8_t*>(admin), AsciiStrLen(admin));
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-PROVISION-OK\n"));
  } else {
    ReportStatus("AUTH-PROVISION-FAIL", status);
  }
}

} // namespace
} // namespace hb

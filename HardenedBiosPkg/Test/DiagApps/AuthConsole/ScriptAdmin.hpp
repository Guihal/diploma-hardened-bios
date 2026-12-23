// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace hb {
namespace {
void RunReset(IAuthService& service)
{
  char release[kAuthTextMax] = {};
  if (!ReadFwCfgText("opt/hb/auth-release-secret", release, sizeof(release))) {
    DEBUG((DEBUG_INFO, "AUTH-RESET-FAIL code=HB-AUTH-02 text=%a\n", HbErrorTextByCode("HB-AUTH-02")));
    return;
  }
  const AuthStatus status = service.ResetByReleaseSecret(
    reinterpret_cast<const std::uint8_t*>(release), AsciiStrLen(release));
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-RESET-OK\n"));
  } else {
    ReportStatus("AUTH-RESET-FAIL", status);
  }
}

void RunChange(IAuthService& service)
{
  char keys[kAuthTextMax] = {};
  char targetText[32] = {};
  char* parts[kAuthMaxParts] = {};
  if (!ReadFwCfgText("opt/hb/auth-keys", keys, sizeof(keys))) {
    DEBUG((DEBUG_INFO, "AUTH-CHANGE-FAIL status=no-keys\n"));
    return;
  }
  (void)ReadFwCfgText("opt/hb/auth-target", targetText, sizeof(targetText));
  const AuthRole target = ParseRole(targetText, AuthRole::User);
  const std::size_t count = Split(keys, parts);
  if (count < 2) {
    DEBUG((DEBUG_INFO, "AUTH-CHANGE-FAIL status=need-admin-and-new-password\n"));
    return;
  }
  AuthStatus status = service.Verify(AuthRole::SecurityAdmin,
                                     reinterpret_cast<const std::uint8_t*>(parts[0]),
                                     AsciiStrLen(parts[0]));
  if (status != AuthStatus::Success) {
    ReportStatus("AUTH-CHANGE-FAIL", status);
    return;
  }
  status = service.ChangePassword(target, reinterpret_cast<const std::uint8_t*>(parts[1]),
                                  AsciiStrLen(parts[1]));
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-CHANGE-OK target=%a\n", AuthRoleName(target)));
  } else {
    ReportStatus("AUTH-CHANGE-FAIL", status);
  }
  (void)service.EndSession();
}

void RunUnlock(IAuthService& service)
{
  char keys[kAuthTextMax] = {};
  char* parts[kAuthMaxParts] = {};
  if (!ReadFwCfgText("opt/hb/auth-keys", keys, sizeof(keys))) {
    DEBUG((DEBUG_INFO, "AUTH-UNLOCK-FAIL status=no-keys\n"));
    return;
  }
  const std::size_t count = Split(keys, parts);
  if (count == 0) {
    DEBUG((DEBUG_INFO, "AUTH-UNLOCK-FAIL status=no-keys\n"));
    return;
  }
  AuthStatus status = service.Verify(AuthRole::SecurityAdmin,
                                     reinterpret_cast<const std::uint8_t*>(parts[0]),
                                     AsciiStrLen(parts[0]));
  if (status == AuthStatus::Success) {
    status = service.UnlockUser();
  }
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-UNLOCK-OK\n"));
  } else {
    ReportStatus("AUTH-UNLOCK-FAIL", status);
  }
  (void)service.EndSession();
}

void RunEndSession(IAuthService& service)
{
  char keys[kAuthTextMax] = {};
  char* parts[kAuthMaxParts] = {};
  if (!ReadFwCfgText("opt/hb/auth-keys", keys, sizeof(keys))) {
    DEBUG((DEBUG_INFO, "AUTH-END-FAIL status=no-keys\n"));
    return;
  }
  const std::size_t count = Split(keys, parts);
  if (count == 0) {
    DEBUG((DEBUG_INFO, "AUTH-END-FAIL status=no-keys\n"));
    return;
  }
  AuthStatus status = service.Verify(AuthRole::SecurityAdmin,
                                     reinterpret_cast<const std::uint8_t*>(parts[0]),
                                     AsciiStrLen(parts[0]));
  if (status == AuthStatus::Success) {
    status = service.EndSession();
  }
  if (status == AuthStatus::Success) {
    DEBUG((DEBUG_INFO, "AUTH-SESSION-ENDED\n"));
  } else {
    ReportStatus("AUTH-END-FAIL", status);
  }
}

} // namespace
} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace hb {
namespace {
constexpr std::size_t kAuthTextMax = 512;
constexpr std::size_t kAuthMaxParts = 16;

bool ReadFwCfgText(const char* name, char* out, std::size_t capacity)
{
  FIRMWARE_CONFIG_ITEM item;
  UINTN size = 0;
  if (out == nullptr || capacity == 0) {
    return false;
  }
  if (RETURN_ERROR(QemuFwCfgFindFile(name, &item, &size)) || size == 0 || size >= capacity) {
    return false;
  }
  QemuFwCfgSelectItem(item);
  QemuFwCfgReadBytes(size, out);
  out[size] = 0;
  return true;
}

std::size_t Split(char* text, char* (&parts)[kAuthMaxParts])
{
  std::size_t count = 0;
  if (text == nullptr) {
    return 0;
  }
  char* start = text;
  for (char* cursor = text;; ++cursor) {
    if (*cursor == '|' || *cursor == 0) {
      if (count < kAuthMaxParts) {
        parts[count++] = start;
      }
      if (*cursor == 0) {
        break;
      }
      *cursor = 0;
      start = cursor + 1;
    }
  }
  return count;
}

AuthRole ParseRole(const char* text, AuthRole fallback)
{
  if (text == nullptr) {
    return fallback;
  }
  if (AsciiStrCmp(text, "admin") == 0 || AsciiStrCmp(text, "security-admin") == 0) {
    return AuthRole::SecurityAdmin;
  }
  if (AsciiStrCmp(text, "user") == 0) {
    return AuthRole::User;
  }
  if (AsciiStrCmp(text, "release") == 0 || AsciiStrCmp(text, "release-secret") == 0) {
    return AuthRole::ReleaseSecret;
  }
  return fallback;
}

void ReportStatus(const char* prefix, AuthStatus status)
{
  const char* code = AuthStatusCode(status);
  if (code != nullptr) {
    DEBUG((DEBUG_INFO, "%a code=%a text=%a\n", prefix, code, HbErrorTextByCode(code)));
  } else {
    DEBUG((DEBUG_INFO, "%a status=%a\n", prefix, AuthStatusName(status)));
  }
}

} // namespace
} // namespace hb

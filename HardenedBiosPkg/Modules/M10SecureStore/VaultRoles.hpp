// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "VaultBytes.hpp"
#include <HbLockoutCore.hpp>

namespace hb {
namespace {
bool Nonzero(const std::uint8_t* data, std::size_t size)
{
  std::uint8_t combined = 0;
  for (std::size_t i = 0; i < size; ++i) combined |= data[i];
  return combined != 0;
}

bool ValidRoles(const std::uint8_t* data)
{
  if (data[kRolesReady] == 0) return !Nonzero(data, kRolesReady);
  if (data[kRolesReady] == kRolesIncomplete) return true;
  return data[kRolesReady] == kRolesOperating &&
         Nonzero(data, kRoleVerifierSize) &&
         Nonzero(data + kRoleVerifierSize, kRoleVerifierSize) &&
         GetU32(data + RoleOffset(VaultId::UserFailCount)) <= kLockoutUserBlockCount &&
         GetU32(data + RoleOffset(VaultId::AdminFailCount)) <= kLockoutUserBlockCount;
}
} // namespace

// Перенос однонаправленный. До отметки +6 в PlatformState повторяем только
// незавершённые шаги. После отметки потеря AuthRoles блокирует вход, а не
// оживляет старые пароли. См. .ledger/firmware.md.
HbResult<void> SecureStore::PrepareRoles()
{
  if (!initialized_ || locked_ || writeBlocked_)
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  auto marker = ReadRaw(VaultId::PlatformState);
  auto roles = ReadRaw(VaultId::AuthRoles);
  if (!marker || !marker.Value().defined || !roles)
    return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
  const auto migrated = GetU16(marker.Value().data + 6);
  if (migrated > 1 || (migrated && !roles.Value().defined))
    return HbResult<void>::Fail(HbError::AuthStorageCorrupt);

  if (!roles.Value().defined) {
    // Только полностью заданная пара со счётчиками получает право входа.
    // После обрыва старой настройки потребуется секрет выпуска.
    auto& data = roles.Value().data;
    bool complete = true;
    for (std::size_t i = 0; i < 4; ++i) {
      const auto id = VaultIdAt(i);
      auto old = ReadRaw(id);
      if (!old) return HbResult<void>::Fail(old.Error());
      complete = complete && old.Value().defined;
      CopyBytes(data + RoleOffset(id), old.Value().data, VaultPayloadSize(id));
    }
    const bool user = Nonzero(data, kRoleVerifierSize);
    const bool admin = Nonzero(data + kRoleVerifierSize, kRoleVerifierSize);
    if (user && admin && complete) data[kRolesReady] = kRolesOperating;
    else if (Nonzero(data, kRolesReady)) data[kRolesReady] = kRolesIncomplete;
    if (!ValidRoles(data)) return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    auto written = WriteRaw(VaultId::AuthRoles, data, kRolesSize);
    if (!written) return written;
  }
  if (!ValidRoles(roles.Value().data)) return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
  if (!migrated) {
    // Удалить устаревшие копии только после подтверждения новой записи.
    const std::uint8_t empty[kRoleVerifierSize] = {};
    for (std::size_t i = 0; i < 4; ++i) {
      const auto id = VaultIdAt(i);
      auto old = ReadRaw(id);
      if (!old) return HbResult<void>::Fail(old.Error());
      if (old.Value().defined && Nonzero(old.Value().data, old.Value().size)) {
        auto cleared = WriteRaw(id, empty, old.Value().size);
        if (!cleared) return cleared;
      }
    }
    PutU16(marker.Value().data + 6, 1);
    auto marked = WriteRaw(VaultId::PlatformState, marker.Value().data, kPlatformStateSize);
    if (!marked) return marked;
  }
  rolesPrepared_ = true;
  return HbResult<void>::Ok();
}
} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "VaultBytes.hpp"
namespace hb {
namespace {
// Маркер первичной настройки в PlatformState: случайные lockoutAuth уже заданы.
constexpr std::uint32_t kPlatformMarkerMagic = 0x5350314D; // "M1PS"
constexpr std::uint16_t kPlatformMarkerVersion = 1;
constexpr std::uint32_t kLockoutMaxTries = 32;
constexpr std::uint32_t kLockoutRecoveryTime = 7200;
constexpr std::uint32_t kLockoutRecovery = 86400;

} // namespace
HbResult<void> SecureStore::ProtectLockoutOnce()
{
  HbResult<VaultValue> state = ReadRaw(VaultId::PlatformState);
  if (!state) {
    return HbResult<void>::Fail(state.Error());
  }
  if (state.Value().defined) {
    if (state.Value().size != kPlatformStateSize ||
        GetU32(state.Value().data) != kPlatformMarkerMagic ||
        GetU16(state.Value().data + 4) != kPlatformMarkerVersion) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    // После настройки отсутствие индекса нельзя маскировать Define().
    // Исключение — новый индекс при переносе с прошлого выпуска.
    for (std::size_t i = 0; i < kVaultIdCount; ++i) {
      const auto id = VaultIdAt(i);
      if (id == VaultId::AuthRoles && GetU16(state.Value().data + 6) == 0) {
        auto prepared = Define(id);
        if (!prepared) return prepared;
        continue;
      }
      auto exists = tpm_.NvDefined(VaultNvIndex(id));
      if (!exists || !exists.Value()) return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    auto key = ReadRaw(VaultId::LockoutKey);
    if (!key || !key.Value().defined) return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    // Маркер завершения: lockoutAuth уже задан, повторно не меняется.
    return HbResult<void>::Ok();
  }

  for (std::size_t i = 0; i < kVaultIdCount; ++i) {
    // До фиксации PlatformState разрешён лишь подготовленный lockoutAuth.
    if (VaultIdAt(i) != VaultId::LockoutKey) {
      auto previous = ReadRaw(VaultIdAt(i));
      if (!previous || previous.Value().defined) return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    HbResult<void> defined = Define(VaultIdAt(i));
    if (!defined) {
      return defined;
    }
  }

  std::uint8_t secret[kLockoutKeySize] = {};
  HbResult<VaultValue> saved = ReadRaw(VaultId::LockoutKey);
  if (!saved) {
    return HbResult<void>::Fail(saved.Error());
  }
  if (saved.Value().defined) {
    if (saved.Value().size != kLockoutKeySize) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    // Возобновление после обрыва: секрет уже зафиксирован в NV.
    CopyBytes(secret, saved.Value().data, kLockoutKeySize);
  } else {
    // Политика DA задаётся до смены lockoutAuth: после неё пустая
    // авторизация lockout больше не действует.
    HbResult<void> policy = tpm_.SetLockoutPolicy(kLockoutMaxTries, kLockoutRecoveryTime, kLockoutRecovery);
    if (!policy) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    HbResult<void> random = tpm_.GetRandom(secret, sizeof(secret));
    if (!random) {
      WipeBytes(secret, sizeof(secret));
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    // Секрет фиксируется в TPM NV до смены авторизации: обрыв после смены
    // оставляет восстановимую запись, а не потерянный единственный credential.
    HbResult<void> stored = WriteRaw(VaultId::LockoutKey, secret, sizeof(secret));
    if (!stored) {
      WipeBytes(secret, sizeof(secret));
      return stored;
    }
  }

  // Идемпотентное применение: пустая авторизация на первичном пути либо уже
  // сохранённый секрет при восстановлении после обрыва.
  HbResult<void> changed = tpm_.ChangeLockoutAuth(nullptr, 0, secret, sizeof(secret));
  if (!changed) {
    changed = tpm_.ChangeLockoutAuth(secret, sizeof(secret), secret, sizeof(secret));
  }
  if (!changed) {
    WipeBytes(secret, sizeof(secret));
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }

  std::uint8_t marker[kPlatformStateSize] = {};
  PutU32(marker, kPlatformMarkerMagic);
  PutU16(marker + 4, kPlatformMarkerVersion);
  PutU16(marker + 6, 0);
  HbResult<void> written = WriteRaw(VaultId::PlatformState, marker, sizeof(marker));
  WipeBytes(secret, sizeof(secret));
  return written;
}


} // namespace hb

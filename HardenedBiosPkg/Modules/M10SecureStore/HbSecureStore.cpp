/** @file
  Ядро M10 SecureStore: формат записи, поколения, разрешение неопределённой
  записи, первичная защита lockoutAuth и закрытие хранилища.

  Файл не зависит от EDK II: его собирает и модуль прошивки, и host-тест
  (HardenedBiosPkg/Test/HostTests/SecureStore). Второй копии логики нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "VaultBytes.hpp"
namespace hb {
namespace {
// TPM HASH_ALG_SHA256 (MdePkg/Include/IndustryStandard/Tpm20.h). Единственный
// допустимый активный банк PCR.
constexpr std::uint32_t kSha256Bank = 0x00000002;

} // namespace
HbResult<void> SecureStore::Define(VaultId id)
{
  if (locked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  if (VaultPayloadSize(id) == 0) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  HbResult<bool> defined = tpm_.NvDefined(VaultNvIndex(id));
  if (!defined) {
    return HbResult<void>::Fail(defined.Error());
  }
  if (defined.Value()) {
    return HbResult<void>::Ok();
  }
  HbResult<void> created = tpm_.NvDefine(VaultNvIndex(id), VaultRecordSize(id));
  if (!created) {
    return HbResult<void>::Fail(created.Error());
  }
  return HbResult<void>::Ok();
}

HbResult<void> SecureStore::Initialize()
{
  if (locked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  if (initialized_) {
    return HbResult<void>::Ok();
  }
  HbResult<void> available = tpm_.CheckAvailable();
  if (!available) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  HbResult<std::uint32_t> banks = tpm_.ActivePcrBanks();
  if (!banks) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  if (banks.Value() != kSha256Bank) {
    return HbResult<void>::Fail(HbError::TpmBankMismatch);
  }

  HbResult<void> protection = ProtectLockoutOnce();
  if (!protection) {
    return protection;
  }

  // Состояние согласовано только если каждая существующая запись проходит
  // формат и целостность; иначе обычный вход запрещён.
  for (std::size_t i = 0; i < kVaultIdCount; ++i) {
    HbResult<VaultValue> value = ReadRaw(VaultIdAt(i));
    if (!value) {
      return HbResult<void>::Fail(value.Error());
    }
  }
  initialized_ = true;
  return HbResult<void>::Ok();
}

HbResult<VaultValue> SecureStore::Read(VaultId id)
{
  // lockoutAuth нужен только ProtectLockoutOnce внутри M10 (.ledger/firmware.md).
  if (id == VaultId::LockoutKey) {
    return HbResult<VaultValue>::Fail(HbError::InvalidArgument);
  }
  if (!initialized_ || locked_ || writeBlocked_) {
    return HbResult<VaultValue>::Fail(HbError::TpmUnavailable);
  }
  return ReadRaw(id);
}

HbResult<void> SecureStore::Write(VaultId id, const void* data, std::size_t size)
{
  if (id == VaultId::LockoutKey) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if (!initialized_ || locked_ || writeBlocked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  return WriteRaw(id, data, size);
}

HbResult<void> SecureStore::GetRandom(std::uint8_t* data, std::size_t size)
{
  if (data == nullptr || size == 0 || size > 64) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if (!initialized_ || locked_ || writeBlocked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  auto result = tpm_.GetRandom(data, size);
  if (!result) {
    WipeBytes(data, size);
  }
  return result;
}

HbResult<void> SecureStore::Lock()
{
  if (locked_) {
    return HbResult<void>::Ok();
  }
  if (!initialized_ || writeBlocked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  std::uint8_t auth[32] = {};
  HbResult<void> random = tpm_.GetRandom(auth, sizeof(auth));
  if (!random) {
    WipeBytes(auth, sizeof(auth));
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  HbResult<void> changed = tpm_.ChangePlatformAuth(auth, sizeof(auth));
  WipeBytes(auth, sizeof(auth));
  if (!changed) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  locked_ = true;
  return HbResult<void>::Ok();
}

} // namespace hb

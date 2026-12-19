/** @file
  Ядро M10 SecureStore: формат записи, поколения, разрешение неопределённой
  записи, первичная защита lockoutAuth и закрытие хранилища.

  Файл не зависит от EDK II: его собирает и модуль прошивки, и host-тест
  (HardenedBiosPkg/Test/HostTests/SecureStore). Второй копии логики нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <HbSecureStore.hpp>

namespace hb {

namespace {

// TPM HASH_ALG_SHA256 (MdePkg/Include/IndustryStandard/Tpm20.h). Единственный
// допустимый активный банк PCR.
constexpr std::uint32_t kSha256Bank = 0x00000002;

// Маркер первичной настройки в PlatformState: случайные lockoutAuth уже заданы.
constexpr std::uint32_t kPlatformMarkerMagic = 0x5350314D; // "M1PS"
constexpr std::uint16_t kPlatformMarkerVersion = 1;
constexpr std::uint32_t kLockoutMaxTries = 32;
constexpr std::uint32_t kLockoutRecoveryTime = 7200;
constexpr std::uint32_t kLockoutRecovery = 86400;

// Затирание секрета, устойчивое к удалению «мёртвой» записи оптимизатором.
void WipeBytes(void* data, std::size_t size)
{
  volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = 0;
  }
}

void CopyBytes(std::uint8_t* target, const std::uint8_t* source, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    target[i] = source[i];
  }
}

bool EqualBytes(const std::uint8_t* left, const std::uint8_t* right, std::size_t size)
{
  std::uint8_t difference = 0;
  for (std::size_t i = 0; i < size; ++i) {
    difference |= static_cast<std::uint8_t>(left[i] ^ right[i]);
  }
  return difference == 0;
}

// Свежесозданный NV-индекс TPM читается как стёртая память (0xFF): записи ещё нет.
bool IsErased(const std::uint8_t* data, std::size_t size)
{
  std::uint8_t combined = 0xFF;
  for (std::size_t i = 0; i < size; ++i) {
    combined &= data[i];
  }
  return combined == 0xFF;
}

void PutU16(std::uint8_t* out, std::uint16_t value)
{
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}

void PutU32(std::uint8_t* out, std::uint32_t value)
{
  for (int i = 0; i < 4; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

std::uint16_t GetU16(const std::uint8_t* in)
{
  return static_cast<std::uint16_t>(in[0] | (in[1] << 8));
}

std::uint32_t GetU32(const std::uint8_t* in)
{
  std::uint32_t value = 0;
  for (int i = 3; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

} // namespace

std::uint32_t Crc32(const void* data, std::size_t size)
{
  const std::uint8_t* bytes = static_cast<const std::uint8_t*>(data);
  std::uint32_t crc = 0xFFFFFFFFU;
  for (std::size_t i = 0; i < size; ++i) {
    crc ^= bytes[i];
    for (int bit = 0; bit < 8; ++bit) {
      crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
  }
  return crc ^ 0xFFFFFFFFU;
}

namespace {

std::size_t EncodeRecord(VaultId id, std::uint32_t generation, const void* data,
                         std::size_t size, std::uint8_t* out)
{
  const std::uint8_t* payload = static_cast<const std::uint8_t*>(data);
  PutU32(out + 0, kVaultRecordMagic);
  PutU16(out + 4, kVaultRecordVersion);
  PutU16(out + 6, static_cast<std::uint16_t>(id));
  PutU32(out + 8, generation);
  PutU32(out + 12, static_cast<std::uint32_t>(size));
  PutU32(out + 16, Crc32(out, 16));
  CopyBytes(out + kVaultHeaderSize, payload, size);
  const std::size_t body = kVaultHeaderSize + size;
  PutU32(out + body, Crc32(out, body));
  return body + kVaultTrailerSize;
}

HbResult<VaultValue> DecodeRecord(VaultId id, const std::uint8_t* record, std::size_t size)
{
  const std::size_t payloadSize = VaultPayloadSize(id);
  if (size != VaultRecordSize(id) || payloadSize == 0) {
    return HbResult<VaultValue>::Fail(HbError::AuthStorageCorrupt);
  }
  if (GetU32(record + 0) != kVaultRecordMagic || GetU16(record + 4) != kVaultRecordVersion ||
      GetU16(record + 6) != static_cast<std::uint16_t>(id) ||
      GetU32(record + 12) != payloadSize || GetU32(record + 16) != Crc32(record, 16)) {
    return HbResult<VaultValue>::Fail(HbError::AuthStorageCorrupt);
  }
  const std::uint32_t generation = GetU32(record + 8);
  if (generation == 0) {
    return HbResult<VaultValue>::Fail(HbError::AuthStorageCorrupt);
  }
  const std::size_t body = kVaultHeaderSize + payloadSize;
  if (GetU32(record + body) != Crc32(record, body)) {
    return HbResult<VaultValue>::Fail(HbError::AuthStorageCorrupt);
  }
  VaultValue value;
  value.defined = true;
  value.generation = generation;
  value.size = payloadSize;
  CopyBytes(value.data, record + kVaultHeaderSize, payloadSize);
  return HbResult<VaultValue>::Ok(value);
}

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

HbResult<VaultValue> SecureStore::ReadRaw(VaultId id) const
{
  if (VaultPayloadSize(id) == 0) {
    return HbResult<VaultValue>::Fail(HbError::InvalidArgument);
  }
  HbResult<bool> defined = tpm_.NvDefined(VaultNvIndex(id));
  if (!defined) {
    return HbResult<VaultValue>::Fail(defined.Error());
  }
  VaultValue value;
  if (!defined.Value()) {
    return HbResult<VaultValue>::Ok(value);
  }
  std::uint8_t record[kVaultHeaderSize + kMaxVaultPayload + kVaultTrailerSize] = {};
  HbResult<std::size_t> read = tpm_.NvRead(VaultNvIndex(id), record, VaultRecordSize(id));
  if (!read) {
    return HbResult<VaultValue>::Fail(read.Error());
  }
  if (read.Value() != VaultRecordSize(id)) {
    return HbResult<VaultValue>::Fail(HbError::AuthStorageCorrupt);
  }
  if (IsErased(record, read.Value())) {
    return HbResult<VaultValue>::Ok(value);
  }
  return DecodeRecord(id, record, read.Value());
}

HbResult<void> SecureStore::WriteRaw(VaultId id, const void* data, std::size_t size)
{
  const std::size_t payloadSize = VaultPayloadSize(id);
  if (payloadSize == 0 || size != payloadSize) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  HbResult<VaultValue> old = ReadRaw(id);
  if (!old) {
    return HbResult<void>::Fail(old.Error());
  }
  std::uint32_t generation = 1;
  if (old.Value().defined) {
    if (old.Value().generation == 0xFFFFFFFFU) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    generation = old.Value().generation + 1;
  }

  std::uint8_t record[kVaultHeaderSize + kMaxVaultPayload + kVaultTrailerSize] = {};
  const std::size_t recordSize = EncodeRecord(id, generation, data, size, record);
  HbResult<NvWriteOutcome> written = tpm_.NvWrite(VaultNvIndex(id), record, recordSize);
  if (!written) {
    return HbResult<void>::Fail(written.Error());
  }

  if (written.Value() == NvWriteOutcome::NotCommitted) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }

  // Принятая или неопределённая запись подтверждается только перечитыванием:
  // одно поколение целиком, без смеси старого и нового.
  HbResult<VaultValue> check = ReadRaw(id);
  if (written.Value() == NvWriteOutcome::Committed) {
    if (check && check.Value().defined && check.Value().generation == generation &&
        EqualBytes(check.Value().data, static_cast<const std::uint8_t*>(data), size)) {
      return HbResult<void>::Ok();
    }
    writeBlocked_ = true;
    return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
  }

  // Unknown: различить старое и новое состояние. Всё остальное блокирует запись.
  if (check && check.Value().defined && check.Value().generation == generation) {
    return HbResult<void>::Ok();
  }
  if (check && (!check.Value().defined || check.Value().generation == old.Value().generation)) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  writeBlocked_ = true;
  return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
}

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
    // Маркер завершения: lockoutAuth уже задан, повторно не меняется.
    return HbResult<void>::Ok();
  }

  for (std::size_t i = 0; i < kVaultIdCount; ++i) {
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
  if (!initialized_ || locked_ || writeBlocked_) {
    return HbResult<VaultValue>::Fail(HbError::TpmUnavailable);
  }
  return ReadRaw(id);
}

HbResult<void> SecureStore::Write(VaultId id, const void* data, std::size_t size)
{
  if (!initialized_ || locked_ || writeBlocked_) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  return WriteRaw(id, data, size);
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

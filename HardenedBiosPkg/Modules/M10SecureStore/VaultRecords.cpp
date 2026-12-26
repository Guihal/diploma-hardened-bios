// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "VaultBytes.hpp"
namespace hb {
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
  if (!data || payloadSize == 0 || size != payloadSize) {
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
  if (check && check.Value().defined && check.Value().generation == generation &&
      EqualBytes(check.Value().data, static_cast<const std::uint8_t*>(data), size)) {
    return HbResult<void>::Ok();
  }
  if (check && (!check.Value().defined || check.Value().generation == old.Value().generation)) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  writeBlocked_ = true;
  return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
}


} // namespace hb

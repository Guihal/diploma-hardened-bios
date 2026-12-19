/** @file
  Кодирование формата журнала M7. Не зависит от EDK II.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <HbJournalFormat.hpp>

namespace hb {

namespace {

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

void PutU16(std::uint8_t* out, std::uint16_t value)
{
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}

std::uint16_t GetU16(const std::uint8_t* in)
{
  return static_cast<std::uint16_t>(in[0] | (static_cast<std::uint16_t>(in[1]) << 8));
}

void PutU32(std::uint8_t* out, std::uint32_t value)
{
  for (int i = 0; i < 4; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

std::uint32_t GetU32(const std::uint8_t* in)
{
  std::uint32_t value = 0;
  for (int i = 3; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

void PutU64(std::uint8_t* out, std::uint64_t value)
{
  for (int i = 0; i < 8; ++i) {
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

std::uint64_t GetU64(const std::uint8_t* in)
{
  std::uint64_t value = 0;
  for (int i = 7; i >= 0; --i) {
    value = (value << 8) | in[i];
  }
  return value;
}

void EncodeTime(std::uint8_t* out, const JournalTime& time)
{
  PutU16(out + 0, time.year);
  out[2] = time.month;
  out[3] = time.day;
  out[4] = time.hour;
  out[5] = time.minute;
  out[6] = time.second;
  out[7] = time.pad1;
  PutU32(out + 8, time.nanosecond);
  PutU16(out + 12, static_cast<std::uint16_t>(time.timeZone));
  out[14] = time.daylight;
  out[15] = time.pad2;
}

JournalTime DecodeTime(const std::uint8_t* in)
{
  JournalTime time;
  time.year = GetU16(in + 0);
  time.month = in[2];
  time.day = in[3];
  time.hour = in[4];
  time.minute = in[5];
  time.second = in[6];
  time.pad1 = in[7];
  time.nanosecond = GetU32(in + 8);
  time.timeZone = static_cast<std::int16_t>(GetU16(in + 12));
  time.daylight = in[14];
  time.pad2 = in[15];
  return time;
}

} // namespace

void InitializeJournalRing(std::uint8_t* ring)
{
  for (std::size_t i = 0; i < kJournalRingSize; ++i) {
    ring[i] = 0xFF;
  }
  PutU32(ring + 0, kJournalRingMagic);
  PutU16(ring + 4, kJournalFormatVersion);
  PutU16(ring + 6, static_cast<std::uint16_t>(kJournalRingHeaderSize));
  PutU32(ring + 8, static_cast<std::uint32_t>(kJournalSlotCount));
  PutU32(ring + 12, static_cast<std::uint32_t>(kJournalSlotSize));
  for (std::size_t i = 16; i < kJournalRingHeaderSize; ++i) {
    ring[i] = 0;
  }
}

HbResult<void> ValidateJournalRing(const std::uint8_t* ring)
{
  if (ring == nullptr || GetU32(ring + 0) != kJournalRingMagic ||
      GetU16(ring + 4) != kJournalFormatVersion ||
      GetU16(ring + 6) != kJournalRingHeaderSize ||
      GetU32(ring + 8) != kJournalSlotCount ||
      GetU32(ring + 12) != kJournalSlotSize) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  for (std::size_t i = 16; i < kJournalRingHeaderSize; ++i) {
    if (ring[i] != 0) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
  }
  return HbResult<void>::Ok();
}

bool JournalSlotErased(const std::uint8_t* slot)
{
  std::uint8_t combined = 0xFF;
  for (std::size_t i = 0; i < kJournalSlotSize; ++i) {
    combined &= slot[i];
  }
  return combined == 0xFF;
}

HbResult<void> EncodeJournalSlot(const JournalEvent& event, const std::uint8_t (&epoch)[kJournalEpochSize],
                                 std::uint64_t seq, const std::uint8_t (&prevHead)[kJournalHeadSize],
                                 std::uint8_t* slot)
{
  if (slot == nullptr || event.payloadSize > kJournalPayloadMax) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  for (std::size_t i = 0; i < kJournalSlotSize; ++i) {
    slot[i] = 0;
  }
  PutU32(slot + kSlotMagicOffset, kJournalSlotMagic);
  PutU16(slot + kSlotVersionOffset, kJournalFormatVersion);
  PutU16(slot + kSlotHeaderSizeOffset, static_cast<std::uint16_t>(kJournalSlotHeaderSize));
  CopyBytes(slot + kSlotEpochOffset, epoch, kJournalEpochSize);
  PutU64(slot + kSlotSeqOffset, seq);
  CopyBytes(slot + kSlotPrevHeadOffset, prevHead, kJournalHeadSize);
  PutU16(slot + kSlotCodeOffset, event.code);
  slot[kSlotSubjectOffset] = static_cast<std::uint8_t>(event.subject);
  slot[kSlotFlagsOffset] = event.timeValid ? 0 : kJournalSlotTimeInvalid;
  EncodeTime(slot + kSlotTimeOffset, event.time);
  PutU16(slot + kSlotPayloadSizeOffset, event.payloadSize);
  PutU16(slot + kSlotReservedOffset, 0);
  CopyBytes(slot + kSlotPayloadOffset, event.payload, event.payloadSize);
  return HbResult<void>::Ok();
}

HbResult<void> DecodeJournalSlot(const std::uint8_t* slot, DecodedJournalSlot& decoded)
{
  if (slot == nullptr || GetU32(slot + kSlotMagicOffset) != kJournalSlotMagic ||
      GetU16(slot + kSlotVersionOffset) != kJournalFormatVersion ||
      GetU16(slot + kSlotHeaderSizeOffset) != kJournalSlotHeaderSize ||
      GetU16(slot + kSlotReservedOffset) != 0) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  const std::uint8_t flags = slot[kSlotFlagsOffset];
  const std::uint16_t payloadSize = GetU16(slot + kSlotPayloadSizeOffset);
  if ((flags & ~kJournalSlotKnownFlags) != 0 || payloadSize > kJournalPayloadMax) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  if (slot[kSlotSubjectOffset] > static_cast<std::uint8_t>(JournalSubject::Service)) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  CopyBytes(decoded.epoch, slot + kSlotEpochOffset, kJournalEpochSize);
  decoded.seq = GetU64(slot + kSlotSeqOffset);
  CopyBytes(decoded.prevHead, slot + kSlotPrevHeadOffset, kJournalHeadSize);
  decoded.code = GetU16(slot + kSlotCodeOffset);
  decoded.subject = static_cast<JournalSubject>(slot[kSlotSubjectOffset]);
  decoded.timeValid = (flags & kJournalSlotTimeInvalid) == 0;
  decoded.time = DecodeTime(slot + kSlotTimeOffset);
  decoded.payloadSize = payloadSize;
  CopyBytes(decoded.payload, slot + kSlotPayloadOffset, payloadSize);
  return HbResult<void>::Ok();
}

HbResult<void> ComputeJournalHead(const std::uint8_t (&prevHead)[kJournalHeadSize], std::uint64_t seq,
                                  const std::uint8_t* slot,
                                  std::uint8_t (&head)[kJournalHeadSize])
{
  if (slot == nullptr) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  std::uint8_t material[kJournalHeadSize + 8 + kJournalSlotSize] = {};
  CopyBytes(material, prevHead, kJournalHeadSize);
  PutU64(material + kJournalHeadSize, seq);
  CopyBytes(material + kJournalHeadSize + 8, slot, kJournalSlotSize);
  return Sha256(material, sizeof(material), head);
}

void EncodeJournalSnapshot(const JournalSnapshot& snapshot, std::uint8_t* out)
{
  CopyBytes(out + kSnapshotEpochOffset, snapshot.epoch, kJournalEpochSize);
  PutU64(out + kSnapshotSeqOffset, snapshot.seq);
  PutU64(out + kSnapshotWbOffset, snapshot.wb);
  CopyBytes(out + kSnapshotHeadOffset, snapshot.head, kJournalHeadSize);
  CopyBytes(out + kSnapshotLastSlotOffset, snapshot.lastSlot, kJournalSlotSize);
  PutU32(out + kSnapshotFlagsOffset, snapshot.flags);
}

HbResult<void> DecodeJournalSnapshot(const std::uint8_t* data, std::size_t size, JournalSnapshot& snapshot)
{
  if (data == nullptr || size != kJournalSnapshotSize) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  CopyBytes(snapshot.epoch, data + kSnapshotEpochOffset, kJournalEpochSize);
  snapshot.seq = GetU64(data + kSnapshotSeqOffset);
  snapshot.wb = GetU64(data + kSnapshotWbOffset);
  CopyBytes(snapshot.head, data + kSnapshotHeadOffset, kJournalHeadSize);
  CopyBytes(snapshot.lastSlot, data + kSnapshotLastSlotOffset, kJournalSlotSize);
  snapshot.flags = GetU32(data + kSnapshotFlagsOffset);
  if ((snapshot.flags & ~kJournalSnapshotKnownFlags) != 0) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  if (!snapshot.IsEmpty() && snapshot.wb > snapshot.seq) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  if (!snapshot.IsEmpty() && snapshot.seq - snapshot.wb >= kJournalSlotCount) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  return HbResult<void>::Ok();
}

HbResult<void> AddJournalField(JournalEvent& event, JournalFieldTag tag, const void* data, std::uint8_t size)
{
  if (size != 0 && data == nullptr) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if (event.payloadSize + 2 + size > kJournalPayloadMax) {
    return HbResult<void>::Fail(HbError::BufferTooSmall);
  }
  const std::uint8_t* bytes = static_cast<const std::uint8_t*>(data);
  event.payload[event.payloadSize++] = static_cast<std::uint8_t>(tag);
  event.payload[event.payloadSize++] = size;
  for (std::uint8_t i = 0; i < size; ++i) {
    event.payload[event.payloadSize++] = bytes[i];
  }
  return HbResult<void>::Ok();
}

HbResult<bool> NextJournalField(const std::uint8_t* payload, std::uint16_t payloadSize,
                                std::uint16_t& offset, JournalFieldView& field)
{
  if (offset > payloadSize || (offset != payloadSize && payload == nullptr)) {
    return HbResult<bool>::Fail(HbError::InvalidArgument);
  }
  if (offset == payloadSize) {
    return HbResult<bool>::Ok(false);
  }
  if (payloadSize - offset < 2) {
    return HbResult<bool>::Fail(HbError::JournalCorrupt);
  }
  const std::uint8_t tag = payload[offset];
  const std::uint8_t size = payload[offset + 1];
  if (payloadSize - offset - 2 < size) {
    return HbResult<bool>::Fail(HbError::JournalCorrupt);
  }
  field.tag = static_cast<JournalFieldTag>(tag);
  field.data = payload + offset + 2;
  field.size = size;
  offset = static_cast<std::uint16_t>(offset + 2 + size);
  return HbResult<bool>::Ok(true);
}

} // namespace hb

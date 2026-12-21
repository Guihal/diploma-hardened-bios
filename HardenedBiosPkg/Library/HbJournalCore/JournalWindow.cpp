// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "JournalBytes.hpp"

namespace hb {
HbResult<void> JournalCore::ReadRing()
{
  HbResult<void> read = nv_.ReadRing(ring_, sizeof(ring_));
  if (!read) {
    state_ = JournalWindowState::Corrupt;
    return HbResult<void>::Fail(read.Error() == HbError::TpmUnavailable ? HbError::TpmUnavailable
                                                                         : HbError::JournalCorrupt);
  }
  HbResult<void> valid = ValidateJournalRing(ring_);
  if (!valid) {
    state_ = JournalWindowState::Corrupt;
    return valid;
  }
  return HbResult<void>::Ok();
}

bool JournalCore::RingHasAnySlot() const
{
  for (std::size_t i = 0; i < kJournalSlotCount; ++i) {
    if (!JournalSlotErased(ring_ + kJournalRingHeaderSize + i * kJournalSlotSize)) {
      return true;
    }
  }
  return false;
}

std::uint64_t JournalCore::HighestRingSeq() const
{
  std::uint64_t highest = 0;
  bool found = false;
  for (std::size_t i = 0; i < kJournalSlotCount; ++i) {
    const std::uint8_t* raw = ring_ + kJournalRingHeaderSize + i * kJournalSlotSize;
    if (JournalSlotErased(raw)) {
      continue;
    }
    DecodedJournalSlot decoded;
    if (DecodeJournalSlot(raw, decoded)) {
      if (!found || decoded.seq > highest) {
        highest = decoded.seq;
        found = true;
      }
    }
  }
  return found ? highest : 0;
}

HbResult<void> JournalCore::VerifyWindow(const JournalSnapshot& snapshot, bool useTpmLastSlot) const
{
  if (snapshot.IsEmpty() || snapshot.wb > snapshot.seq ||
      snapshot.seq - snapshot.wb >= kJournalSlotCount) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }

  std::uint8_t running[kJournalHeadSize] = {};
  bool first = true;
  for (std::uint64_t seq = snapshot.wb; seq <= snapshot.seq; ++seq) {
    const std::uint8_t* raw = ring_ + kJournalRingHeaderSize +
                             static_cast<std::size_t>(seq % kJournalSlotCount) * kJournalSlotSize;
    if (useTpmLastSlot && seq == snapshot.seq) {
      raw = snapshot.lastSlot;
    }
    DecodedJournalSlot decoded;
    HbResult<void> parsed = DecodeJournalSlot(raw, decoded);
    if (!parsed) {
      return parsed;
    }
    if (decoded.seq != seq || !EqualJournalBytes(decoded.epoch, snapshot.epoch, kJournalEpochSize)) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    if (!first && !EqualJournalBytes(decoded.prevHead, running, kJournalHeadSize)) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    HbResult<void> hashed = ComputeJournalHead(decoded.prevHead, seq, raw, running);
    if (!hashed) {
      return hashed;
    }
    first = false;
    if (seq == UINT64_MAX) {
      break;
    }
  }
  if (!EqualJournalBytes(running, snapshot.head, kJournalHeadSize)) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  if (!useTpmLastSlot) {
    const std::uint8_t* raw = ring_ + kJournalRingHeaderSize +
                             static_cast<std::size_t>(snapshot.seq % kJournalSlotCount) * kJournalSlotSize;
    if (!EqualJournalBytes(raw, snapshot.lastSlot, kJournalSlotSize)) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
  }
  return HbResult<void>::Ok();
}

bool JournalCore::NextSlotPresent(const JournalSnapshot& snapshot) const
{
  if (snapshot.seq == UINT64_MAX) {
    return false;
  }
  const std::uint64_t next = snapshot.seq + 1;
  const std::uint8_t* raw = ring_ + kJournalRingHeaderSize +
                           static_cast<std::size_t>(next % kJournalSlotCount) * kJournalSlotSize;
  DecodedJournalSlot decoded;
  if (!DecodeJournalSlot(raw, decoded)) {
    return false;
  }
  return decoded.seq == next && EqualJournalBytes(decoded.epoch, snapshot.epoch, kJournalEpochSize) &&
         EqualJournalBytes(decoded.prevHead, snapshot.head, kJournalHeadSize);
}

} // namespace hb

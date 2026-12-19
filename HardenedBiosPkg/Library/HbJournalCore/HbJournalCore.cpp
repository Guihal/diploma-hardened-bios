/** @file
  Ядро журнала M7: проверка окна, восстановление последнего слота из TPM,
  фазовая запись снимка и кольца, классификация по таблице 2.6.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <HbJournalCore.hpp>

namespace hb {

namespace {

void CopyJournalBytes(std::uint8_t* target, const std::uint8_t* source, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    target[i] = source[i];
  }
}

bool EqualJournalBytes(const std::uint8_t* left, const std::uint8_t* right, std::size_t size)
{
  std::uint8_t difference = 0;
  for (std::size_t i = 0; i < size; ++i) {
    difference |= static_cast<std::uint8_t>(left[i] ^ right[i]);
  }
  return difference == 0;
}

bool SnapshotEqual(const JournalSnapshot& left, const JournalSnapshot& right)
{
  return EqualJournalBytes(left.epoch, right.epoch, kJournalEpochSize) && left.seq == right.seq &&
         left.wb == right.wb && EqualJournalBytes(left.head, right.head, kJournalHeadSize) &&
         EqualJournalBytes(left.lastSlot, right.lastSlot, kJournalSlotSize) && left.flags == right.flags;
}

} // namespace

const char* JournalWindowStateName(JournalWindowState state)
{
  switch (state) {
    case JournalWindowState::Uninitialized: return "Uninitialized";
    case JournalWindowState::Consistent: return "Consistent";
    case JournalWindowState::BeforeCommit: return "BeforeCommit";
    case JournalWindowState::AfterCommit: return "AfterCommit";
    case JournalWindowState::Wrapped: return "Wrapped";
    case JournalWindowState::Corrupt: return "Corrupt";
    case JournalWindowState::TpmStateLost: return "TpmStateLost";
  }
  return "Unknown";
}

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

HbResult<void> JournalCore::Verify()
{
  if (writeBlocked_) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  HbResult<void> ringRead = ReadRing();
  if (!ringRead) {
    verified_ = false;
    return ringRead;
  }

  const bool anySlot = RingHasAnySlot();
  bool defined = false;
  JournalSnapshot snapshot;
  HbResult<void> snapshotRead = snapshotStore_.Read(defined, snapshot);
  if (!snapshotRead) {
    state_ = JournalWindowState::Corrupt;
    verified_ = false;
    return snapshotRead;
  }

  if (!defined) {
    if (anySlot) {
      // В TPM нет индексов M10, но кольцо не пусто: доверять прежней истории нельзя.
      state_ = JournalWindowState::TpmStateLost;
      verified_ = false;
      return HbResult<void>::Fail(HbError::TpmAnchorMismatch);
    }
    snapshot_ = {};
    snapshot_.flags = kJournalSnapshotEmpty;
    state_ = JournalWindowState::Uninitialized;
    verified_ = true;
    return HbResult<void>::Ok();
  }

  snapshot_ = snapshot;
  if (snapshot_.IsEmpty()) {
    // Пустое окно подтверждено TPM. Слот в кольце означает обрыв до фиксации
    // первого события: кольцу не доверяем, окно остаётся пустым (T-JRN-5).
    state_ = anySlot ? JournalWindowState::BeforeCommit : JournalWindowState::Consistent;
    verified_ = true;
    return HbResult<void>::Ok();
  }

  if (VerifyWindow(snapshot_, false)) {
    if (NextSlotPresent(snapshot_)) {
      // Один необъявленный слот впереди TPM допустим только как след
      // незавершённой попытки (окно остаётся старым). Два и более означают
      // откат NVRAM при неизменном TPM.
      if (HighestRingSeq() > snapshot_.seq + 1) {
        state_ = JournalWindowState::Corrupt;
        verified_ = false;
        return HbResult<void>::Fail(HbError::TpmAnchorMismatch);
      }
      state_ = JournalWindowState::BeforeCommit;
    } else {
      state_ = snapshot_.seq >= kJournalSlotCount ? JournalWindowState::Wrapped
                                                  : JournalWindowState::Consistent;
    }
    verified_ = true;
    return HbResult<void>::Ok();
  }

  // Последний слот подтверждается только снимком TPM. Остальные живые записи
  // обязаны совпасть, иначе это не восстановление, а доверие к NVRAM.
  if (VerifyWindow(snapshot_, true)) {
    CopyJournalBytes(ring_ + kJournalRingHeaderSize +
                static_cast<std::size_t>(snapshot_.seq % kJournalSlotCount) * kJournalSlotSize,
              snapshot_.lastSlot, kJournalSlotSize);
    HbResult<void> written = nv_.WriteRing(ring_, sizeof(ring_));
    if (!written) {
      writeBlocked_ = true;
      state_ = JournalWindowState::Corrupt;
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    HbResult<void> reread = ReadRing();
    if (!reread || !VerifyWindow(snapshot_, false)) {
      writeBlocked_ = true;
      state_ = JournalWindowState::Corrupt;
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    state_ = JournalWindowState::AfterCommit;
    verified_ = true;
    return HbResult<void>::Ok();
  }

  if (HighestRingSeq() < snapshot_.seq) {
    // NVRAM откатан назад при неизменном TPM.
    state_ = JournalWindowState::Corrupt;
    verified_ = false;
    return HbResult<void>::Fail(HbError::TpmAnchorMismatch);
  }

  state_ = JournalWindowState::Corrupt;
  verified_ = false;
  return HbResult<void>::Fail(HbError::JournalCorrupt);
}

HbResult<void> JournalCore::CommitSnapshot(const JournalSnapshot& snapshot)
{
  HbResult<void> written = snapshotStore_.Write(snapshot);
  if (!written) {
    writeBlocked_ = true;
    state_ = JournalWindowState::Corrupt;
    return HbResult<void>::Fail(written.Error());
  }
  bool defined = false;
  JournalSnapshot readback;
  HbResult<void> read = snapshotStore_.Read(defined, readback);
  if (!read || !defined || !SnapshotEqual(readback, snapshot)) {
    writeBlocked_ = true;
    state_ = JournalWindowState::Corrupt;
    return HbResult<void>::Fail(HbError::TpmAnchorMismatch);
  }
  return HbResult<void>::Ok();
}

HbResult<void> JournalCore::VerifyCommittedRing(const JournalSnapshot& snapshot)
{
  HbResult<void> reread = ReadRing();
  if (!reread || !VerifyWindow(snapshot, false)) {
    writeBlocked_ = true;
    state_ = JournalWindowState::Corrupt;
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  return HbResult<void>::Ok();
}

HbResult<void> JournalCore::Append(const JournalEvent& event)
{
  if (writeBlocked_) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  HbResult<void> current = Verify();
  if (!current) {
    return current;
  }

  JournalSnapshot next = snapshot_;
  std::uint64_t seq = 0;
  if (state_ == JournalWindowState::Uninitialized) {
    next = {};
    next.flags = kJournalSnapshotEmpty;
    HbResult<void> epoch = entropy_.FillEpoch(next.epoch);
    if (!epoch) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
  } else if (next.IsEmpty()) {
    seq = 0;
  } else {
    if (next.seq == UINT64_MAX) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    seq = next.seq + 1;
  }

  if (seq == 0) {
    next.wb = 0;
  } else if (seq - next.wb >= kJournalSlotCount) {
    next.wb = seq - (kJournalSlotCount - 1);
  }

  JournalEvent effective = event;
  effective.timeValid = event.timeValid && JournalTimeIsValid(event.time);

  std::uint8_t slot[kJournalSlotSize] = {};
  HbResult<void> encoded = EncodeJournalSlot(effective, next.epoch, seq, next.head, slot);
  if (!encoded) {
    return encoded;
  }
  std::uint8_t head[kJournalHeadSize] = {};
  HbResult<void> hashed = ComputeJournalHead(next.head, seq, slot, head);
  if (!hashed) {
    return hashed;
  }

  next.seq = seq;
  CopyJournalBytes(next.head, head, kJournalHeadSize);
  CopyJournalBytes(next.lastSlot, slot, kJournalSlotSize);
  next.flags = 0;

  HbResult<void> committed = CommitSnapshot(next);
  if (!committed) {
    return committed;
  }

  CopyJournalBytes(ring_ + kJournalRingHeaderSize +
              static_cast<std::size_t>(seq % kJournalSlotCount) * kJournalSlotSize,
            slot, kJournalSlotSize);
  HbResult<void> ringWritten = nv_.WriteRing(ring_, sizeof(ring_));
  if (!ringWritten) {
    writeBlocked_ = true;
    state_ = JournalWindowState::Corrupt;
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  HbResult<void> ringVerified = VerifyCommittedRing(next);
  if (!ringVerified) {
    return ringVerified;
  }

  snapshot_ = next;
  state_ = seq >= kJournalSlotCount ? JournalWindowState::Wrapped : JournalWindowState::Consistent;
  verified_ = true;

  HbResult<void> measured = measurement_.Measure(seq, slot);
  if (!measured) {
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  return HbResult<void>::Ok();
}

HbResult<void> JournalCore::Export()
{
  if (!verified_ || (state_ != JournalWindowState::Consistent &&
                     state_ != JournalWindowState::Wrapped &&
                     state_ != JournalWindowState::AfterCommit)) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  return nv_.WriteExport(ring_, sizeof(ring_));
}

HbResult<void> JournalCore::CheckMeasurementComplete()
{
  return measurement_.CheckComplete();
}

} // namespace hb

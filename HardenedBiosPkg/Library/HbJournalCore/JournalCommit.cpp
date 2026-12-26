// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "JournalBytes.hpp"
#include "HbEventCatalog.hpp"

namespace hb {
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

  return CommitEvent(event);
}

HbResult<void> JournalCore::StartNewEpoch(const JournalEvent& event)
{
  if (writeBlocked_ || verified_ ||
      (state_ != JournalWindowState::Corrupt && state_ != JournalWindowState::TpmStateLost) ||
      event.code != static_cast<std::uint16_t>(HbEventCode::SecurityJournalEpochStarted) ||
      event.subject != JournalSubject::ReleaseSecret) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  bool defined = false;
  JournalSnapshot previous;
  const auto readable = snapshotStore_.Read(defined, previous);
  if (!readable) {
    return readable;
  }
  const auto archived = nv_.ArchiveRing();
  if (!archived) {
    return archived;
  }
  // Никакого промежуточного пустого якоря. Снимок сразу содержит
  // подтверждённую запись о разрыве истории (глава 2, §2.3.4).
  InitializeJournalRing(ring_);
  state_ = JournalWindowState::Uninitialized;
  return CommitEvent(event);
}

HbResult<void> JournalCore::CommitEvent(const JournalEvent& event)
{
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
  // M11 завершает запуск до ReadyToBoot при откате SetupMode. Успех
  // Append уже должен означать полный журнал измерений (T-SB-6).
  if (!measured || !CheckMeasurementComplete()) {
    writeBlocked_ = true;
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  return HbResult<void>::Ok();
}

} // namespace hb

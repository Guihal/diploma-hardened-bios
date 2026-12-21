// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "JournalEncoding.hpp"

namespace hb {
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
  if (data == nullptr || size != kJournalSnapshotBytes) {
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

} // namespace hb

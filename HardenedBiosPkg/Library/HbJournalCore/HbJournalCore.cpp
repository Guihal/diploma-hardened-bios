/** @file
  Ядро журнала M7: проверка окна, восстановление последнего слота из TPM,
  фазовая запись снимка и кольца, классификация по таблице 2.6.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "JournalBytes.hpp"

namespace hb {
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
    // Обрыв между фиксацией новой эпохи и заменой прежнего кольца.
    if (snapshot_.seq == 0) {
      InitializeJournalRing(ring_);
    }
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

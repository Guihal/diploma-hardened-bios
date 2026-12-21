// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
/// PCR 6 + TCG Event Log. Ошибка расширения или усечение журнала = останов.
class TcgMeasurement final : public IJournalMeasurement {
 public:
  explicit TcgMeasurement(EFI_TCG2_PROTOCOL* protocol) : protocol_(protocol) {}

  HbResult<void> Measure(std::uint64_t seq, const std::uint8_t* slot) override
  {
    if (protocol_ == nullptr || slot == nullptr) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    const UINT32 eventSize = OFFSET_OF(EFI_TCG2_EVENT, Event) + kJournalSlotSize;
    EFI_TCG2_EVENT* event = static_cast<EFI_TCG2_EVENT*>(AllocatePool(eventSize));
    if (event == nullptr) {
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    ZeroMem(event, eventSize);
    event->Size = eventSize;
    event->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
    event->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
    event->Header.PCRIndex = 6;
    event->Header.EventType = EV_EVENT_TAG;
    CopyMem(event->Event, slot, kJournalSlotSize);
    // Для TCG2 журнального события хешируется и логируется один и тот же слот.
    EFI_STATUS status = protocol_->HashLogExtendEvent(
      protocol_, 0, (EFI_PHYSICAL_ADDRESS)(UINTN)slot, kJournalSlotSize, event);
    FreePool(event);
    if (EFI_ERROR(status)) {
      DEBUG((DEBUG_ERROR, "M7: HashLogExtendEvent seq=%lu: %r\n", seq, status));
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    return HbResult<void>::Ok();
  }

  HbResult<void> CheckComplete() override
  {
    if (protocol_ == nullptr) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    EFI_PHYSICAL_ADDRESS location = 0;
    EFI_PHYSICAL_ADDRESS lastEntry = 0;
    BOOLEAN truncated = FALSE;
    EFI_STATUS status = protocol_->GetEventLog(
      protocol_, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &location, &lastEntry, &truncated);
    if (EFI_ERROR(status) || truncated) {
      DEBUG((DEBUG_ERROR, "M7: TCG Event Log неполон: %r truncated=%u\n", status, truncated));
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    return HbResult<void>::Ok();
  }

 private:
  EFI_TCG2_PROTOCOL* protocol_;
};


} // namespace

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {

JournalTime ReadRtcTime()
{
  EFI_TIME time;
  JournalTime out = {};
  ZeroMem(&time, sizeof(time));
  if (EFI_ERROR(gRT->GetTime(&time, NULL))) {
    return out;
  }
  out.year = time.Year;
  out.month = time.Month;
  out.day = time.Day;
  out.hour = time.Hour;
  out.minute = time.Minute;
  out.second = time.Second;
  out.nanosecond = time.Nanosecond;
  out.timeZone = time.TimeZone;
  out.daylight = time.Daylight;
  return out;
}

void HaltJournal(HbError error)
{
  const char* code = "HB-JRN-01";
  switch (error) {
    case HbError::TpmAnchorMismatch: code = "HB-TPM-02"; break;
    case HbError::TpmUnavailable: code = "HB-TPM-01"; break;
    case HbError::TpmEventLogIncomplete: code = "HB-TPM-04"; break;
    case HbError::JournalCorrupt:
    default: code = "HB-JRN-01"; break;
  }
  const std::uint8_t post = error == HbError::TpmEventLogIncomplete ? HB_POST_TPM_EVENTLOG : 0x86;
  HbTcgHalt(post, code, "journal");
  CpuDeadLoop();
}

struct M7Context {
  EFI_EVENT NotifyEvent;
  VOID* Registration;
  EFI_EVENT ReadyToBootEvent;
  bool Started;
  NvRingStore* Nv;
  M10SnapshotStore* Snapshot;
  M10Entropy* Entropy;
  TcgMeasurement* Measurement;
  JournalCore* Core;
  JournalProtocol* Protocol;
  EFI_HANDLE ImageHandle;
};

M7Context* mContext = nullptr;

EFI_STATUS WriteBootEvent(M7Context* context)
{
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(HbEventCode::BootStageDxeOk);
  event.subject = JournalSubject::Unspecified;
  event.time = ReadRtcTime();
  event.timeValid = JournalTimeIsValid(event.time);

  HbResult<void> appended = context->Core->Append(event);
  if (!appended) {
    HaltJournal(appended.Error());
  }
  HbResult<void> complete = context->Core->CheckMeasurementComplete();
  if (!complete) {
    HaltJournal(complete.Error());
  }
  DEBUG((DEBUG_INFO, "JOURNAL-OK seq=%lu head=%02x%02x%02x%02x state=%a\n",
         context->Core->Snapshot().seq,
         context->Core->Snapshot().head[0], context->Core->Snapshot().head[1],
         context->Core->Snapshot().head[2], context->Core->Snapshot().head[3],
         JournalWindowStateName(context->Core->State())));
  return EFI_SUCCESS;
}

VOID EFIAPI OnReadyToBoot(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  M7Context* context = static_cast<M7Context*>(Context);
  if (context == nullptr || context->Core == nullptr) {
    return;
  }
  HbResult<void> complete = context->Core->CheckMeasurementComplete();
  if (!complete) {
    HaltJournal(complete.Error());
  }
}


} // namespace

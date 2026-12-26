// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "Enrollment.hpp"
#include <HbTcg.hpp>

namespace hb::m11 {

inline JournalTime ReadRtcTime()
{
  JournalTime out {};
  EFI_TIME time;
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

/// M7 проверяем при исполнении, чтобы отсутствие протокола не исключало
/// M11 из диспетчеризации DXE. Повторять Append после ошибки нельзя:
/// PCR 6 уже мог быть расширен (.ledger/INDEX.md, T-SB-6).
inline void AppendJournalEvent(HbEventCode code, const char* module)
{
  EFI_GUID journalGuid;
  CopyMem(&journalGuid, kJournalProtocolGuid.bytes, sizeof(journalGuid));
  JournalProtocol* journal = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&journalGuid, NULL, reinterpret_cast<VOID**>(&journal)))) {
    journal = nullptr;
  }
  const auto recorded = RecordEvent(journal, code, ReadRtcTime());
  if (!recorded) {
    DEBUG((DEBUG_ERROR, "%a: journal event=0x%04x failed=%a\n", module,
           static_cast<UINT32>(code), HbErrorCode(recorded.Error())));
    HbTcgHalt(HB_POST_TPM_EVENTLOG, HbErrorCode(HbError::TpmEventLogIncomplete), "enroll-journal");
    CpuDeadLoop();
    UNREACHABLE();
  }
  DEBUG((DEBUG_INFO, "%a: journal event=0x%04x PCR6 TCG-OK\n", module, static_cast<UINT32>(code)));
}

} // namespace hb::m11

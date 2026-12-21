// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "AuthDxeDependencies.hpp"

namespace hb {

// --- M7: события аутентификации -------------------------------------------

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

class M7AuthJournal final : public IAuthJournal {
 public:
  explicit M7AuthJournal(IJournal& journal) : journal_(journal) {}

  HbResult<void> Record(HbEventCode code, AuthRole role, bool adminRights,
                        std::uint8_t result) override
  {
    JournalEvent event;
    event.code = static_cast<std::uint16_t>(code);
    event.subject = AuthJournalSubject(role);
    event.time = ReadRtcTime();
    event.timeValid = JournalTimeIsValid(event.time);
    const std::uint8_t rights = adminRights ? 1 : 0;
    HbResult<void> added = AddJournalField(event, JournalFieldTag::Result, &result, 1);
    if (added) {
      added = AddJournalField(event, JournalFieldTag::AdminRights, &rights, 1);
    }
    if (!added) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    return journal_.Append(event);
  }

 private:
  IJournal& journal_;
};

// --- Манифест: верификатор секрета выпуска и константы политики -------------

class FvManifestSource final : public IAuthManifestSource {
 public:
  // SECFV остаётся в read-only pflash и не обязан публиковать FV2 в DXE.
  // Используем тот же единственный экземпляр и разбор, что M1 (.ledger/firmware.md).
  bool Open()
  {
    const UINTN base = FixedPcdGet32(PcdOvmfFdBaseAddress);
    const UINTN total = FixedPcdGet32(PcdOvmfFirmwareFdSize);
    const UINTN offset = FixedPcdGet32(PcdHbSecFvOffset);
    const UINTN size = FixedPcdGet32(PcdHbSecFvSize);
    if (base == 0 || total > MAX_UINTN - base || offset >= total || size == 0 || size > total - offset) {
      return false;
    }
    const auto location = LocateSecManifest(reinterpret_cast<const std::uint8_t*>(base + offset), size);
    if (!location) {
      return false;
    }
    const auto opened = ManifestReader::Open(location.Value().data, location.Value().size);
    if (!opened) {
      return false;
    }
    reader_ = opened.Value();
    return true;
  }

  HbResult<ReleaseSecretVerifier> ReleaseSecret() override
  {
    return HbResult<ReleaseSecretVerifier>::Ok(reader_.ReleaseSecret());
  }

  HbResult<PolicyConstants> Policy() override
  {
    return HbResult<PolicyConstants>::Ok(reader_.Policy());
  }

 private:
  ManifestReader reader_;
};

// --- Время -----------------------------------------------------------------

class TimerAuthClock final : public IAuthClock {
 public:
  bool WaitSecond() override
  {
    // OVMF DxeAcpiTimerLib считает вверх до 2^24 - 1. Измеряем короткий
    // интервал по модулю диапазона, а не абсолютные секунды (.ledger/firmware.md).
    UINT64 first = 0;
    UINT64 last = 0;
    if (GetPerformanceCounterProperties(&first, &last) == 0 || first != 0 ||
        last == 0 || (last & (last + 1)) != 0) {
      return false;
    }
#ifdef HB_DIAG_BUILD
    constexpr UINT64 durationNs = 1666667; // ускорение в 600 раз только для стенда
#else
    constexpr UINT64 durationNs = 1000000000;
#endif
    const UINT64 start = GetPerformanceCounter();
    UINT64 elapsed = 0;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
      if (EFI_ERROR(gBS->Stall((UINTN)((durationNs - elapsed + 999) / 1000)))) {
        return false;
      }
      elapsed = GetTimeInNanoSecond((GetPerformanceCounter() - start) & last);
      if (elapsed >= durationNs) {
        return true;
      }
    }
    return false;
  }
};

} // namespace hb

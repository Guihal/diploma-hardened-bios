// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "Enrollment.hpp"
#include <HbTcg.hpp>
#include <HbJournalDxe.hpp>
#include <HbJournalManagement.hpp>

namespace hb::m11 {

// M2 must observe M11 before allowing login, even if DXE failed to dispatch M11.
inline constexpr EFI_GUID kEnrollmentResultGuid = {
  0x0ccba679, 0x6274, 0x4325, {0x9f, 0x3e, 0x22, 0xa2, 0xe7, 0xd5, 0x59, 0xca}
};
struct EnrollmentResult {
  HbError error;
  const char* reason;
};

inline void AppendJournalEvent(HbEventCode code, const char* module);

// Глава 2, §2.1.3. Только M2 после проверки DXE вправе фиксировать
// отложенный отказ. Повреждённую цепочку не дополняем и не восстанавливаем.
inline void CheckEnrollmentResult()
{
  EFI_GUID guid = kEnrollmentResultGuid;
  EnrollmentResult* result = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&guid, nullptr, reinterpret_cast<VOID**>(&result))) || !result) {
    HbTcgHalt(0x8C, HbErrorCode(HbError::SecureBootEnrollConflict), "missing-m11");
  } else if (result->error != HbError::None) {
    auto* journal = audit::Locate();
    if (journal && journal->Verify()) {
      AppendJournalEvent(HbEventCode::SecurityKeyEnrollFailed, "M11");
    } else {
      DEBUG((DEBUG_ERROR, "M11: journal unavailable, diagnostic only\n"));
    }
    HbTcgHalt(0x8C, HbErrorCode(result->error), result->reason);
  }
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
  auto event = audit::Event(code);
  if ((event.code >> 8) == 4) {
    if (!AddManagementFields(event, module, code == HbEventCode::SecurityKeyEnrollFailed)) {
      audit::Stop(HbError::JournalCorrupt);
    }
  } else {
    audit::BootFields(event, 3, true);
  }
  const auto recorded = RecordEvent(journal, event);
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

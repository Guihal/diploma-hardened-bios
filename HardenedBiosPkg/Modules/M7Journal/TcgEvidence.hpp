// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Protocol/Tcg2Protocol.h>
}
#include <HbResult.hpp>

namespace hb {
inline HbResult<void> CheckEventLog(EFI_TCG2_PROTOCOL* protocol)
{
  if (protocol == nullptr) {
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  EFI_PHYSICAL_ADDRESS location = 0;
  EFI_PHYSICAL_ADDRESS lastEntry = 0;
  BOOLEAN truncated = FALSE;
  EFI_STATUS status = protocol->GetEventLog(
    protocol, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &location, &lastEntry, &truncated);
  if (EFI_ERROR(status) || truncated || location == 0 || lastEntry < location) {
    DEBUG((DEBUG_ERROR, "M7: TCG Event Log неполон: %r truncated=%u\n", status, truncated));
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  return HbResult<void>::Ok();
}

// EV_EVENT_TAG всегда содержит заголовок. В PCR идёт только измеряемый объект,
// в открытый журнал копируем лишь разрешённые данные (T-JRN-4, .ledger/firmware.md).
inline HbResult<void> MeasurePcr6(EFI_TCG2_PROTOCOL* protocol, UINT32 tag,
                                  const void* data, UINTN size, UINT32 payloadSize)
{
  const UINT32 prefix = OFFSET_OF(EFI_TCG2_EVENT, Event) + sizeof(TCG_PCClientTaggedEvent);
  if (!protocol || !data || !size || payloadSize > size || payloadSize > MAX_UINT32 - prefix) {
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  const UINT32 bytes = prefix + payloadSize;
  auto* event = static_cast<EFI_TCG2_EVENT*>(AllocateZeroPool(bytes));
  if (!event) return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  event->Size = bytes;
  event->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
  event->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
  event->Header.PCRIndex = 6;
  event->Header.EventType = EV_EVENT_TAG;
  const TCG_PCClientTaggedEvent header{tag, payloadSize};
  CopyMem(event->Event, &header, sizeof(header));
  if (payloadSize != 0) CopyMem(event->Event + sizeof(header), data, payloadSize);
  const auto status = protocol->HashLogExtendEvent(
    protocol, 0, reinterpret_cast<EFI_PHYSICAL_ADDRESS>(data), size, event);
  FreePool(event);
  // При EFI_VOLUME_FULL PCR уже изменён. Повторять нельзя.
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M7: HashLogExtendEvent PCR6: %r\n", status));
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  return HbResult<void>::Ok();
}

// TCG_PCClientTaggedEvent. Манифест содержит верификатор выпуска, поэтому
// в описание события попадает только метка, а не содержимое манифеста.
inline HbResult<void> MeasurePlatform(EFI_TCG2_PROTOCOL* protocol, UINT32 tag,
                                      const void* data, UINTN size)
{
  auto measured = MeasurePcr6(protocol, tag, data, size, 0);
  return measured ? CheckEventLog(protocol) : measured;
}
} // namespace hb

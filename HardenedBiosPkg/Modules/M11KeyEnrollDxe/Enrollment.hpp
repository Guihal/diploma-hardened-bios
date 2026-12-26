// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <HbEventCatalog.hpp>
#include <HbJournalCore.hpp>
#include <HbVaultFormat.hpp>

namespace hb::m11 {

/// Значения фазы в M10 (VaultId::KeyEnrollPhase). Формат принадлежит M10/M11;
/// в HbVaultFormat закреплён размер kKeyEnrollPhaseSize = 4.
inline constexpr std::uint32_t kPhaseStartedValue = 1;
inline constexpr std::uint32_t kPhaseCompletedValue = 2;

/// Фаза зачисления по контракту M2.
enum class Phase : std::uint8_t {
  Absent = 0,    // записи нет или фаза 0
  Started = 1,   // зачисление идёт: первое включение или продолжение
  Completed = 2, // политика подтверждена M2
  Invalid = 3,   // повреждение нельзя считать ни чистым, ни готовым состоянием
};

inline Phase PhaseFromVault(bool defined, const std::uint8_t* data, std::size_t size)
{
  if (!defined) {
    return Phase::Absent;
  }
  if (size != kKeyEnrollPhaseSize || data == nullptr) {
    return Phase::Invalid;
  }
  const std::uint32_t value = static_cast<std::uint32_t>(data[0]) |
                              (static_cast<std::uint32_t>(data[1]) << 8) |
                              (static_cast<std::uint32_t>(data[2]) << 16) |
                              (static_cast<std::uint32_t>(data[3]) << 24);
  if (value == 0) {
    return Phase::Absent;
  }
  if (value == kPhaseStartedValue) {
    return Phase::Started;
  }
  return value == kPhaseCompletedValue ? Phase::Completed : Phase::Invalid;
}

inline void EncodePhase(std::uint32_t value, std::uint8_t (&out)[kKeyEnrollPhaseSize])
{
  out[0] = static_cast<std::uint8_t>(value & 0xFF);
  out[1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
  out[2] = static_cast<std::uint8_t>((value >> 16) & 0xFF);
  out[3] = static_cast<std::uint8_t>((value >> 24) & 0xFF);
}

inline HbResult<void> RecordEvent(JournalProtocol* protocol, const JournalEvent& event)
{
  if (protocol == nullptr || protocol->Signature != kJournalProtocolSignature ||
      protocol->Journal == nullptr) {
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  return protocol->Journal->Append(event);
}

inline HbResult<void> RecordEvent(JournalProtocol* protocol, HbEventCode code, const JournalTime& time)
{
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(code);
  event.time = time;
  event.timeValid = JournalTimeIsValid(time);
  return RecordEvent(protocol, event);
}

} // namespace hb::m11

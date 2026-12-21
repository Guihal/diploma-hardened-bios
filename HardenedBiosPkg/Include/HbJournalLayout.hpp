// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstddef>
#include <cstdint>

#include "HbCrypto.hpp"
#include "HbResult.hpp"

namespace hb {

inline constexpr std::size_t kJournalSlotCount = 128;
inline constexpr std::size_t kJournalSlotSize = 256;
inline constexpr std::size_t kJournalEpochSize = 16;
inline constexpr std::size_t kJournalHeadSize = 32;
inline constexpr std::size_t kJournalRingHeaderSize = 32;
inline constexpr std::size_t kJournalRingSize =
  kJournalRingHeaderSize + kJournalSlotCount * kJournalSlotSize;
inline constexpr std::size_t kJournalSnapshotBytes = 16 + 8 + 8 + 32 + 256 + 4;
inline constexpr std::size_t kJournalSlotHeaderSize = 88;
inline constexpr std::size_t kJournalPayloadMax = kJournalSlotSize - kJournalSlotHeaderSize;

inline constexpr std::uint32_t kJournalSlotMagic = 0x534A4248u; // "HBJS"
inline constexpr std::uint32_t kJournalRingMagic = 0x314A4248u; // "HBJ1"
inline constexpr std::uint16_t kJournalFormatVersion = 1;

inline constexpr std::uint32_t kJournalSnapshotEmpty = 0x00000001u;
inline constexpr std::uint32_t kJournalSnapshotKnownFlags = kJournalSnapshotEmpty;

inline constexpr std::uint8_t kJournalSlotTimeInvalid = 0x01u;
inline constexpr std::uint8_t kJournalSlotKnownFlags = kJournalSlotTimeInvalid;

// Смещения полей слота. Имена совпадают с документацией формата.
inline constexpr std::size_t kSlotMagicOffset = 0;
inline constexpr std::size_t kSlotVersionOffset = 4;
inline constexpr std::size_t kSlotHeaderSizeOffset = 6;
inline constexpr std::size_t kSlotEpochOffset = 8;
inline constexpr std::size_t kSlotSeqOffset = 24;
inline constexpr std::size_t kSlotPrevHeadOffset = 32;
inline constexpr std::size_t kSlotCodeOffset = 64;
inline constexpr std::size_t kSlotSubjectOffset = 66;
inline constexpr std::size_t kSlotFlagsOffset = 67;
inline constexpr std::size_t kSlotTimeOffset = 68;
inline constexpr std::size_t kSlotPayloadSizeOffset = 84;
inline constexpr std::size_t kSlotReservedOffset = 86;
inline constexpr std::size_t kSlotPayloadOffset = 88;

// Смещения полей снимка TPM.
inline constexpr std::size_t kSnapshotEpochOffset = 0;
inline constexpr std::size_t kSnapshotSeqOffset = 16;
inline constexpr std::size_t kSnapshotWbOffset = 24;
inline constexpr std::size_t kSnapshotHeadOffset = 32;
inline constexpr std::size_t kSnapshotLastSlotOffset = 64;
inline constexpr std::size_t kSnapshotFlagsOffset = 320;

/// Имена переменных журнала. Экспорт — BS+RT без NV, только текущий запуск.
inline constexpr char kJournalVariableName[] = "HbJournal";
inline constexpr char kJournalExportVariableName[] = "HbJournalCopy";

struct JournalGuid {
  std::uint8_t bytes[16];
};

/// Пространство имён переменных журнала.
inline constexpr JournalGuid kJournalVariableGuid = {{
  0x7c, 0x1d, 0x4e, 0x62, 0x9a, 0x35, 0x4f, 0x80,
  0xa6, 0x11, 0x3c, 0xd2, 0x58, 0x77, 0x0e, 0x94,
}};

/// GUID протокола M7 для остальных модулей изделия.
inline constexpr JournalGuid kJournalProtocolGuid = {{
  0x4a, 0x91, 0x6d, 0x28, 0xb7, 0x5e, 0x43, 0xc1,
  0x8f, 0x20, 0xd6, 0x39, 0xea, 0x04, 0x7b, 0x55,
}};

/// Субъект доступа (роль), регистрируемый в слоте.
enum class JournalSubject : std::uint8_t {
  Unspecified = 0,
  User = 1,
  Administrator = 2,
  ReleaseSecret = 3,
  Service = 4,
};

/// EFI_TIME без зависимости от EDK II: та же раскладка 16 байт.
struct JournalTime {
  std::uint16_t year;
  std::uint8_t month;
  std::uint8_t day;
  std::uint8_t hour;
  std::uint8_t minute;
  std::uint8_t second;
  std::uint8_t pad1;
  std::uint32_t nanosecond;
  std::int16_t timeZone;
  std::uint8_t daylight;
  std::uint8_t pad2;
};

static_assert(sizeof(JournalTime) == 16, "JournalTime повторяет EFI_TIME");

constexpr bool JournalTimeIsValid(const JournalTime& time)
{
  return time.year >= 1900 && time.year <= 9999 && time.month >= 1 && time.month <= 12 &&
         time.day >= 1 && time.day <= 31 && time.hour <= 23 && time.minute <= 59 &&
         time.second <= 59 && time.nanosecond < 1000000000u;
}

/// Поля записи по таблицам 2, 4, 20, 102, 110 ГОСТ Р 59548-2022.
} // namespace hb

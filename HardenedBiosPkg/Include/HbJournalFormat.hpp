/** @file
  Формат защищённого журнала M7: слот, кольцо NVRAM и снимок TPM.

  Один формат компилируется и в прошивку, и в host-тесты, и в hb-journal:
  второй копии разметки нет. Все числа little-endian.

  Слот (256 байт):

    0   magic u32 "HBJS"          32  prevHead[32]
    4   version u16 = 1           64  eventCode u16
    6   headerSize u16 = 88       66  subject u8
    8   epoch[16]                67  flags u8 (бит 0: время недостоверно)
    24  seq u64                  68  EFI_TIME (16 байт)
                                 84  payloadSize u16
                                 86  reserved u16 = 0
                                 88  payload[168]

  Цепочка: head(k) = SHA-256(prevHead ‖ seq(k) ‖ slot(k)). prevHead хранится
  в слоте, поэтому окно проверяется от WB до головы из TPM без отдельной
  базы: произвольная правка любого живого слота меняет итоговую голову.

  Кольцо в переменной NV+BS: заголовок 32 байта и 128 слотов. Заголовок
  описывает только раскладку, не состояние: состояние окна принадлежит
  снимку TPM, а не файлу переменных.

  Снимок TPM (324 байта, VaultId::JournalSnapshot):
  epoch[16] ‖ seq u64 ‖ wb u64 ‖ head[32] ‖ lastSlot[256] ‖ flags u32.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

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
/// Значение тега стабильно: оно входит в двоичный формат.
enum class JournalFieldTag : std::uint8_t {
  Result = 1,          // u8: 0 успех, 1 неуспех
  Stage = 2,           // u8: этап загрузки
  AdminRights = 3,     // u8: 0/1
  MediaType = 4,       // u8
  Algorithm = 5,       // u8: HashAlgorithm
  ObjectType = 6,      // u8
  Reaction = 7,        // u8
  ActionType = 8,      // u8
  ExpectedDigest = 9,  // байты дайджеста
  ActualDigest = 10,   // байты дайджеста
  ResourceName = 11,   // UTF-8 без NUL
  MediaId = 12,        // байты идентификатора носителя
  Component = 13,      // UTF-8 без NUL
  ProductNameVersion = 14, // UTF-8 без NUL
  Method = 15,         // UTF-8 без NUL
};

struct JournalEvent {
  std::uint16_t code = 0;
  JournalSubject subject = JournalSubject::Unspecified;
  JournalTime time = {};
  bool timeValid = true;
  std::uint8_t payload[kJournalPayloadMax] = {};
  std::uint16_t payloadSize = 0;
};

struct DecodedJournalSlot {
  std::uint8_t epoch[kJournalEpochSize] = {};
  std::uint64_t seq = 0;
  std::uint8_t prevHead[kJournalHeadSize] = {};
  std::uint16_t code = 0;
  JournalSubject subject = JournalSubject::Unspecified;
  bool timeValid = true;
  JournalTime time = {};
  std::uint16_t payloadSize = 0;
  std::uint8_t payload[kJournalPayloadMax] = {};
};

struct JournalSnapshot {
  std::uint8_t epoch[kJournalEpochSize] = {};
  std::uint64_t seq = 0;
  std::uint64_t wb = 0;
  std::uint8_t head[kJournalHeadSize] = {};
  std::uint8_t lastSlot[kJournalSlotSize] = {};
  std::uint32_t flags = kJournalSnapshotEmpty;

  bool IsEmpty() const { return (flags & kJournalSnapshotEmpty) != 0; }
};

/// Заполнить кольцо «стёртым» состоянием (все байты 0xFF) и корректным заголовком.
void InitializeJournalRing(std::uint8_t* ring);

/// Проверить заголовок кольца и отсутствие неизвестных полей.
HbResult<void> ValidateJournalRing(const std::uint8_t* ring);

/// Истина, если слот никогда не записывался (все байты 0xFF).
bool JournalSlotErased(const std::uint8_t* slot);

/// Собрать слот события. Ошибка при переполнении payload или неверных полях.
HbResult<void> EncodeJournalSlot(const JournalEvent& event, const std::uint8_t (&epoch)[kJournalEpochSize],
                                 std::uint64_t seq, const std::uint8_t (&prevHead)[kJournalHeadSize],
                                 std::uint8_t* slot);

/// Разобрать и структурно проверить слот.
HbResult<void> DecodeJournalSlot(const std::uint8_t* slot, DecodedJournalSlot& decoded);

/// head = SHA-256(prevHead ‖ seq ‖ slot).
HbResult<void> ComputeJournalHead(const std::uint8_t (&prevHead)[kJournalHeadSize], std::uint64_t seq,
                                  const std::uint8_t* slot,
                                  std::uint8_t (&head)[kJournalHeadSize]);

/// Снимок TPM <-> 324-байтовое представление.
void EncodeJournalSnapshot(const JournalSnapshot& snapshot, std::uint8_t* out);
HbResult<void> DecodeJournalSnapshot(const std::uint8_t* data, std::size_t size, JournalSnapshot& snapshot);

/// Добавить TLV-поле в payload события. Длина значения ограничена форматом.
HbResult<void> AddJournalField(JournalEvent& event, JournalFieldTag tag, const void* data, std::uint8_t size);

struct JournalFieldView {
  JournalFieldTag tag;
  const std::uint8_t* data;
  std::uint8_t size;
};

/// Итератор TLV: offset начинается с нуля; false — полей больше нет.
HbResult<bool> NextJournalField(const std::uint8_t* payload, std::uint16_t payloadSize,
                                std::uint16_t& offset, JournalFieldView& field);

} // namespace hb

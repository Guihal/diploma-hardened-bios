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

#include "HbJournalLayout.hpp"

namespace hb {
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

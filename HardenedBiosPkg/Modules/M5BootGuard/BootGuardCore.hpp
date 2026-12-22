/** @file
  Ядро M5 BootGuard: структура MBR/GPT, поиск ESP и разрешающий перечень ESP.

  Ядро не зависит от EDK II: работает по байтовым буферам и простым структурам,
  поэтому один и тот же исходник собирается в прошивку и в host-тесты.
  Контракт с прошивкой: docs/architecture.md (M5 BootGuard, «Конвейер шлюза
  загрузки»).

  Границы:
  - GPT разбирается целиком (заголовок, CRC, массив записей, границы в
    геометрии носителя); обе копии сверяются между собой;
  - ESP определяется по типу раздела EFI System Partition; перечень ESP
    сверяется с разрешающим списком манифеста (espEntries);
  - дайджесты MBR/GPT и содержимого файлов ESP считает адаптер (HbCryptoLib):
    ядро получает готовые байты и не владеет криптографией.

  Отказы: HB-BOOT-01 (нет носителя/ESP), HB-BOOT-03 (MBR/GPT не совпадают с
  выпуском или неоднозначны), HB-BOOT-04 (состав/атрибуты ESP), HB-BOOT-05
  (UKI отсутствует).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbManifestFormat.hpp"
#include "HbResult.hpp"

namespace hb::bootguard {

// --- GPT -------------------------------------------------------------------

inline constexpr std::uint32_t kGptRevision = 0x00010000;
inline constexpr std::size_t kGptHeaderMinSize = 92;
inline constexpr std::size_t kGptEntryMinSize = 128;
inline constexpr std::size_t kMaxGptEntries = 128;

/// Смещения полей заголовка GPT (UEFI 2.10, 5.3.3).
inline constexpr std::size_t kGptOffsetRevision = 8;
inline constexpr std::size_t kGptOffsetHeaderSize = 12;
inline constexpr std::size_t kGptOffsetHeaderCrc = 16;
inline constexpr std::size_t kGptOffsetReserved = 20;
inline constexpr std::size_t kGptOffsetMyLba = 24;
inline constexpr std::size_t kGptOffsetAlternateLba = 32;
inline constexpr std::size_t kGptOffsetFirstUsable = 40;
inline constexpr std::size_t kGptOffsetLastUsable = 48;
inline constexpr std::size_t kGptOffsetDiskGuid = 56;
inline constexpr std::size_t kGptOffsetEntriesLba = 72;
inline constexpr std::size_t kGptOffsetEntryCount = 80;
inline constexpr std::size_t kGptOffsetEntrySize = 84;
inline constexpr std::size_t kGptOffsetEntriesCrc = 88;

/// Копия таблицы: основная (LBA1) или резервная (последний LBA).
enum class GptCopy : std::uint8_t {
  Primary = 0,
  Backup = 1,
};

struct GptPartition {
  Guid type;
  Guid unique;
  std::uint64_t firstLba;
  std::uint64_t lastLba;
  std::uint64_t attributes;
};

struct GptView {
  Guid diskGuid;
  std::uint64_t myLba;
  std::uint64_t alternateLba;
  std::uint64_t firstUsableLba;
  std::uint64_t lastUsableLba;
  std::uint64_t entriesLba;
  std::uint32_t entryCount;
  std::uint32_t entrySize;
  std::uint32_t entriesCrc;
  GptPartition entries[kMaxGptEntries];
};

/// CRC32 (IEEE 802.3, полином 0xEDB88320) — формат GPT.
std::uint32_t Crc32(const void* data, std::size_t size);

/// Разбор одной копии: заголовок (sectorSize байт) и массив записей.
/// Проверяются сигнатура, ревизия, размер заголовка, зарезервированное поле,
/// CRC заголовка, MyLBA/AlternateLBA, геометрия массива записей, CRC массива.
/// expected LBA задаются копией: основная — My=1, Alt=diskLastLba.
HbResult<GptView> ParseGpt(const std::uint8_t* header, std::size_t sectorSize,
                          const std::uint8_t* entries, std::size_t entriesSize,
                          GptCopy copy, std::uint64_t diskLastLba);

/// Обе копии описывают один диск: зеркальные My/Alt, один DiskGUID, одинаковые
/// счётчики, CRC массива и записи. Отказ — HbError::BootRecordsMismatch.
HbError VerifyGptCopies(const GptView& primary, const GptView& backup);

/// Ровно один раздел типа EFI System Partition с корректными границами.
/// Возвращает его индекс. Нет раздела — BootDeviceUnavailable, больше одного —
/// BootRecordsMismatch (неоднозначность).
HbResult<std::size_t> FindEspPartition(const GptView& gpt);

/// Защитный MBR: сигнатура 0xAA55 и единственная запись типа 0xEE, начинающаяся
/// с LBA1 и покрывающая диск (0xFFFFFFFF для дисков больше 2 ТиБ).
HbError VerifyProtectiveMbr(const std::uint8_t* sector0, std::uint64_t diskLastLba);

// --- ESP -------------------------------------------------------------------

enum class EspItemKind : std::uint8_t {
  File = 1,
  Directory = 2,
};

/// Один фактически найденный элемент ESP (путь канонический, от корня).
struct EspItem {
  EspItemKind kind;
  std::uint64_t attributes;
  const char* path;
};

/// Канонический путь ESP: "/сегмент[/сегмент...]", без '\\', '//', '.', '..'
/// и хвостового '/'. Короче kMaxManifestPath байт.
bool IsCanonicalEspPath(const char* path);

/// Равенство путей без учёта регистра (FAT не различает регистр).
bool EspPathEquals(const char* left, const char* right);

/// Сверка фактического ESP с разрешающим перечнем манифеста.
/// Каждый ожидаемый элемент встречается ровно один раз, каждый фактический
/// есть в перечне, тип и атрибуты совпадают. Отказы: HbError::BootEspMismatch,
/// а для отсутствующего UKI — HbError::BootUkiMissing (порядок: лишний или
/// несовпавший элемент -> 04, затем отсутствие UKI -> 05, затем отсутствие
/// прочих -> 04).
HbError MatchEspEntries(const EspEntry* expected, std::size_t expectedCount,
                        const EspItem* actual, std::size_t actualCount,
                        const char* ukiPath);

/// Совпадение тройки дайджестов (Стрибог-256, SHA-256, SHA-512).
bool DigestMatches(const DigestTriple& expected, const DigestTriple& actual);

// --- Закрытие доверия перед запуском UKI ------------------------------------

/// Итог политики «Export -> Lock» (docs/architecture.md #boot, #journal):
/// - отказ основной записи (и экспорт, и проверка журнала неудачны) запрещает
///   запуск, и это решение важнее неудачи Lock;
/// - отказ Lock запрещает запуск;
/// - сбой только справочной копии при исправном журнале - предупреждение.
enum class SealDecision : std::uint8_t {
  Proceed = 0,         ///< обе операции успешны
  WarnExportFailed,    ///< журнал исправен, справочная копия не записана
  HaltJournalCorrupt,  ///< основная запись не подтверждена
  HaltTpmUnavailable,  ///< не удалось закрыть доступ к TPM
};

/// Чистая политика закрытия доверия. Порядок проверок сохранён:
/// при неподтверждённом журнале решение не зависит от Lock.
SealDecision DecideSeal(bool exportSucceeded, bool journalVerified, bool lockSucceeded);

} // namespace hb::bootguard

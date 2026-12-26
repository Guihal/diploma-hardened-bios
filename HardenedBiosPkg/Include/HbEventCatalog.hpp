/** @file
  Статический каталог событий безопасности.

  Слот журнала хранит только числовой код события (2 байта). Наименование, тип по
  ГОСТ Р 59548-2022 (таблицы 4, 20, 102, 110) и уровень важности восстанавливаются
  по коду из этого каталога, поэтому каталог должен быть одинаковым у прошивки,
  host-тестов и утилиты hb-journal (один исходный файл, две сборки).

  Коды стабильны: значение кода входит в идентификатор события журнала
  (эпоха + seq + код), менять его нельзя. Новый код добавляется только в конец
  таблицы и только через владельца формата (U2).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbErrors.hpp"
#include "HbResult.hpp"

namespace hb {

/// Таблица ГОСТ Р 59548-2022, к которой относится событие.
enum class GostEventTable : std::uint8_t {
  Authentication = 4,
  TrustedBoot = 20,
  IntegrityControl = 102,
  SecurityManagement = 110,
};

/// Семь уровней важности из ряда ГОСТ Р 59548-2022 (аварийный ... отладочный).
enum class EventSeverity : std::uint8_t {
  Emergency = 0,
  Fatal = 1,
  Critical = 2,
  High = 3,
  Medium = 4,
  Low = 5,
  Debug = 6,
};

/// Коды событий изделия. Значение перечисления равно значению в слоте журнала.
enum class HbEventCode : std::uint16_t {
  // Идентификация и аутентификация (таблица 4).
  AuthLoginSuccess = 0x0101,
  AuthLoginFailure = 0x0102,
  AuthUserBlocked = 0x0103,
  AuthUserUnblocked = 0x0104,
  AuthPasswordChanged = 0x0105,
  AuthReleaseSecretSuccess = 0x0106,
  AuthReleaseSecretFailure = 0x0107,
  AuthAdminSessionEnded = 0x0108,
  AuthLoginStarted = 0x0109,

  // Доверенная загрузка (таблица 20).
  BootStageSecOk = 0x0201,
  BootStagePeiOk = 0x0202,
  BootStageDxeOk = 0x0203,
  BootStageBdsOk = 0x0204,
  BootUkiAllowed = 0x0205,
  BootUkiDenied = 0x0206,
  BootImageStartFailed = 0x0207,
  BootKeyEnrolled = 0x0208,
  BootSetupModeRollback = 0x0209,

  // Контроль целостности (таблица 102).
  IntegrityFirmwareMismatch = 0x0301,
  IntegrityDxeMismatch = 0x0302,
  IntegrityNvramMismatch = 0x0303,
  IntegrityEspMismatch = 0x0304,
  IntegrityGptMismatch = 0x0305,
  IntegrityUkiMismatch = 0x0306,
  IntegrityJournalMismatch = 0x0307,

  // Управление функциями безопасности (таблица 110).
  SecuritySecretsProvisioned = 0x0401,
  SecurityCountersReset = 0x0402,
  SecurityProductReset = 0x0403,
  SecurityKeyEnrollStarted = 0x0404,
  SecurityKeyEnrollCompleted = 0x0405,
  SecurityKeyEnrollFailed = 0x0406,
  SecurityJournalEpochStarted = 0x0407,

  // TPM и измеряемая загрузка.
  TpmUnavailable = 0x0501,
  TpmAnchorMismatch = 0x0502,
  TpmBankMismatch = 0x0503,
  TpmEventLogIncomplete = 0x0504,

  // Аппаратура.
  HardwareDeviceChanged = 0x0601,
  HardwareDiskChanged = 0x0602,

  // Журнал.
  JournalRecovered = 0x0701,
  JournalCorrupt = 0x0702,

  // 0105 оставлен для чтения старых записей без целевой роли.
  AuthUserPasswordChanged = 0x010A,
  AuthAdminPasswordChanged = 0x010B,
  AuthUserPasswordRejected = 0x010C,
  AuthAdminPasswordRejected = 0x010D,
};

struct EventInfo {
  HbEventCode code;
  const char* name;      // наименование на русском языке
  GostEventTable table;  // таблица ГОСТ Р 59548-2022
  EventSeverity severity;
};

/// Вся таблица каталога; count получает число записей.
const EventInfo* EventCatalog(std::size_t& count);

/// Поиск по числовому коду из слота журнала. Неизвестный код -> EventUnknown.
HbResult<EventInfo> LookupEvent(std::uint16_t code);

const char* SeverityName(EventSeverity severity);
const char* GostTableName(GostEventTable table);

} // namespace hb

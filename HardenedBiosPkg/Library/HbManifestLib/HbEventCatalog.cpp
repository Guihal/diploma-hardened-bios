/** @file
  Статический каталог событий: код -> наименование, таблица ГОСТ, важность.
  Порядок записей соответствует порядку кодов; коды не переиспользуются.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "HbEventCatalog.hpp"

namespace hb {
namespace {

constexpr EventInfo kCatalog[] = {
  // Идентификация и аутентификация (таблица 4).
  { HbEventCode::AuthLoginSuccess, "Успешная попытка входа", GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthLoginFailure, "Неуспешная попытка входа", GostEventTable::Authentication, EventSeverity::High },
  { HbEventCode::AuthUserBlocked, "Блокировка пользователя", GostEventTable::Authentication, EventSeverity::High },
  { HbEventCode::AuthUserUnblocked, "Разблокировка пользователя", GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthPasswordChanged, "Смена пароля (роль не указана)", GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthReleaseSecretSuccess, "Операция по секрету выпуска", GostEventTable::Authentication, EventSeverity::Medium },
  { HbEventCode::AuthReleaseSecretFailure, "Неуспешная операция по секрету выпуска", GostEventTable::Authentication, EventSeverity::High },
  { HbEventCode::AuthAdminSessionEnded, "Завершение сеанса администратора", GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthLoginStarted, "Начало попытки входа", GostEventTable::Authentication, EventSeverity::Low },

  // Доверенная загрузка (таблица 20).
  { HbEventCode::BootStageSecOk, "Пройден этап SEC", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootStagePeiOk, "Пройден этап PEI", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootStageDxeOk, "Пройден этап DXE", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootStageBdsOk, "Пройден этап BDS", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootUkiAllowed, "Запуск UKI разрешён", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootUkiDenied, "Запуск UKI запрещён", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::BootImageStartFailed, "Передача управления образу не удалась", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::BootKeyEnrolled, "Ключи Secure Boot зачислены", GostEventTable::TrustedBoot, EventSeverity::Low },
  { HbEventCode::BootSetupModeRollback, "Повторное появление SetupMode после зачисления", GostEventTable::TrustedBoot, EventSeverity::Critical },

  // Контроль целостности (таблица 102).
  { HbEventCode::IntegrityFirmwareMismatch, "Несовпадение дайджеста микропрограммы", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityDxeMismatch, "Несовпадение DXE FV", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityNvramMismatch, "Несовпадение политики NVRAM", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityEspMismatch, "Несовпадение ESP", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityGptMismatch, "Несовпадение MBR/GPT", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityUkiMismatch, "Несовпадение UKI", GostEventTable::IntegrityControl, EventSeverity::Critical },
  { HbEventCode::IntegrityJournalMismatch, "Несовпадение журнала с TPM", GostEventTable::IntegrityControl, EventSeverity::Critical },

  // Управление функциями безопасности (таблица 110).
  { HbEventCode::SecuritySecretsProvisioned, "Заданы секреты ролей", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityCountersReset, "Сброшены счётчики", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityProductReset, "Выполнен сброс изделия", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityKeyEnrollStarted, "Начато зачисление ключей", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityKeyEnrollCompleted, "Зачисление ключей завершено", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityKeyEnrollFailed, "Ошибка зачисления ключей", GostEventTable::SecurityManagement, EventSeverity::Medium },
  { HbEventCode::SecurityJournalEpochStarted, "Разрыв истории журнала, начата новая эпоха", GostEventTable::SecurityManagement, EventSeverity::Medium },

  // TPM и измеряемая загрузка.
  { HbEventCode::TpmUnavailable, "TPM недоступен", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::TpmAnchorMismatch, "Якорь журнала не совпадает с TPM", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::TpmBankMismatch, "Банк PCR не SHA-256", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::TpmEventLogIncomplete, "Журнал измерений неполон", GostEventTable::TrustedBoot, EventSeverity::Critical },

  // Аппаратура.
  { HbEventCode::HardwareDeviceChanged, "Изменился состав PCI/PCIe", GostEventTable::TrustedBoot, EventSeverity::Critical },
  { HbEventCode::HardwareDiskChanged, "Изменился идентификатор накопителя", GostEventTable::TrustedBoot, EventSeverity::Critical },

  // Журнал.
  { HbEventCode::JournalRecovered, "Журнал восстановлен из TPM", GostEventTable::IntegrityControl, EventSeverity::Medium },
  { HbEventCode::JournalCorrupt, "Обнаружена порча журнала", GostEventTable::IntegrityControl, EventSeverity::Critical },

  { HbEventCode::AuthUserPasswordChanged, "Смена пароля пользователя",
    GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthAdminPasswordChanged, "Смена пароля администратора",
    GostEventTable::Authentication, EventSeverity::Low },
  { HbEventCode::AuthUserPasswordRejected, "Отказ в смене пароля пользователя",
    GostEventTable::Authentication, EventSeverity::High },
  { HbEventCode::AuthAdminPasswordRejected, "Отказ в смене пароля администратора",
    GostEventTable::Authentication, EventSeverity::High },
};

constexpr std::size_t kCatalogCount = sizeof(kCatalog) / sizeof(kCatalog[0]);

constexpr bool IsKnownTable(GostEventTable table)
{
  switch (table) {
    case GostEventTable::Authentication:
    case GostEventTable::TrustedBoot:
    case GostEventTable::IntegrityControl:
    case GostEventTable::SecurityManagement:
      return true;
  }
  return false;
}

constexpr bool IsKnownSeverity(EventSeverity severity)
{
  return static_cast<std::uint8_t>(severity) <= static_cast<std::uint8_t>(EventSeverity::Debug);
}

// Проверка инвариантов таблицы на этапе компиляции.
consteval bool CatalogIsValid()
{
  for (std::size_t i = 0; i < kCatalogCount; ++i) {
    if (kCatalog[i].name == nullptr || kCatalog[i].name[0] == '\0') {
      return false;
    }
    if (!IsKnownTable(kCatalog[i].table) || !IsKnownSeverity(kCatalog[i].severity)) {
      return false;
    }
    for (std::size_t j = i + 1; j < kCatalogCount; ++j) {
      if (kCatalog[i].code == kCatalog[j].code) {
        return false;
      }
    }
  }
  return true;
}

static_assert(CatalogIsValid(), "каталог событий содержит повтор, пустое имя или неизвестный тип");

} // namespace

const EventInfo* EventCatalog(std::size_t& count)
{
  count = kCatalogCount;
  return kCatalog;
}

HbResult<EventInfo> LookupEvent(std::uint16_t code)
{
  for (const EventInfo& info : kCatalog) {
    if (static_cast<std::uint16_t>(info.code) == code) {
      return HbResult<EventInfo>::Ok(info);
    }
  }
  return HbResult<EventInfo>::Fail(HbError::EventUnknown);
}

const char* SeverityName(EventSeverity severity)
{
  switch (severity) {
    case EventSeverity::Emergency: return "аварийный";
    case EventSeverity::Fatal: return "фатальный";
    case EventSeverity::Critical: return "критический";
    case EventSeverity::High: return "высокий";
    case EventSeverity::Medium: return "средний";
    case EventSeverity::Low: return "низкий";
    case EventSeverity::Debug: return "отладочный";
  }
  return "неизвестный";
}

const char* GostTableName(GostEventTable table)
{
  switch (table) {
    case GostEventTable::Authentication: return "идентификация и аутентификация (таблица 4)";
    case GostEventTable::TrustedBoot: return "доверенная загрузка (таблица 20)";
    case GostEventTable::IntegrityControl: return "контроль целостности (таблица 102)";
    case GostEventTable::SecurityManagement: return "управление функциями безопасности (таблица 110)";
  }
  return "неизвестная таблица";
}

} // namespace hb

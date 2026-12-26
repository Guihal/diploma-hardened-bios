/** @file
  Таблица кодов отказа изделия. Единственный источник строковых кодов и текстов.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HbErrors.hpp"
#include "HbErrorText.h"

namespace hb {
namespace {

struct ErrorRecord {
  HbError error;
  const char* code;
  const char* text;
};

constexpr ErrorRecord kErrors[] = {
  { HbError::None, "OK", "Успех" },

  { HbError::SecDigestMismatch, "HB-SEC-01", "Несовпадение дайджеста сжатого тома FVMAIN_COMPACT или неверный манифест" },
  { HbError::SecManifestInvalid, "HB-SEC-02", "Манифест не найден или повреждён" },
  { HbError::SecS3Resume, "HB-SEC-03", "Выход из S3 запрещён" },
  { HbError::DxeFvStructure, "HB-DXE-01", "Состав или структура DXE FV не совпадают с выпуском" },
  { HbError::DxeFileModified, "HB-DXE-02", "Тело файла DXE FV изменено в памяти" },

  { HbError::NvramKeysMismatch, "HB-NVR-01", "PK/KEK/db/dbt не совпадают с выпуском" },
  { HbError::NvramDbxMismatch, "HB-NVR-02", "dbx не совпадает с набором отзывов выпуска" },
  { HbError::NvramCustomMode, "HB-NVR-03", "CustomMode=1" },
  { HbError::NvramSetupModeRollback, "HB-NVR-04", "SetupMode=1 при заданных верификаторах (откат NVRAM)" },
  { HbError::NvramSecureBootDisabled, "HB-NVR-05", "SecureBoot=0 или неизвестное состояние политики" },

  { HbError::AuthInvalidSecret, "HB-AUTH-01", "Пароль неверен" },
  { HbError::AuthNotProvisioned, "HB-AUTH-02", "Верификатор роли не задан" },
  { HbError::AuthStorageCorrupt, "HB-AUTH-03", "Верификатор не читается или не разобран" },
  { HbError::AuthUserLockedOut, "HB-AUTH-04", "Пользователь заблокирован" },

  { HbError::BootDeviceUnavailable, "HB-BOOT-01", "Загрузочное устройство или ESP недоступны" },
  { HbError::BootUkiDigestMismatch, "HB-BOOT-02", "Проверка загрузочного образа UKI не пройдена" },
  { HbError::BootRecordsMismatch, "HB-BOOT-03", "MBR/GPT не совпадают с выпуском" },
  { HbError::BootEspMismatch, "HB-BOOT-04", "Состав, атрибуты или содержимое ESP не совпадают с разрешающим перечнем" },
  { HbError::BootUkiMissing, "HB-BOOT-05", "UKI отсутствует или управление вернулось после StartImage" },

  { HbError::JournalCorrupt, "HB-JRN-01", "Порча записи журнала" },

  { HbError::TpmUnavailable, "HB-TPM-01", "TPM отсутствует или не отвечает" },
  { HbError::TpmAnchorMismatch, "HB-TPM-02", "Несовпадение якоря журнала или счётчика с TPM" },
  { HbError::TpmBankMismatch, "HB-TPM-03", "Активный банк PCR не единственный SHA-256" },
  { HbError::TpmEventLogIncomplete, "HB-TPM-04", "Журнал измерений неполон или переполнен" },

  { HbError::HardwareDeviceMismatch, "HB-HW-01", "Состав PCI/PCIe не совпадает с выпуском" },
  { HbError::HardwareDiskMismatch, "HB-HW-02", "Идентификатор накопителя не совпадает с выпуском" },

  { HbError::SecureBootEnrollConflict, "HB-SB-01", "Конфликт при зачислении ключей Secure Boot" },

  { HbError::ManifestBadMagic, "MANIFEST-BAD-MAGIC", "Неверная сигнатура манифеста" },
  { HbError::ManifestUnsupportedVersion, "MANIFEST-VERSION", "Неподдерживаемая версия ABI манифеста" },
  { HbError::ManifestTruncated, "MANIFEST-TRUNCATED", "Манифест короче заголовка или образа" },
  { HbError::ManifestSizeMismatch, "MANIFEST-SIZE", "Длина в заголовке не совпадает с фактической" },
  { HbError::ManifestCountOutOfRange, "MANIFEST-COUNT", "Счётчик записей вне допустимого диапазона" },
  { HbError::ManifestRangeOverflow, "MANIFEST-RANGE", "Переполнение смещения и длины диапазона" },
  { HbError::ManifestRangeOrder, "MANIFEST-RANGE-ORDER", "Диапазоны не упорядочены или пересекаются" },
  { HbError::ManifestInvalidPath, "MANIFEST-PATH", "Неканонический или незавершённый путь" },
  { HbError::ManifestDuplicateEntry, "MANIFEST-DUPLICATE", "Повторяющаяся запись списка" },
  { HbError::ManifestUkiMissing, "MANIFEST-UKI", "UKI не входит в разрешающий перечень ESP" },
  { HbError::ManifestKeyTooLarge, "MANIFEST-KEY", "Значение ключа превышает вместимость записи" },
  { HbError::ManifestKeyEmpty, "MANIFEST-KEY-EMPTY", "Обязательный ключ Secure Boot пуст" },
  { HbError::ManifestPolicyInvalid, "MANIFEST-POLICY", "Константы политики противоречивы" },
  { HbError::ManifestReservedNotZero, "MANIFEST-RESERVED", "Зарезервированное поле или хвост не нулевые" },
  { HbError::ManifestInvalidAttribute, "MANIFEST-ATTRIBUTE", "Атрибуты записи ESP противоречат её типу" },
  { HbError::ManifestInvalidText, "MANIFEST-TEXT", "Строка заголовка пуста или не завершена" },
  { HbError::ManifestIncomplete, "MANIFEST-INCOMPLETE", "Дайджесты UKI или диска не заданы (не выпуск; нужен --allow-incomplete)" },
  { HbError::EventUnknown, "EVENT-UNKNOWN", "Код события отсутствует в каталоге" },
  { HbError::BufferTooSmall, "BUFFER-TOO-SMALL", "Буфер получателя меньше образа" },
  { HbError::InvalidArgument, "INVALID-ARGUMENT", "Неверный аргумент вызова" },
};

constexpr std::size_t kErrorCount = sizeof(kErrors) / sizeof(kErrors[0]);

bool SameText(const char* left, const char* right)
{
  while ((*left != '\0') && (*left == *right)) {
    ++left;
    ++right;
  }
  return *left == *right;
}

//
// Буфер текста для неизвестного кода. Прошивка останавливается до вывода,
// поэтому повторный вход сюда невозможен; буфер нужен лишь чтобы вернуть
// нейтральную строку вместе с исходным кодом без динамической памяти.
//
char gUnknownText[128];

} // namespace

const char* HbErrorCode(HbError error)
{
  for (const ErrorRecord& record : kErrors) {
    if (record.error == error) {
      return record.code;
    }
  }
  return "UNKNOWN-ERROR";
}

const char* HbErrorText(HbError error)
{
  for (const ErrorRecord& record : kErrors) {
    if (record.error == error) {
      return record.text;
    }
  }
  return "Неизвестный код отказа";
}

bool IsProductError(HbError error)
{
  return error != HbError::None
      && static_cast<std::uint16_t>(error) <= static_cast<std::uint16_t>(HbError::SecureBootEnrollConflict);
}

} // namespace hb

extern "C" const char *HbErrorTextByCode(const char *code)
{
  if (code != nullptr) {
    for (const hb::ErrorRecord& record : hb::kErrors) {
      if (hb::SameText(record.code, code)) {
        return record.text;
      }
    }
  }

  const char* prefix = "Неизвестный код отказа: ";
  std::size_t out = 0;
  while ((*prefix != '\0') && (out + 1 < sizeof(hb::gUnknownText))) {
    hb::gUnknownText[out++] = *prefix++;
  }
  if (code != nullptr) {
    while ((*code != '\0') && (out + 1 < sizeof(hb::gUnknownText))) {
      hb::gUnknownText[out++] = *code++;
    }
  }
  hb::gUnknownText[out] = '\0';
  return hb::gUnknownText;
}

// HB-BOOT-02 объединяет отказы Security2 и M6. Уточняем только известный
// результат проверки, не приписывая подписи успех (.ledger/firmware.md).
extern "C" const char* HbHaltText(const char* code, const char* reason)
{
  if (code && reason && hb::SameText(code, "HB-BOOT-02")) {
    if (hb::SameText(reason, "uki-signature")) {
      return "Secure Boot не подтвердил подпись UKI";
    }
    if (hb::SameText(reason, "uki-digest")) {
      return "Дайджест UKI не совпадает с манифестом";
    }
    if (hb::SameText(reason, "uki-unverified")) {
      return "Нет подтверждения проверки UKI модулем M6";
    }
  }
  return HbErrorTextByCode(code);
}

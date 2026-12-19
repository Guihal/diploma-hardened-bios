/** @file
  Контракт M1 PlatformSec: проверка сжатого тома FVMAIN_COMPACT в SEC.

  M1 исполняется до появления служб PEI/DXE, поэтому располагает только
  памятью и диагностическим портом. Точка встраивания — `OvmfPkg/Sec/SecMain.c`
  (`FindPeiCoreImageBase` и `DecompressMemFvs`); см.
  docs/architecture.md#modules и #integrity.

  Форма отказа (docs/architecture.md#states):
  - POST-код 0x80 на порт 0x80;
  - строка `HB-HALT` на debugcon только в диагностической сборке;
  - останов процессора без журнала, PCR и экрана.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <Uefi.h>

//
// POST-код раннего отказа SEC (раздел «Режимы и отказы»).
//
#define HB_SEC_POST_CODE  0x80

//
// Результат проверки. Числовые значения стабильны только в пределах ABI.
// HbSecResultOk = успех (BOOLEAN TRUE); остальные значения = отказ
// (BOOLEAN FALSE) с кодом HB-SEC-01/02/03, который требуется различать
// проверками T-INT-1, T-INT-5 и T-INT-6.
//
typedef enum {
  HbSecResultOk = 0,
  HbSecResultDigestMismatch,   // HB-SEC-01
  HbSecResultManifestInvalid, // HB-SEC-02
  HbSecResultS3Resume         // HB-SEC-03
} HB_SEC_RESULT;

#ifdef __cplusplus
extern "C" {
#endif

/**
  Разрешён ли текущий путь загрузки в SEC.

  Выход из S3 запрещён всегда, независимо от SMM: проверка стоит до выбора
  ветви и до доступа к GetS3ResumePeiFv. Диагностическая сборка может
  смоделировать S3 инъекцией `sec-s3`.

  @param[in] S3Resume  Значение CMOS-проверки IsS3Resume().

  @retval TRUE   Обычный запуск, продолжение разрешено.
  @retval FALSE  S3: загрузка должна быть остановлена.
**/
BOOLEAN
HbSecS3Allowed (
  IN BOOLEAN  S3Resume
  );

/**
  Проверить GUIDED-секцию единственного FV_IMAGE-файла FVMAIN_COMPACT.

  Структурный контракт (docs/architecture.md#modules, M1):
  - FVMAIN_COMPACT содержит ровно один FFS-файл типа FV_IMAGE с именем
    `9E21FD93-9C72-4C15-8C4B-E77F1DB2D792`; в нём ровно одна GUIDED-секция с
    SectionDefinitionGuid `EE4E5898-3914-4259-9D6E-DC7BD79403CF`;
  - проверяются типы, границы, DataOffset и вложенность без переполнения;
  - дайджест считается от первого байта заголовка секции на длину
    SECTION_SIZE либо SECTION2_SIZE (для расширенного формата) без внешнего
    выравнивания.

  Манифест выпуска лежит в SEC FV в FFS-файле типа FREEFORM: либо его данные
  целиком являются образом `hb::Manifest`, либо в RAW-секции этого файла.
  Образ должен быть ровно `sizeof (hb::Manifest)` байт и пройти полную
  семантическую проверку. Манифест встраивает инструментарий выпуска.

  @param[in] SecFv       База SEC FV (до FindMainFv).
  @param[in] SecFvSize   Размер SEC FV.
  @param[in] FvMain      База FVMAIN_COMPACT (после FindMainFv).
  @param[in] FvMainSize  Размер FVMAIN_COMPACT.

  @retval HbSecResultOk               Дайджесты совпали.
  @retval HbSecResultDigestMismatch   Структура или дайджест неверны (HB-SEC-01).
  @retval HbSecResultManifestInvalid  Манифест не найден или повреждён (HB-SEC-02).
**/
HB_SEC_RESULT
HbSecVerifyFvMainCompact (
  IN CONST VOID  *SecFv,
  IN UINTN       SecFvSize,
  IN CONST VOID  *FvMain,
  IN UINTN       FvMainSize
  );

/**
  Остановить процессор с POST-кодом и строкой debugcon.

  Никогда не возвращает управление. Строка печатается только в
  диагностической сборке; рабочий выпуск содержит лишь POST-код и цикл.

  @param[in] PostCode  Байт POST-кода.
  @param[in] Result    Причина отказа (HB_SEC_RESULT).
**/
VOID
HbSecHalt (
  IN UINT8          PostCode,
  IN HB_SEC_RESULT  Result
  );

#ifdef __cplusplus
}
#endif

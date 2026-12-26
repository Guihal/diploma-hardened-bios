/** @file
  C-контракт единой таблицы кодов отказа изделия.

  Таблица живёт в HbErrors.cpp (HbManifestLib); этот заголовок даёт доступ к
  ней из C-кода прошивки (HbTcgHaltLib), не вводя второй копии текстов.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
  Человеческий текст причины по строковому коду отказа.

  @param[in] code  Стабильный код ("HB-TPM-04", "MANIFEST-BAD-MAGIC"); может
                   быть NULL.

  @return Текст причины из единой таблицы. Для неизвестного кода — нейтральный
          текст с самим кодом. Указатель действителен до следующего вызова с
          неизвестным кодом.
**/
const char *
HbErrorTextByCode (
  const char  *code
  );

// Уточнение для остановов с общим кодом и разными причинами.
const char *HbHaltText (const char *code, const char *reason);

#ifdef __cplusplus
}
#endif

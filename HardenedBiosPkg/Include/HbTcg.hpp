/** @file
  Контракт TCG2-измерений изделия: ранний останов и диагностические инъекции.

  Все отказы измеряемой загрузки завершаются остановом: POST-код на порт 0x80,
  строка `HB-HALT` на debugcon и бесконечный цикл процессора. Возврат к
  диспетчеру после отказа запрещён (docs/architecture.md#measured).

  Инъекции существуют только в диагностической сборке (`HB_DIAG_BUILD`) и
  управляются через QEMU fw_cfg `opt/hb/tcg-fault`; рабочий выпуск их не содержит.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <Base.h>

#ifdef __cplusplus
extern "C" {
#endif

//
// POST-коды раннего отказа TCG2 на стандартном порту 0x80.
// 0x80 занят отказом SEC (M1), поэтому TPM-отказы имеют свои значения.
//
#define HB_POST_TPM_UNAVAILABLE    0x81
#define HB_POST_TPM_BANK_MISMATCH  0x83
#define HB_POST_TPM_EVENTLOG       0x84

//
// Имена инъекций диагностической сборки.
//
#define HB_TCG_FAULT_HOB_OOM          "tcg-hob-oom"
#define HB_TCG_FAULT_DXE_HOB_IMPORT   "tcg-dxe-hob-import"
#define HB_TCG_FAULT_EVENTLOG_FULL    "tcg-eventlog-full"
#define HB_TCG_FAULT_FINAL_EVENTS     "tcg-final-events"
#define HB_TCG_FAULT_EXIT_MEASURE     "tcg-exit-measure"

/**
  Остановить процессор с POST-кодом и строкой на debugcon.

  Никогда не возвращает управление.

  @param[in] PostCode  Байт POST-кода для порта 0x80.
  @param[in] Code      Продуктовый код отказа ("HB-TPM-03").
  @param[in] Reason    Краткая причина для debugcon.
**/
VOID
HbTcgHalt (
  IN UINT8        PostCode,
  IN CONST CHAR8  *Code,
  IN CONST CHAR8  *Reason
  );

/**
  Активна ли диагностическая инъекция с данным именем.

  В рабочем выпуске всегда FALSE: код чтения fw_cfg отсутствует.

  @param[in] FaultName  Имя инъекции (`HB_TCG_FAULT_*`).

  @retval TRUE   Инъекция запрошена стендом.
  @retval FALSE  Инъекции нет или сборка рабочая.
**/
BOOLEAN
HbTcgFaultActive (
  IN CONST CHAR8  *FaultName
  );

#ifdef __cplusplus
}
#endif

/** @file
  Единая точка останова TCG2-измерений и чтения диагностических инъекций.

  Владелец правила «отказ измерений = останов» для Tcg2Pei и Tcg2Dxe:
  POST-код, строка debugcon и бесконечный цикл в одном месте, без копий
  в патчах. Чтение инъекций компилируется только при HB_DIAG_BUILD.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>

#include <HbTcg.hpp>
#include <HbErrorText.h>

#ifdef HB_DIAG_BUILD
#include <Library/QemuFwCfgLib.h>

STATIC BOOLEAN  mFaultLoaded = FALSE;
STATIC CHAR8    mFault[32];
#endif

VOID
HbTcgHalt (
  IN UINT8        PostCode,
  IN CONST CHAR8  *Code,
  IN CONST CHAR8  *Reason
  )
{
  //
  // POST-код наблюдаем стандартным портом 0x80; строку — debugcon.
  // Повторное расширение PCR после этой точки запрещено.
  //
  IoWrite8 (0x80, PostCode);
  //
  // Человеческий текст отдельной строкой перед маркером останова: грамматика
  // HB-HALT (post, code, reason) остаётся неизменной для существующих разборщиков.
  //
  DEBUG ((DEBUG_ERROR, "HB-REASON code=%a text=%a\n", Code, HbErrorTextByCode (Code)));
  DEBUG ((DEBUG_ERROR, "HB-HALT post=0x%02x code=%a reason=%a\n", PostCode, Code, Reason));
  CpuDeadLoop ();
}

BOOLEAN
HbTcgFaultActive (
  IN CONST CHAR8  *FaultName
  )
{
#ifdef HB_DIAG_BUILD
  FIRMWARE_CONFIG_ITEM  Item;
  UINTN                 Size;

  if (!mFaultLoaded) {
    mFaultLoaded = TRUE;
    mFault[0]    = '\0';
    if (!EFI_ERROR (QemuFwCfgFindFile ("opt/hb/tcg-fault", &Item, &Size)) && (Size > 0)) {
      if (Size >= sizeof (mFault)) {
        Size = sizeof (mFault) - 1;
      }

      QemuFwCfgSelectItem (Item);
      QemuFwCfgReadBytes (Size, mFault);
      mFault[Size] = '\0';
      DEBUG ((DEBUG_INFO, "HbTcg: диагностическая инъекция %a\n", mFault));
    }
  }

  return (BOOLEAN)(AsciiStrCmp (mFault, FaultName) == 0);
#else
  (VOID)FaultName;
  return FALSE;
#endif
}

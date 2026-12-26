/** @file
  Единая точка останова TCG2-измерений и чтения диагностических инъекций.

  Владелец правила «отказ измерений = останов» для Tcg2Pei и Tcg2Dxe:
  POST-код, строка debugcon и бесконечный цикл в одном месте, без копий
  в патчах. Чтение инъекций компилируется только при HB_DIAG_BUILD или HB_FAULT_TEST.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>

#include <HbTcg.hpp>
#include <HbErrorText.h>

#ifdef HB_DXE_CONSOLE
#include <Library/UefiBootServicesTableLib.h>

// The console may be absent before BDS. Never reopen the TPM on this path.
STATIC VOID
ShowFailure (CONST CHAR8 *Code)
{
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out;
  CHAR16                          Label[32];
  UINTN                           Index;

  if ((gST == NULL) || (gST->ConOut == NULL) || (gST->BootServices == NULL)) {
    return;
  }
  Out = gST->ConOut;
  for (Index = 0; (Index + 1 < ARRAY_SIZE (Label)) && (Code[Index] != 0); ++Index) {
    Label[Index] = (CHAR16)Code[Index];
  }
  Label[Index] = 0;
  Out->SetAttribute (Out, EFI_WHITE | EFI_BACKGROUND_BLACK);
  Out->ClearScreen (Out);
  Out->OutputString (Out, L"\r\n  Hardened BIOS   /   Boot stopped\r\n\r\n  ");
  Out->OutputString (Out, Label);
  Out->OutputString (Out, L"\r\n\r\n  Power off and contact the administrator.\r\n");
  Out->OutputString (Out, L"  Check the signed release and security log before restarting.\r\n");
}
#endif

#if defined(HB_DIAG_BUILD) || defined(HB_FAULT_TEST)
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
  DEBUG ((DEBUG_ERROR, "HB-REASON code=%a text=%a\n", Code, HbHaltText (Code, Reason)));
  DEBUG ((DEBUG_ERROR, "HB-HALT post=0x%02x code=%a reason=%a\n", PostCode, Code, Reason));
#ifdef HB_DXE_CONSOLE
  ShowFailure (Code);
#endif
  CpuDeadLoop ();
}

BOOLEAN
HbTcgFaultActive (
  IN CONST CHAR8  *FaultName
  )
{
#if defined(HB_DIAG_BUILD) || defined(HB_FAULT_TEST)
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

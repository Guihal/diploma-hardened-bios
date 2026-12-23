/** @file
  M1 PlatformSec: адаптер SEC-хука к ядру HbSecCheckCore.

  Вызывает ядро и определяет форму отказа: POST-код 0x80, строка HB-HALT на
  debugcon и останов в обоих профилях (глава 2, §2.3.1).
  Смещения секций выводятся только для диагностики.

  Инъекции в SEC не нужны: стенд подаёт настоящие искажения (S3 через CMOS,
  подмена байтов в приватной копии прошивки), поэтому этот файл не читает
  fw_cfg и не содержит тестовых ветвей поведения.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

extern "C" {
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
}

#include <HbSec.hpp>
#include <HbErrorText.h>

#include "HbSecCheckCore.hpp"

extern "C" {

BOOLEAN
HbSecS3Allowed (
  IN BOOLEAN  S3Resume
  )
{
  return (BOOLEAN)!S3Resume;
}

HB_SEC_RESULT
HbSecVerifyFvMainCompact (
  IN CONST VOID  *SecFv,
  IN UINTN       SecFvSize,
  IN CONST VOID  *FvMain,
  IN UINTN       FvMainSize
  )
{
  hb::SecFvMainCheck  Input;

  Input.secFv      = static_cast<const std::uint8_t*>(SecFv);
  Input.secFvSize  = SecFvSize;
  Input.fvMain     = static_cast<const std::uint8_t*>(FvMain);
  Input.fvMainSize = FvMainSize;

  const hb::HbResult<hb::SecFvMainReport> checked = hb::VerifyFvMainCompact (Input);
  if (!checked) {
    return checked.Error () == hb::HbError::SecManifestInvalid
           ? HbSecResultManifestInvalid
           : HbSecResultDigestMismatch;
  }

#ifdef HB_DIAG_BUILD
  DEBUG ((
    DEBUG_INFO,
    "HB-SEC manifest_offset=0x%x manifest_size=0x%x section_offset=0x%x section_size=0x%x\n",
    (UINT32)checked.Value ().manifest.offset,
    (UINT32)checked.Value ().manifest.size,
    (UINT32)checked.Value ().section.offset,
    (UINT32)checked.Value ().section.size
    ));
#endif

  return HbSecResultOk;
}

VOID
HbSecHalt (
  IN UINT8          PostCode,
  IN HB_SEC_RESULT  Result
  )
{
  IoWrite8 (0x80, PostCode);

  CONST CHAR8  *Code   = "HB-SEC-01";
  CONST CHAR8  *Reason = "fvmain";

  switch (Result) {
    case HbSecResultManifestInvalid:
      Code   = "HB-SEC-02";
      Reason = "manifest";
      break;
    case HbSecResultS3Resume:
      Code   = "HB-SEC-03";
      Reason = "s3-resume";
      break;
    case HbSecResultDigestMismatch:
    default:
      break;
  }
  DEBUG ((DEBUG_ERROR, "HB-REASON code=%a text=%a\n", Code, HbErrorTextByCode (Code)));
  DEBUG ((DEBUG_ERROR, "HB-HALT post=0x%02x code=%a reason=%a\n", PostCode, Code, Reason));

  CpuDeadLoop ();
}

} // extern "C"

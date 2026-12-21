// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Guid/TcgEventHob.h>
#include <IndustryStandard/UefiTcgPlatform.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PrintLib.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/Tcg2Protocol.h>
}

namespace {

constexpr UINT32 kPcrCount = 24;
constexpr UINT32 kDigestSize = 32;
constexpr UINT32 kCheckedPcrs[] = { 0, 2, 4, 5, 7, 6};
constexpr UINT32 kMaxEvents = 4096;
constexpr UINT32 kMaxDigests = 16;
constexpr UINT32 kMaxEventSize = 0x100000;

UINT16
HashSize (
  UINT16  Algorithm
  )
{
  switch (Algorithm) {
    case TPM_ALG_SHA1: return 20;
    case TPM_ALG_SHA256: return 32;
    case TPM_ALG_SHA384: return 48;
    case TPM_ALG_SHA512: return 64;
    case TPM_ALG_SM3_256: return 32;
    default: return 0;
  }
}

VOID
ExtendSha256 (
  UINT8        *Pcr,
  CONST UINT8  *Digest
  )
{
  UINT8  Buffer[kDigestSize * 2];

  CopyMem (Buffer, Pcr, kDigestSize);
  CopyMem (Buffer + kDigestSize, Digest, kDigestSize);
  if (!Sha256HashAll (Buffer, sizeof (Buffer), Pcr)) {
    //
    // Криптографическая библиотека не отказала на входе фиксированного размера;
    // значение PCR не меняется, расхождение увидит сверка.
    //
    DEBUG ((DEBUG_ERROR, "HB-TCG: Sha256HashAll отказал\n"));
  }
}

VOID
HexString (
  CONST UINT8  *Data,
  UINTN        Size,
  CHAR8        *Text
  )
{
  UINTN  Index;

  for (Index = 0; Index < Size; Index++) {
    AsciiSPrint (Text + Index * 2, 3, "%02x", Data[Index]);
  }

  Text[Size * 2] = '\0';
}

} // namespace

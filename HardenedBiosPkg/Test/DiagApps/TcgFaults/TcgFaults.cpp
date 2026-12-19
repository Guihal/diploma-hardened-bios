/** @file
  TcgFaults: живая проверка TCG2-измерений изделия (U6, только диагностика).

  На ReadyToBoot, после поздних измерений Tcg2Dxe:
  - получает TCG2 Event Log через EFI_TCG2_PROTOCOL;
  - проверяет отсутствие усечения и наличие таблицы Final Events;
  - воспроизводит PCR 0/2/4/5/7 из событий журнала (банк SHA-256);
  - читает фактические PCR из TPM и печатает сравнение кадрами HB-PCRA.

  Кадры HB-EVT печатает сам доработанный Tcg2Dxe; стенд сверяет их с HB-PCRA.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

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

EFI_STATUS
ReplayEventLog (
  IN  UINT8  *Start,
  IN  UINT8  *LastEntry,
  OUT UINT8  Pcr[kPcrCount][kDigestSize],
  OUT UINTN  *EventCount
  )
{
  UINT8                  *Cursor;
  UINT8                  *DigestCursor;
  UINT32                 DigestCount;
  UINT16                 Algorithm;
  UINT16                 Size;
  UINT32                 EventSize;
  UINTN                  EntrySize;
  UINTN                  Index;
  TCG_PCR_EVENT2_HDR     *Header;
  UINT8                  *Sha256;

  for (Index = 0; Index < kPcrCount; Index++) {
    if (Index < 16) {
      ZeroMem (Pcr[Index], kDigestSize);
    } else {
      SetMem (Pcr[Index], kDigestSize, 0xFF);
    }
  }

  *EventCount = 0;
  Cursor      = Start;

  //
  // Первая запись журнала TCG2 по TCG PC Client PFP 9.2 — Spec ID event
  // в формате TCG_PCR_EVENT_HDR (не TCG_PCR_EVENT2): её разбираем отдельно.
  //
  if (Cursor <= LastEntry) {
    TCG_PCR_EVENT_HDR  *Legacy;
    UINTN              LegacySize;

    Legacy = (TCG_PCR_EVENT_HDR *)Cursor;
    if (Legacy->EventType != EV_NO_ACTION) {
      return EFI_VOLUME_CORRUPTED;
    }

    LegacySize = sizeof (TCG_PCR_EVENT_HDR) + Legacy->EventSize;
    if ((Cursor != LastEntry) && (LegacySize > (UINTN)(LastEntry - Cursor))) {
      return EFI_VOLUME_CORRUPTED;
    }

    Cursor += LegacySize;
  }

  while (Cursor <= LastEntry) {
    if ((Cursor != LastEntry) &&
        ((UINTN)(LastEntry - Cursor) <
         sizeof (Header->PCRIndex) + sizeof (Header->EventType) + sizeof (Header->Digests.count)))
    {
      return EFI_VOLUME_CORRUPTED;
    }

    Header = (TCG_PCR_EVENT2_HDR *)Cursor;
    if (Header->PCRIndex >= kPcrCount) {
      return EFI_VOLUME_CORRUPTED;
    }

    DigestCount  = Header->Digests.count;
    DigestCursor = (UINT8 *)&Header->Digests + sizeof (Header->Digests.count);
    if (DigestCount > kMaxDigests) {
      return EFI_VOLUME_CORRUPTED;
    }

    Sha256 = NULL;
    for (Index = 0; Index < DigestCount; Index++) {
      CopyMem (&Algorithm, DigestCursor, sizeof (Algorithm));
      DigestCursor += sizeof (Algorithm);
      Size          = HashSize (Algorithm);
      if (Size == 0) {
        return EFI_UNSUPPORTED;
      }

      if (Algorithm == TPM_ALG_SHA256) {
        Sha256 = DigestCursor;
      }

      DigestCursor += Size;
    }

    CopyMem (&EventSize, DigestCursor, sizeof (EventSize));
    DigestCursor += sizeof (EventSize);
    EntrySize     = (UINTN)(DigestCursor - Cursor) + EventSize;
    if (EventSize > kMaxEventSize) {
      return EFI_VOLUME_CORRUPTED;
    }

    if ((Cursor != LastEntry) && (EntrySize > (UINTN)(LastEntry - Cursor))) {
      return EFI_VOLUME_CORRUPTED;
    }

    if ((Header->EventType != EV_NO_ACTION) && (Sha256 != NULL)) {
      CHAR8  EvtHex[kDigestSize * 2 + 1];
      HexString (Sha256, kDigestSize, EvtHex);
      //
      // Сырое событие для независимого пересчёта стендом (HB-EVT -> PCR).
      //
      DEBUG ((DEBUG_INFO, "HB-EVT pcr=%u type=0x%x sha256=%a\n", Header->PCRIndex, Header->EventType, EvtHex));
      ExtendSha256 (Pcr[Header->PCRIndex], Sha256);
    }

    (*EventCount)++;
    if (*EventCount > kMaxEvents) {
      return EFI_VOLUME_CORRUPTED;
    }

    if (Cursor == LastEntry) {
      break;
    }

    Cursor += EntrySize;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
ReadSha256Pcr (
  IN  UINT32  Index,
  OUT UINT8   Digest[kDigestSize]
  )
{
  EFI_STATUS          Status;
  TPML_PCR_SELECTION  SelectionIn;
  TPML_PCR_SELECTION  SelectionOut;
  TPML_DIGEST         Values;
  UINT32              UpdateCounter;

  ZeroMem (&SelectionIn, sizeof (SelectionIn));
  ZeroMem (&SelectionOut, sizeof (SelectionOut));
  ZeroMem (&Values, sizeof (Values));
  SelectionIn.count                                = 1;
  SelectionIn.pcrSelections[0].hash                 = TPM_ALG_SHA256;
  SelectionIn.pcrSelections[0].sizeofSelect         = 3;
  SelectionIn.pcrSelections[0].pcrSelect[Index / 8] = (UINT8)(1u << (Index % 8));

  Status = Tpm2PcrRead (&SelectionIn, &UpdateCounter, &SelectionOut, &Values);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((Values.count != 1) || (Values.digests[0].size != kDigestSize)) {
    return EFI_DEVICE_ERROR;
  }

  CopyMem (Digest, Values.digests[0].buffer, kDigestSize);
  return EFI_SUCCESS;
}

VOID
Fail (
  CONST CHAR8  *Reason
  )
{
  DEBUG ((DEBUG_ERROR, "HB-TCG-SELFTEST FAIL reason=%a\n", Reason));
}

VOID
EFIAPI
CheckMeasurements (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS                    Status;
  EFI_TCG2_PROTOCOL             *Tcg2;
  EFI_TCG2_FINAL_EVENTS_TABLE   *FinalEvents;
  EFI_PHYSICAL_ADDRESS          Location;
  EFI_PHYSICAL_ADDRESS          LastEntry;
  BOOLEAN                       Truncated;
  UINT8                         Replayed[kPcrCount][kDigestSize];
  UINT8                         Actual[kDigestSize];
  CHAR8                         ActualText[kDigestSize * 2 + 1];
  CHAR8                         ReplayedText[kDigestSize * 2 + 1];
  UINTN                         EventCount;
  UINTN                         Index;
  BOOLEAN                       AllMatch;

  Location   = 0;
  LastEntry  = 0;
  Truncated  = TRUE;
  FinalEvents = NULL;

  Status = gBS->LocateProtocol (&gEfiTcg2ProtocolGuid, NULL, (VOID **)&Tcg2);
  if (EFI_ERROR (Status) || (Tcg2 == NULL)) {
    Fail ("no-tcg2");
    return;
  }

  Status = EfiGetSystemConfigurationTable (&gEfiTcg2FinalEventsTableGuid, (VOID **)&FinalEvents);
  if (EFI_ERROR (Status) || (FinalEvents == NULL) ||
      (FinalEvents->Version != EFI_TCG2_FINAL_EVENTS_TABLE_VERSION)) {
    Fail ("no-final-events-table");
    return;
  }

  Status = Tcg2->GetEventLog (Tcg2, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &Location, &LastEntry, &Truncated);
  if (EFI_ERROR (Status) || (Location == 0) || (LastEntry == 0)) {
    Fail ("no-event-log");
    return;
  }

  if (Truncated) {
    Fail ("event-log-truncated");
    return;
  }

  Status = ReplayEventLog ((UINT8 *)(UINTN)Location, (UINT8 *)(UINTN)LastEntry, Replayed, &EventCount);
  if (EFI_ERROR (Status)) {
    Fail ("event-log-invalid");
    return;
  }

  DEBUG ((DEBUG_INFO, "HB-TCG events=%u final=%u\n", (UINT32)EventCount, FinalEvents->NumberOfEvents));

  AllMatch = TRUE;
  for (Index = 0; Index < ARRAY_SIZE (kCheckedPcrs); Index++) {
    UINT32 Pcr = kCheckedPcrs[Index];

    Status = ReadSha256Pcr (Pcr, Actual);
    if (EFI_ERROR (Status)) {
      Fail ("pcr-read");
      return;
    }

    HexString (Actual, kDigestSize, ActualText);
    HexString (Replayed[Pcr], kDigestSize, ReplayedText);
    DEBUG ((
      DEBUG_INFO,
      "HB-PCRA index=%u actual=%a recomputed=%a match=%u\n",
      Pcr,
      ActualText,
      ReplayedText,
      (UINT32)(CompareMem (Actual, Replayed[Pcr], kDigestSize) == 0)
      ));
    if (CompareMem (Actual, Replayed[Pcr], kDigestSize) != 0) {
      AllMatch = FALSE;
    }
  }

  if (AllMatch) {
    DEBUG ((DEBUG_INFO, "HB-TCG-SELFTEST OK pcrs=0,2,4,5,7 events=%u\n", (UINT32)EventCount));
  } else {
    Fail ("pcr-mismatch");
  }
}

} // namespace

EFI_STATUS
EFIAPI
TcgFaultsEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_EVENT   Event;
  EFI_STATUS  Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  Status = EfiCreateEventReadyToBootEx (TPL_CALLBACK, CheckMeasurements, NULL, &Event);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "HB-TCG: не удалось зарегистрировать ReadyToBoot: %r\n", Status));
  }

  return EFI_SUCCESS;
}

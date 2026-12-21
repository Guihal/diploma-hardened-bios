// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "TcgDigest.hpp"

namespace {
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

} // namespace

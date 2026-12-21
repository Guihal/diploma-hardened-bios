// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "TcgDigest.hpp"

namespace {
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

} // namespace

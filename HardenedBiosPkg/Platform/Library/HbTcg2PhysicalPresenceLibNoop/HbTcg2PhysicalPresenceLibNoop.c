/** @file
  No-op экземпляр Tcg2PhysicalPresenceLib на все функции интерфейса.

  Interface Physical Presence в изделии выключен (docs/architecture.md, D22):
  запросы из ОС не исполняются, иерархиями TPM владеет только M10.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <IndustryStandard/TcgPhysicalPresence.h>
#include <Library/BaseLib.h>
#include <Library/Tcg2PhysicalPresenceLib.h>

VOID
EFIAPI
Tcg2PhysicalPresenceLibProcessRequest (
  IN      TPM2B_AUTH  *PlatformAuth  OPTIONAL
  )
{
  //
  // no-op: физическое присутствие не поддерживается
  //
}

BOOLEAN
EFIAPI
Tcg2PhysicalPresenceLibNeedUserConfirm (
  VOID
  )
{
  return FALSE;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibGetManagementFlags (
  VOID
  )
{
  return 0;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibReturnOperationResponseToOsFunction (
  OUT UINT32  *MostRecentRequest,
  OUT UINT32  *Response
  )
{
  if (MostRecentRequest != NULL) {
    *MostRecentRequest = 0;
  }

  if (Response != NULL) {
    *Response = 0;
  }

  return TCG_PP_RETURN_TPM_OPERATION_RESPONSE_FAILURE;
}

UINT32
Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunctionEx (
  IN OUT UINT32  *OperationRequest,
  IN OUT UINT32  *RequestParameter
  )
{
  return TCG_PP_SUBMIT_REQUEST_TO_PREOS_NOT_IMPLEMENTED;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunction (
  IN UINT32  OperationRequest,
  IN UINT32  RequestParameter
  )
{
  return TCG_PP_SUBMIT_REQUEST_TO_PREOS_NOT_IMPLEMENTED;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibGetUserConfirmationStatusFunction (
  IN UINT32  OperationRequest
  )
{
  return TCG_PP_GET_USER_CONFIRMATION_NOT_IMPLEMENTED;
}

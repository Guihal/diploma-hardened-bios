// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "EdkTpmBackend.hpp"

namespace hb {
#pragma pack(1)
typedef struct {
  TPM2_COMMAND_HEADER Header;
  UINT16              BytesRequested;
} HB_GETRANDOM_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER Header;
  TPM2B_DIGEST         RandomBytes;
} HB_GETRANDOM_RESPONSE;
#pragma pack()
HbResult<void> EdkTpmBackend::CheckAvailable()
{
  EFI_STATUS status = Tpm2RequestUseTpm();
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M10: TPM не отвечает: %r\n", status));
    return HbResult<void>::Fail(HbError::TpmUnavailable);
  }
  return HbResult<void>::Ok();
}

HbResult<std::uint32_t> EdkTpmBackend::ActivePcrBanks()
{
  UINT32 supported = 0;
  UINT32 active = 0;
  EFI_STATUS status = Tpm2GetCapabilitySupportedAndActivePcrs(&supported, &active);
  if (EFI_ERROR(status)) {
    return HbResult<std::uint32_t>::Fail(HbError::TpmUnavailable);
  }
  DEBUG((DEBUG_INFO, "M10: TPM PCR banks supported=0x%08x active=0x%08x\n", supported, active));
  return HbResult<std::uint32_t>::Ok(active);
}
HbResult<void> EdkTpmBackend::GetRandom(std::uint8_t* data, std::size_t size)
{
  std::size_t done = 0;
  while (done < size) {
    UINT16 chunk = (UINT16)MIN(size - done, (std::size_t)64);
    HB_GETRANDOM_COMMAND command;
    HB_GETRANDOM_RESPONSE response;
    UINT32 responseSize = sizeof(response);
    ZeroMem(&command, sizeof(command));
    ZeroMem(&response, sizeof(response));
    // Поля TPM-команды на проводе big-endian, как в Tpm2CommandLib.
    command.Header.tag = SwapBytes16(TPM_ST_NO_SESSIONS);
    command.Header.commandCode = SwapBytes32(TPM_CC_GetRandom);
    command.Header.paramSize = SwapBytes32(sizeof(command));
    command.BytesRequested = SwapBytes16(chunk);

    EFI_STATUS status = Tpm2SubmitCommand(sizeof(command), (UINT8*)&command, &responseSize,
                                         (UINT8*)&response);
    const UINT32 responseCode = SwapBytes32(response.Header.responseCode);
    const UINT16 randomSize = SwapBytes16(response.RandomBytes.size);
    // TPM вправе вернуть меньше запрошенного: накапливаем фактически полученное.
    if (EFI_ERROR(status) || responseSize != sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16) + randomSize ||
        SwapBytes32(response.Header.paramSize) != responseSize || SwapBytes16(response.Header.tag) != TPM_ST_NO_SESSIONS ||
        responseCode != TPM_RC_SUCCESS || randomSize == 0 || randomSize > chunk) {
      DEBUG((DEBUG_ERROR, "M10: GetRandom: %r rc=0x%x size=%u\n", status, responseCode, randomSize));
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    CopyMem(data + done, response.RandomBytes.buffer, randomSize);
    ZeroMem(&response, sizeof(response));
    done += randomSize;
  }
  return HbResult<void>::Ok();
}

HbResult<void> EdkTpmBackend::ChangePlatformAuth(const std::uint8_t* auth, std::size_t size)
{
  return ChangeAuth(TPM_RH_PLATFORM, nullptr, 0, auth, size);
}

HbResult<void> EdkTpmBackend::ChangeLockoutAuth(const std::uint8_t* current, std::size_t currentSize,
                                 const std::uint8_t* next, std::size_t nextSize)
{
  return ChangeAuth(TPM_RH_LOCKOUT, current, currentSize, next, nextSize);
}

HbResult<void> EdkTpmBackend::SetLockoutPolicy(std::uint32_t maxTries, std::uint32_t recoveryTime,
                                std::uint32_t lockoutRecovery)
{
  TPMS_AUTH_COMMAND session;
  InitPasswordSession(session);
  EFI_STATUS status = Tpm2DictionaryAttackParameters(TPM_RH_LOCKOUT, &session, maxTries,
                                                     recoveryTime, lockoutRecovery);
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M10: DA parameters: %r\n", status));
    return HbResult<void>::Fail(MapStatus(status));
  }
  return HbResult<void>::Ok();
}

HbResult<void> EdkTpmBackend::ChangeAuth(std::uint32_t handle, const std::uint8_t* current, std::size_t currentSize,
                          const std::uint8_t* auth, std::size_t size)
{
  TPM2B_AUTH newAuth;
  TPMS_AUTH_COMMAND session;
  ZeroMem(&newAuth, sizeof(newAuth));
  if (size > sizeof(newAuth.buffer) || currentSize > sizeof(session.hmac.buffer)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  InitPasswordSession(session);
  // Текущая авторизация иерархии передаётся в сеансе команды.
  session.hmac.size = (UINT16)currentSize;
  if (currentSize != 0) {
    CopyMem(session.hmac.buffer, current, currentSize);
  }
  newAuth.size = (UINT16)size;
  CopyMem(newAuth.buffer, auth, size);
  EFI_STATUS status = Tpm2HierarchyChangeAuth(handle, &session, &newAuth);
  ZeroMem(&session, sizeof(session));
  ZeroMem(&newAuth, sizeof(newAuth));
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M10: HierarchyChangeAuth 0x%x: %r\n", (UINT32)handle, status));
    return HbResult<void>::Fail(MapStatus(status));
  }
  return HbResult<void>::Ok();
}

} // namespace hb

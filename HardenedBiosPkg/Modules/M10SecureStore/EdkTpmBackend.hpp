// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/Tpm2DeviceLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <IndustryStandard/Tpm20.h>
}


#include <HbSecureStore.hpp>
#ifdef HB_DIAG_BUILD
#include "../../Test/DiagApps/M10SelfTest/M10SelfTest.hpp"
#endif

namespace hb {
inline void InitPasswordSession(TPMS_AUTH_COMMAND& session)
{
  ZeroMem(&session, sizeof(session));
  session.sessionHandle = TPM_RS_PW;
}

inline HbError MapStatus(EFI_STATUS status)
{
  if (status == EFI_VOLUME_FULL || status == EFI_OUT_OF_RESOURCES || status == EFI_INVALID_PARAMETER) {
    return HbError::AuthStorageCorrupt;
  }
  return HbError::TpmUnavailable;
}

class EdkTpmBackend final : public ITpmBackend {
 public:
  HbResult<void> CheckAvailable() override;

  HbResult<std::uint32_t> ActivePcrBanks() override;

  HbResult<bool> NvDefined(std::uint32_t nvIndex) override;

  HbResult<void> NvDefine(std::uint32_t nvIndex, std::size_t size) override;

  HbResult<std::size_t> NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size) override;

  HbResult<NvWriteOutcome> NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                  std::size_t size) override;

  HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) override;

  HbResult<void> ChangePlatformAuth(const std::uint8_t* auth, std::size_t size) override;

  HbResult<void> ChangeLockoutAuth(const std::uint8_t* current, std::size_t currentSize,
                                   const std::uint8_t* next, std::size_t nextSize) override;

  HbResult<void> SetLockoutPolicy(std::uint32_t maxTries, std::uint32_t recoveryTime,
                                  std::uint32_t lockoutRecovery) override;

 private:
  HbResult<void> ChangeAuth(std::uint32_t handle, const std::uint8_t* current, std::size_t currentSize,
                            const std::uint8_t* auth, std::size_t size);
};
} // namespace hb

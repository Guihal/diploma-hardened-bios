// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "EdkTpmBackend.hpp"

namespace hb {
HbResult<bool> EdkTpmBackend::NvDefined(std::uint32_t nvIndex)
{
  TPM2B_NV_PUBLIC publicArea;
  TPM2B_NAME      name;
  ZeroMem(&publicArea, sizeof(publicArea));
  ZeroMem(&name, sizeof(name));
  EFI_STATUS status = Tpm2NvReadPublic(nvIndex, &publicArea, &name);
  if (EFI_ERROR(status) && status != EFI_NOT_FOUND) {
    DEBUG((DEBUG_ERROR, "M10: NV_ReadPublic 0x%x: %r\n", nvIndex, status));
  }
  if (status == EFI_NOT_FOUND) {
    return HbResult<bool>::Ok(false);
  }
  if (EFI_ERROR(status)) {
    return HbResult<bool>::Fail(MapStatus(status));
  }
  return HbResult<bool>::Ok(publicArea.nvPublic.dataSize != 0);
}

HbResult<void> EdkTpmBackend::NvDefine(std::uint32_t nvIndex, std::size_t size)
{
  TPM2B_NV_PUBLIC publicArea;
  TPM2B_AUTH      auth;
  TPMS_AUTH_COMMAND session;
  ZeroMem(&publicArea, sizeof(publicArea));
  ZeroMem(&auth, sizeof(auth));
  InitPasswordSession(session);

  // TPM2B_NV_PUBLIC: маршалится только занятая часть authPolicy, а не весь буфер.
  publicArea.size = (UINT16)(sizeof(TPMS_NV_PUBLIC) - sizeof(publicArea.nvPublic.authPolicy.buffer)
                             + publicArea.nvPublic.authPolicy.size);
  publicArea.nvPublic.nvIndex = nvIndex;
  publicArea.nvPublic.nameAlg = TPM_ALG_SHA256;
  // Ровно атрибуты архитектуры: PLATFORMCREATE, PPREAD, PPWRITE, WRITEALL.
  publicArea.nvPublic.attributes.TPMA_NV_PLATFORMCREATE = 1;
  publicArea.nvPublic.attributes.TPMA_NV_PPREAD = 1;
  publicArea.nvPublic.attributes.TPMA_NV_PPWRITE = 1;
  publicArea.nvPublic.attributes.TPMA_NV_WRITEALL = 1;
  publicArea.nvPublic.authPolicy.size = 0;
  publicArea.nvPublic.dataSize = (UINT16)size;

  EFI_STATUS status = Tpm2NvDefineSpace(TPM_RH_PLATFORM, &session, &auth, &publicArea);
  if (EFI_ERROR(status) && status != EFI_ALREADY_STARTED) {
    DEBUG((DEBUG_ERROR, "M10: NV_DefineSpace 0x%x size=%u: %r\n", nvIndex, (UINT32)size, status));
  }
  if (status == EFI_ALREADY_STARTED) {
    return HbResult<void>::Ok();
  }
  if (EFI_ERROR(status)) {
    return HbResult<void>::Fail(MapStatus(status));
  }
  return HbResult<void>::Ok();
}

HbResult<std::size_t> EdkTpmBackend::NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size)
{
  if (size > MAX_DIGEST_BUFFER) {
    return HbResult<std::size_t>::Fail(HbError::InvalidArgument);
  }
  TPM2B_MAX_BUFFER buffer;
  TPMS_AUTH_COMMAND session;
  ZeroMem(&buffer, sizeof(buffer));
  InitPasswordSession(session);
  EFI_STATUS status = Tpm2NvRead(TPM_RH_PLATFORM, nvIndex, &session, (UINT16)size, 0, &buffer);
  if (status == EFI_NOT_READY) {
    // TPM_RC_NV_UNINITIALIZED: индекс создан, но ещё не записан. Это стёртое
    // состояние (0xFF), а не отказ TPM: ядро отличает его от записи.
    SetMem(data, size, 0xFF);
    return HbResult<std::size_t>::Ok(size);
  }
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M10: NV_Read 0x%x: %r\n", nvIndex, status));
    return HbResult<std::size_t>::Fail(MapStatus(status));
  }
  if (buffer.size != size) {
    return HbResult<std::size_t>::Fail(HbError::AuthStorageCorrupt);
  }
  CopyMem(data, buffer.buffer, size);
  ZeroMem(&buffer, sizeof(buffer));
  return HbResult<std::size_t>::Ok(size);
}

HbResult<NvWriteOutcome> EdkTpmBackend::NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                std::size_t size)
{
  if (size > MAX_DIGEST_BUFFER) {
    return HbResult<NvWriteOutcome>::Fail(HbError::InvalidArgument);
  }
  TPM2B_MAX_BUFFER buffer;
  TPMS_AUTH_COMMAND session;
  ZeroMem(&buffer, sizeof(buffer));
  InitPasswordSession(session);
  buffer.size = (UINT16)size;
  CopyMem(buffer.buffer, data, size);
#ifdef HB_DIAG_BUILD
  M10PowerCut(nvIndex, false);
#endif
  EFI_STATUS status = Tpm2NvWrite(TPM_RH_PLATFORM, nvIndex, &session, &buffer, 0);
  ZeroMem(&buffer, sizeof(buffer));
  if (EFI_ERROR(status)) {
    DEBUG((DEBUG_ERROR, "M10: NV_Write 0x%x: %r\n", nvIndex, status));
    // Неопределённый исход связи: ядро само различит старое и новое состояние
    // перечитыванием; заведомый отказ тоже разрешается чтением.
    return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
  }
#ifdef HB_DIAG_BUILD
  M10PowerCut(nvIndex, true);
#endif
  return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Committed);
}

} // namespace hb

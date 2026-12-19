/** @file
  M10 SecureStore: DXE-адаптер TPM 2.0 к ядру HbSecureStore.

  Единственный владелец NV-индексов, счётчиков и авторизации иерархий TPM.
  Все обращения к NV идут через Tpm2CommandLib; случайность — только
  TPM2_GetRandom через Tpm2DeviceLib.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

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
#include <new>

#include <HbSecureStore.hpp>
#ifdef HB_DIAG_BUILD
#include "../../Test/DiagApps/M10SelfTest/M10SelfTest.hpp"
#endif

// EDK II не линкует libstdc++: размещение объектов даёт AllocatePool, а
// неявный deleting destructor виртуальных интерфейсов требует этих операторов.
void* operator new(std::size_t size)
{
  return AllocatePool(size);
}

void operator delete(void* pointer) noexcept
{
  FreePool(pointer);
}

void operator delete(void* pointer, std::size_t) noexcept
{
  FreePool(pointer);
}

using namespace hb;

namespace {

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

void InitPasswordSession(TPMS_AUTH_COMMAND& session)
{
  ZeroMem(&session, sizeof(session));
  session.sessionHandle = TPM_RS_PW;
}

HbError MapStatus(EFI_STATUS status)
{
  if (status == EFI_VOLUME_FULL || status == EFI_OUT_OF_RESOURCES || status == EFI_INVALID_PARAMETER) {
    return HbError::AuthStorageCorrupt;
  }
  return HbError::TpmUnavailable;
}

class EdkTpmBackend final : public ITpmBackend {
 public:
  HbResult<void> CheckAvailable() override
  {
    EFI_STATUS status = Tpm2RequestUseTpm();
    if (EFI_ERROR(status)) {
      DEBUG((DEBUG_ERROR, "M10: TPM не отвечает: %r\n", status));
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    return HbResult<void>::Ok();
  }

  HbResult<std::uint32_t> ActivePcrBanks() override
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

  HbResult<bool> NvDefined(std::uint32_t nvIndex) override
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

  HbResult<void> NvDefine(std::uint32_t nvIndex, std::size_t size) override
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

  HbResult<std::size_t> NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size) override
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

  HbResult<NvWriteOutcome> NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                  std::size_t size) override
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
    EFI_STATUS status = Tpm2NvWrite(TPM_RH_PLATFORM, nvIndex, &session, &buffer, 0);
    ZeroMem(&buffer, sizeof(buffer));
    if (EFI_ERROR(status)) {
      DEBUG((DEBUG_ERROR, "M10: NV_Write 0x%x: %r\n", nvIndex, status));
      // Неопределённый исход связи: ядро само различит старое и новое состояние
      // перечитыванием; заведомый отказ тоже разрешается чтением.
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
    }
    return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Committed);
  }

  HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) override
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
      if (EFI_ERROR(status) || responseSize < sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16) ||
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

  HbResult<void> ChangePlatformAuth(const std::uint8_t* auth, std::size_t size) override
  {
    return ChangeAuth(TPM_RH_PLATFORM, nullptr, 0, auth, size);
  }

  HbResult<void> ChangeLockoutAuth(const std::uint8_t* current, std::size_t currentSize,
                                   const std::uint8_t* next, std::size_t nextSize) override
  {
    return ChangeAuth(TPM_RH_LOCKOUT, current, currentSize, next, nextSize);
  }

  HbResult<void> SetLockoutPolicy(std::uint32_t maxTries, std::uint32_t recoveryTime,
                                  std::uint32_t lockoutRecovery) override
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

 private:
  HbResult<void> ChangeAuth(std::uint32_t handle, const std::uint8_t* current, std::size_t currentSize,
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
    ZeroMem(&newAuth, sizeof(newAuth));
    if (EFI_ERROR(status)) {
      DEBUG((DEBUG_ERROR, "M10: HierarchyChangeAuth 0x%x: %r\n", (UINT32)handle, status));
      return HbResult<void>::Fail(MapStatus(status));
    }
    return HbResult<void>::Ok();
  }
};

EFI_GUID MakeProtocolGuid()
{
  EFI_GUID guid;
  for (std::size_t i = 0; i < sizeof(guid); ++i) {
    reinterpret_cast<std::uint8_t*>(&guid)[i] = kSecureStoreProtocolGuid.bytes[i];
  }
  return guid;
}

} // namespace

EFI_STATUS
EFIAPI
M10SecureStoreEntry(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
  )
{
  (void)SystemTable;

  void* backendMemory = AllocatePool(sizeof(EdkTpmBackend));
  void* storeMemory = AllocatePool(sizeof(SecureStore));
  void* protocolMemory = AllocatePool(sizeof(SecureStoreProtocol));
  if (backendMemory == NULL || storeMemory == NULL || protocolMemory == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  EdkTpmBackend* backend = new (backendMemory) EdkTpmBackend();
  SecureStore* store = new (storeMemory) SecureStore(*backend);
  HbResult<void> ready = store->Initialize();
  if (!ready) {
    DEBUG((DEBUG_ERROR, "M10: хранилище недоступно, код %u\n", (UINT32)ready.Error()));
    return EFI_SECURITY_VIOLATION;
  }
  SecureStoreProtocol* protocol = new (protocolMemory) SecureStoreProtocol();
  protocol->Signature = kSecureStoreProtocolSignature;
  protocol->Store = store;

  EFI_GUID guid = MakeProtocolGuid();
  EFI_STATUS status = gBS->InstallProtocolInterface(&ImageHandle, &guid, EFI_NATIVE_INTERFACE,
                                                   protocol);
  if (EFI_ERROR(status)) {
    return status;
  }
  DEBUG((DEBUG_INFO, "M10: хранилище TPM NV доступно\n"));

#ifdef HB_DIAG_BUILD
  RunM10SelfTest(*store);
#endif
  return EFI_SUCCESS;
}

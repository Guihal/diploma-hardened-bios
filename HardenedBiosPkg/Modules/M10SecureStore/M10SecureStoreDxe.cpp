/** @file
  M10 SecureStore: DXE-адаптер TPM 2.0 к ядру HbSecureStore.

  Единственный владелец NV-индексов, счётчиков и авторизации иерархий TPM.
  Все обращения к NV идут через Tpm2CommandLib; случайность — только
  TPM2_GetRandom через Tpm2DeviceLib.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include <new>
#include "EdkTpmBackend.hpp"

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

// Протокол ссылается на хранилище, хранилище на адаптер.
// До публикации все три объекта принадлежат точке входа.
struct StoreServices {
  EdkTpmBackend backend;
  SecureStore store{backend};
  SecureStoreProtocol protocol{kSecureStoreProtocolSignature, &store};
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

  void* memory = AllocatePool(sizeof(StoreServices));
  if (!memory) {
    return EFI_OUT_OF_RESOURCES;
  }
  auto* services = new (memory) StoreServices();
  // Provisioning: все индексы хранилища обязаны существовать до Initialize:
  // на чистом TPM индекс отсутствует, а читатели (M7 журнал, M3 аутентификация)
  // обращаются к ним сразу после публикации протокола. Define идемпотентен.
  for (std::size_t id = 0; id < kVaultIdCount; ++id) {
    HbResult<void> defined = services->store.Define(VaultIdAt(id));
    if (!defined) {
      DEBUG((DEBUG_ERROR, "M10: Define %u failed code=%u\n", (UINT32)id,
             (UINT32)defined.Error()));
      services->~StoreServices();
      FreePool(memory);
      return EFI_DEVICE_ERROR;
    }
  }
  auto ready = services->store.Initialize();
  EFI_STATUS status = EFI_SECURITY_VIOLATION;
  if (ready) {
    EFI_GUID guid = MakeProtocolGuid();
    status = gBS->InstallProtocolInterface(&ImageHandle, &guid, EFI_NATIVE_INTERFACE,
                                           &services->protocol);
  } else {
    DEBUG((DEBUG_ERROR, "M10: Initialize failed code=%u\n", (UINT32)ready.Error()));
  }
  if (EFI_ERROR(status)) {
    services->~StoreServices();
    FreePool(memory);
    return status;
  }
  DEBUG((DEBUG_INFO, "M10: хранилище TPM NV доступно\n"));

#ifdef HB_DIAG_BUILD
  RunM10SelfTest(services->store);
#endif
  return EFI_SUCCESS;
}

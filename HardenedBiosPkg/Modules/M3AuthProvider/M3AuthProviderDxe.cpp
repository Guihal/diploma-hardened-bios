/** @file
  M3 AuthProvider: DXE-адаптеры к M10 SecureStore, M7 Journal, M8 Crypto,
  консоли и таймеру.

  Единственный владелец правил аутентификации: длина пароля, проверка
  секрета выпуска, сеанс администратора. Счётчики и верификаторы лежат в TPM
  NV через M10; прямых обращений к TPM у M3 нет. События пишет M7.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Interactive.hpp"
#include <HbTcg.hpp>
#ifdef HB_DIAG_BUILD
#include "../../Test/DiagApps/AuthConsole/AuthConsole.hpp"
#include "../../Test/DiagApps/AuthConsole/Keyboard.hpp"
#endif

// EDK II не линкует libstdc++: размещение объектов даёт AllocatePool.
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

namespace hb {

extern "C" BOOLEAN EFIAPI HbAuthorizeJournalRecovery(VOID* service)
{
  if (!service) return FALSE;
  auto& services = *static_cast<AuthServices*>(service);
  services.console.screen = Screen::Recovery;
  return services.core.AuthorizeJournalRecovery() ? TRUE : FALSE;
}

static BOOLEAN Restart(Screen screen)
{
  const bool setup = screen == Screen::Setup;
  const bool counters = screen == Screen::Counters;
  display::Show({setup ? u"Настройка завершена" : counters ? u"Счётчики сброшены" : u"Пароли сброшены",
                 u"Система перезапускается.", u"Защищённая загрузка", nullptr, false});
  DEBUG((DEBUG_INFO, "M3-%a-OK\n", setup ? "SETUP" : counters ? "COUNTERS" : "RESET"));
  gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, nullptr);
  CpuDeadLoop();
  return FALSE;
}

// Сервисная операция никогда не разрешает запуск. После выхода администратора
// обычная загрузка возможна только через новый вход (.ledger/firmware.md).
extern "C" BOOLEAN EFIAPI HbAuthBootLogin(VOID* service)
{
  if (!service) return FALSE;
  auto& services = *static_cast<AuthServices*>(service);
  const auto ready = services.vault.Ready();
  if (!ready) CheckAuthServices(AuthFailure(ready.Error()));
  if (ready && !ready.Value()) {
    if (Setup(services) == AuthStatus::Success) return Restart(Screen::Setup);
  }
  while (ready && ready.Value()) {
    const auto outcome = SignIn(services);
    if (outcome == Outcome::Reset) return Restart(services.console.screen);
    if (outcome == Outcome::User) return TRUE;
    if (outcome != Outcome::Admin) break;
    const auto command = AdminSession(services);
    if (command == AdminCommand::Boot) return TRUE;
    if (command == AdminCommand::Error) break;
    DEBUG((DEBUG_INFO, "M3-ADMIN-LOGOUT\n"));
  }
  display::Show({u"Вход недоступен", u"HB-AUTH-03   Проверьте TPM и клавиатуру.",
                 u"После проверки перезапустите систему.", nullptr, false});
  HbTcgHalt(HB_POST_AUTH_BOOT, "HB-AUTH-03", "auth-service");
  return FALSE;
}

} // namespace hb

namespace {

M3Context* mContext = nullptr;

EFI_STATUS TryStart(M3Context* context)
{
  if (context->Started) {
    return EFI_SUCCESS;
  }
  EFI_GUID secureStoreGuid = GuidFromBytes<EFI_GUID>(kSecureStoreProtocolGuid.bytes);
  SecureStoreProtocol* secureStore = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&secureStoreGuid, NULL, (VOID**)&secureStore)) ||
      secureStore == nullptr || secureStore->Signature != kSecureStoreProtocolSignature ||
      secureStore->Store == nullptr) {
    return EFI_NOT_READY;
  }
  EFI_GUID journalGuid = GuidFromBytes<EFI_GUID>(kJournalProtocolGuid.bytes);
  JournalProtocol* journal = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&journalGuid, NULL, (VOID**)&journal)) ||
      journal == nullptr || journal->Signature != kJournalProtocolSignature ||
      journal->Journal == nullptr) {
    return EFI_NOT_READY;
  }

  void* memory = AllocatePool(sizeof(AuthServices));
  if (memory == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }
  auto* services = new (memory) AuthServices(*secureStore->Store, *journal->Journal);
  if (!services->manifest.Open() || CheckAuthServices(services->core.Initialize()) != AuthStatus::Success) {
    DEBUG((DEBUG_ERROR, "M3: manifest or vault initialization failed\n"));
    services->~AuthServices();
    FreePool(memory);
    return EFI_SECURITY_VIOLATION;
  }

  EFI_GUID authGuid = HB_AUTH_BOOT_GUID;
  EFI_STATUS status = gBS->InstallProtocolInterface(&context->ImageHandle, &authGuid,
                                                    EFI_NATIVE_INTERFACE, &services->protocol);
  if (EFI_ERROR(status)) {
    services->~AuthServices();
    FreePool(memory);
    return status;
  }
  context->Started = true;
  DEBUG((DEBUG_INFO, "M3: провайдер аутентификации доступен\n"));
#ifdef HB_DIAG_BUILD
  // Стенд исполняет сценарий сразу после готовности M10/M7; в выпуске
  // провайдер вызывает BDS-конвейер по протоколу.
  services->console.scripted = true;
  RunAuthConsole(services->core);
  services->console.scripted = false;
  return RegisterKeyboard(context->ImageHandle, services);
#endif
  return EFI_SUCCESS;
}

VOID EFIAPI OnProtocolReady(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  M3Context* context = static_cast<M3Context*>(Context);
  if (context == nullptr || context->Started) {
    return;
  }
  EFI_STATUS status = TryStart(context);
  if (EFI_ERROR(status) && status != EFI_NOT_READY) {
    DEBUG((DEBUG_ERROR, "M3: запуск: %r\n", status));
  }
}

} // namespace

EFI_STATUS
EFIAPI
M3AuthProviderEntry(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
  )
{
  (void)SystemTable;
  void* contextMemory = AllocatePool(sizeof(M3Context));
  if (contextMemory == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }
  mContext = new (contextMemory) M3Context{};
  mContext->ImageHandle = ImageHandle;

  EFI_GUID secureStoreGuid = GuidFromBytes<EFI_GUID>(kSecureStoreProtocolGuid.bytes);
  EFI_GUID journalGuid = GuidFromBytes<EFI_GUID>(kJournalProtocolGuid.bytes);
  EFI_STATUS status = gBS->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnProtocolReady,
                                      mContext, &mContext->SecureStoreEvent);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = gBS->RegisterProtocolNotify(&secureStoreGuid, mContext->SecureStoreEvent,
                                       &mContext->SecureStoreRegistration);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = gBS->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnProtocolReady,
                            mContext, &mContext->JournalEvent);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = gBS->RegisterProtocolNotify(&journalGuid, mContext->JournalEvent,
                                       &mContext->JournalRegistration);
  if (EFI_ERROR(status)) {
    return status;
  }
  OnProtocolReady(mContext->SecureStoreEvent, mContext);
  return EFI_SUCCESS;
}

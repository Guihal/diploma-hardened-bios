/** @file
  M7 Journal: DXE-адаптеры кольца NVRAM, снимка M10, энтропии TPM и PCR 6.

  Единственный владелец журнала безопасности. Кольцо хранится в переменной
  NV+BS, снимок — в M10 SecureStore (TPM NV), измерение события выполняет
  TCG2 HashLogExtendEvent в PCR 6. Ядро формата и автомата общее с host-тестами.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "JournalDxe.hpp"
#include <HbJournalDxe.hpp>
#include "JournalStorage.hpp"
#include "JournalMeasurement.hpp"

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

namespace {

JournalTime ReadRtcTime()
{
  EFI_TIME time;
  JournalTime out = {};
  ZeroMem(&time, sizeof(time));
  if (EFI_ERROR(gRT->GetTime(&time, NULL))) {
    return out;
  }
  out.year = time.Year;
  out.month = time.Month;
  out.day = time.Day;
  out.hour = time.Hour;
  out.minute = time.Minute;
  out.second = time.Second;
  out.nanosecond = time.Nanosecond;
  out.timeZone = time.TimeZone;
  out.daylight = time.Daylight;
  return out;
}

void HaltJournal(HbError error)
{
  const char* code = HbErrorCode(error);
  const std::uint8_t post = error == HbError::TpmEventLogIncomplete ? HB_POST_TPM_EVENTLOG : 0x86;
  HbTcgHalt(post, code, "journal");
  CpuDeadLoop();
}

struct M7Context {
  EFI_EVENT NotifyEvent;
  VOID* Registration;
  EFI_EVENT ReadyToBootEvent;
  bool Started;
  NvRingStore* Nv;
  M10SnapshotStore* Snapshot;
  M10Entropy* Entropy;
  TcgMeasurement* Measurement;
  JournalCore* Core;
  JournalProtocol* Protocol;
  EFI_HANDLE ImageHandle;
};

M7Context* mContext = nullptr;

#ifdef HB_DIAG_BUILD
EFI_STATUS WriteBootEvent(M7Context* context)
{
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(HbEventCode::BootStageDxeOk);
  event.subject = JournalSubject::Unspecified;
  event.time = ReadRtcTime();
  event.timeValid = JournalTimeIsValid(event.time);

  audit::BootFields(event, 3, false);
  HbResult<void> appended = context->Core->Append(event);
  if (!appended) {
    HaltJournal(appended.Error());
  }
  DEBUG((DEBUG_INFO, "JOURNAL-OK seq=%lu head=%02x%02x%02x%02x state=%a\n",
         context->Core->Snapshot().seq,
         context->Core->Snapshot().head[0], context->Core->Snapshot().head[1],
         context->Core->Snapshot().head[2], context->Core->Snapshot().head[3],
         JournalWindowStateName(context->Core->State())));
  return EFI_SUCCESS;
}

#endif

VOID EFIAPI OnReadyToBoot(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  M7Context* context = static_cast<M7Context*>(Context);
  if (context == nullptr || context->Core == nullptr) {
    return;
  }
  HbResult<void> complete = context->Core->CheckMeasurementComplete();
  if (!complete) {
    HaltJournal(complete.Error());
  }
}

EFI_STATUS StartJournal(M7Context* context)
{
  if (context->Started) {
    return EFI_SUCCESS;
  }
  EFI_GUID secureStoreGuid = GuidFromBytes(kSecureStoreProtocolGuid.bytes);
  SecureStoreProtocol* secureStore = nullptr;
  EFI_STATUS status = gBS->LocateProtocol(&secureStoreGuid, NULL, (VOID**)&secureStore);
  if (EFI_ERROR(status) || secureStore == nullptr ||
      secureStore->Signature != kSecureStoreProtocolSignature || secureStore->Store == nullptr) {
    return EFI_NOT_READY;
  }
  EFI_TCG2_PROTOCOL* tcg2 = nullptr;
  status = gBS->LocateProtocol(&gEfiTcg2ProtocolGuid, NULL, (VOID**)&tcg2);
  if (EFI_ERROR(status) || tcg2 == nullptr) {
    return EFI_NOT_READY;
  }

  void* nvMemory = AllocatePool(sizeof(NvRingStore));
  void* snapshotMemory = AllocatePool(sizeof(M10SnapshotStore));
  void* entropyMemory = AllocatePool(sizeof(M10Entropy));
  void* measurementMemory = AllocatePool(sizeof(TcgMeasurement));
  void* coreMemory = AllocatePool(sizeof(JournalCore));
  void* protocolMemory = AllocatePool(sizeof(JournalProtocol));
  if (nvMemory == nullptr || snapshotMemory == nullptr || entropyMemory == nullptr ||
      measurementMemory == nullptr || coreMemory == nullptr || protocolMemory == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }

  context->Nv = new (nvMemory) NvRingStore();
  context->Snapshot = new (snapshotMemory) M10SnapshotStore(*secureStore->Store);
  context->Entropy = new (entropyMemory) M10Entropy(*secureStore->Store);
  context->Measurement = new (measurementMemory) TcgMeasurement(tcg2);
  context->Core = new (coreMemory) JournalCore(*context->Nv, *context->Snapshot,
                                              *context->Entropy, *context->Measurement);
  context->Protocol = new (protocolMemory) JournalProtocol();
  context->Protocol->Signature = kJournalProtocolSignature;
  context->Protocol->Journal = context->Core;

  ManifestReader manifest;
  if (!OpenPlatformManifest(manifest)) {
    HaltJournal(HbError::SecManifestInvalid);
  }
  const auto measured = MeasurePlatform(tcg2, kManifestMagic, manifest.Data(), manifest.Size());
  if (!measured) HaltJournal(measured.Error());
  DEBUG((DEBUG_INFO, "M7: PCR6 manifest TCG-OK\n"));

  HbResult<void> verified = context->Core->Verify();
  if (!verified) {
#ifdef HB_DIAG_BUILD
    HaltJournal(verified.Error());
#else
    // Доступ к секрету выпуска появляется лишь в BDS. До проверки
    // политики M2 повреждённое кольцо не трогаем.
    DEBUG((DEBUG_ERROR, "M7: service required %a\n", HbErrorCode(verified.Error())));
#endif
  }
  if (context->Core->State() == JournalWindowState::AfterCommit ||
      context->Core->State() == JournalWindowState::BeforeCommit) {
    DEBUG((DEBUG_WARN, "M7: журнал восстановлен по снимку TPM: %a\n",
           JournalWindowStateName(context->Core->State())));
  }

  EFI_GUID journalGuid = GuidFromBytes(kJournalProtocolGuid.bytes);
  status = gBS->InstallProtocolInterface(&context->ImageHandle, &journalGuid,
                                         EFI_NATIVE_INTERFACE, context->Protocol);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = gBS->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnReadyToBoot, context,
                             &gEfiEventReadyToBootGuid, &context->ReadyToBootEvent);
  if (EFI_ERROR(status)) {
    return status;
  }

  context->Started = true;
  if (!verified) {
    return EFI_SUCCESS;
  }
  if (context->Core->State() == JournalWindowState::AfterCommit) {
    JournalEvent recovery;
    recovery.code = static_cast<std::uint16_t>(HbEventCode::JournalRecovered);
    recovery.subject = JournalSubject::Service;
    recovery.time = ReadRtcTime();
    const auto recorded = context->Core->Append(recovery);
    if (!recorded) {
      HaltJournal(recorded.Error());
    }
    DEBUG((DEBUG_INFO, "M7: journal event=0x0701 PCR6 TCG-OK\n"));
  }
#ifdef HB_DIAG_BUILD
  return WriteBootEvent(context);
#else
  // Результаты SEC, PEI и DXE сообщит M2 после сверки DXE FV в BDS.
  return EFI_SUCCESS;
#endif
}

VOID EFIAPI OnSecureStoreReady(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  M7Context* context = static_cast<M7Context*>(Context);
  if (context == nullptr || context->Started) {
    return;
  }
  EFI_STATUS status = StartJournal(context);
  if (EFI_ERROR(status) && status != EFI_NOT_READY) {
    DEBUG((DEBUG_ERROR, "M7: запуск журнала: %r\n", status));
  }
}

} // namespace

EFI_STATUS
EFIAPI
M7JournalEntry(
  IN EFI_HANDLE ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
  )
{
  (void)SystemTable;
  void* contextMemory = AllocatePool(sizeof(M7Context));
  if (contextMemory == nullptr) {
    return EFI_OUT_OF_RESOURCES;
  }
  mContext = new (contextMemory) M7Context{};
  mContext->ImageHandle = ImageHandle;

  EFI_GUID secureStoreGuid = GuidFromBytes(kSecureStoreProtocolGuid.bytes);
  EFI_STATUS status = gBS->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnSecureStoreReady,
                                      mContext, &mContext->NotifyEvent);
  if (EFI_ERROR(status)) {
    return status;
  }
  status = gBS->RegisterProtocolNotify(&secureStoreGuid, mContext->NotifyEvent,
                                      &mContext->Registration);
  if (EFI_ERROR(status)) {
    return status;
  }
  // Протокол мог быть установлен до регистрации уведомления.
  OnSecureStoreReady(mContext->NotifyEvent, mContext);
  return EFI_SUCCESS;
}

/** @file
  M7 Journal: DXE-адаптеры кольца NVRAM, снимка M10, энтропии TPM и PCR 6.

  Единственный владелец журнала безопасности. Кольцо хранится в переменной
  NV+BS, снимок — в M10 SecureStore (TPM NV), измерение события выполняет
  TCG2 HashLogExtendEvent в PCR 6. Ядро формата и автомата общее с host-тестами.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Tcg2Protocol.h>
}
#include <new>

#include <HbEventCatalog.hpp>
#include <HbJournalCore.hpp>
#include <HbSecureStore.hpp>
#include <HbTcg.hpp>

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

static_assert(kJournalSnapshotBytes == kJournalSnapshotSize,
              "формат снимка M7 совпадает с payload M10 JournalSnapshot");

CHAR16 mJournalVariableName[] = { 'H', 'b', 'J', 'o', 'u', 'r', 'n', 'a', 'l', 0 };
CHAR16 mJournalExportName[] = { 'H', 'b', 'J', 'o', 'u', 'r', 'n', 'a', 'l', 'C', 'o', 'p', 'y', 0 };

EFI_GUID GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  EFI_GUID guid;
  for (std::size_t i = 0; i < sizeof(guid); ++i) {
    reinterpret_cast<std::uint8_t*>(&guid)[i] = bytes[i];
  }
  return guid;
}

void WipeBytes(void* data, std::size_t size)
{
  volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = 0;
  }
}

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
  const char* code = "HB-JRN-01";
  switch (error) {
    case HbError::TpmAnchorMismatch: code = "HB-TPM-02"; break;
    case HbError::TpmUnavailable: code = "HB-TPM-01"; break;
    case HbError::TpmEventLogIncomplete: code = "HB-TPM-04"; break;
    case HbError::JournalCorrupt:
    default: code = "HB-JRN-01"; break;
  }
  const std::uint8_t post = error == HbError::TpmEventLogIncomplete ? HB_POST_TPM_EVENTLOG : 0x86;
  HbTcgHalt(post, code, "journal");
  CpuDeadLoop();
}

/// Кольцо журнала: переменная NV+BS; справочная копия — BS+RT без NV.
class NvRingStore final : public IJournalNv {
 public:
  NvRingStore() : guid_(GuidFromBytes(kJournalVariableGuid.bytes)) {}

  HbResult<void> ReadRing(std::uint8_t* ring, std::size_t size) override
  {
    UINTN dataSize = size;
    UINT32 attributes = 0;
    EFI_STATUS status = gRT->GetVariable(mJournalVariableName, &guid_, &attributes, &dataSize, ring);
    if (status == EFI_NOT_FOUND) {
      InitializeJournalRing(ring);
      return HbResult<void>::Ok();
    }
    if (EFI_ERROR(status) || dataSize != size ||
        attributes != (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS)) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteRing(const std::uint8_t* ring, std::size_t size) override
  {
    EFI_STATUS status = gRT->SetVariable(
      mJournalVariableName, &guid_,
      EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
      size, const_cast<std::uint8_t*>(ring));
    return EFI_ERROR(status) ? HbResult<void>::Fail(HbError::JournalCorrupt) : HbResult<void>::Ok();
  }

  HbResult<void> WriteExport(const std::uint8_t* ring, std::size_t size) override
  {
    // Копия текущего запуска: прежняя копия другого размера/атрибутов удаляется.
    EFI_STATUS removed = gRT->SetVariable(mJournalExportName, &guid_, 0, 0, NULL);
    if (EFI_ERROR(removed) && removed != EFI_NOT_FOUND) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    EFI_STATUS status = gRT->SetVariable(
      mJournalExportName, &guid_,
      EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
      size, const_cast<std::uint8_t*>(ring));
    return EFI_ERROR(status) ? HbResult<void>::Fail(HbError::JournalCorrupt) : HbResult<void>::Ok();
  }

 private:
  EFI_GUID guid_;
};

class M10SnapshotStore final : public IJournalSnapshotStore {
 public:
  explicit M10SnapshotStore(ISecureStore& store) : store_(store) {}

  HbResult<void> Read(bool& defined, JournalSnapshot& snapshot) override
  {
    HbResult<VaultValue> value = store_.Read(VaultId::JournalSnapshot);
    if (!value) {
      return HbResult<void>::Fail(value.Error() == HbError::AuthStorageCorrupt
                                    ? HbError::JournalCorrupt
                                    : HbError::TpmUnavailable);
    }
    defined = value.Value().defined;
    if (!defined) {
      return HbResult<void>::Ok();
    }
    if (value.Value().size != kJournalSnapshotBytes) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    return DecodeJournalSnapshot(value.Value().data, value.Value().size, snapshot);
  }

  HbResult<void> Write(const JournalSnapshot& snapshot) override
  {
    std::uint8_t raw[kJournalSnapshotBytes] = {};
    EncodeJournalSnapshot(snapshot, raw);
    HbResult<void> written = store_.Write(VaultId::JournalSnapshot, raw, sizeof(raw));
    WipeBytes(raw, sizeof(raw));
    if (!written) {
      return HbResult<void>::Fail(written.Error() == HbError::AuthStorageCorrupt
                                    ? HbError::JournalCorrupt
                                    : HbError::TpmUnavailable);
    }
    return HbResult<void>::Ok();
  }

 private:
  ISecureStore& store_;
};

/// Эпоха журнала: домен-отделение + случайный секрет TPM из M10.
/// M10 остаётся единственным владельцем TPM-энтропии; наружу выходит только
/// необратимо выведенный публичный идентификатор эпохи.
class M10Entropy final : public IJournalEntropy {
 public:
  explicit M10Entropy(ISecureStore& store) : store_(store) {}

  HbResult<void> FillEpoch(std::uint8_t (&epoch)[kJournalEpochSize]) override
  {
    HbResult<VaultValue> key = store_.Read(VaultId::LockoutKey);
    if (!key || !key.Value().defined || key.Value().size != kLockoutKeySize) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    std::uint8_t material[16 + kLockoutKeySize] = {
      'H', 'B', '-', 'J', 'R', 'N', '-', 'E', 'P', 'O', 'C', 'H', '-', 'v', '1', 0,
    };
    CopyMem(material + 16, key.Value().data, kLockoutKeySize);
    std::uint8_t digest[kSha256DigestSize] = {};
    HbResult<void> hashed = Sha256(material, sizeof(material), digest);
    WipeBytes(material, sizeof(material));
    if (!hashed) {
      WipeBytes(digest, sizeof(digest));
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    CopyMem(epoch, digest, kJournalEpochSize);
    WipeBytes(digest, sizeof(digest));
    return HbResult<void>::Ok();
  }

 private:
  ISecureStore& store_;
};

/// PCR 6 + TCG Event Log. Ошибка расширения или усечение журнала = останов.
class TcgMeasurement final : public IJournalMeasurement {
 public:
  explicit TcgMeasurement(EFI_TCG2_PROTOCOL* protocol) : protocol_(protocol) {}

  HbResult<void> Measure(std::uint64_t seq, const std::uint8_t* slot) override
  {
    if (protocol_ == nullptr || slot == nullptr) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    const UINT32 eventSize = OFFSET_OF(EFI_TCG2_EVENT, Event) + kJournalSlotSize;
    EFI_TCG2_EVENT* event = static_cast<EFI_TCG2_EVENT*>(AllocatePool(eventSize));
    if (event == nullptr) {
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    ZeroMem(event, eventSize);
    event->Size = eventSize;
    event->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
    event->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
    event->Header.PCRIndex = 6;
    event->Header.EventType = EV_EVENT_TAG;
    CopyMem(event->Event, slot, kJournalSlotSize);
    // Для TCG2 журнального события хешируется и логируется один и тот же слот.
    EFI_STATUS status = protocol_->HashLogExtendEvent(
      protocol_, 0, (EFI_PHYSICAL_ADDRESS)(UINTN)slot, kJournalSlotSize, event);
    FreePool(event);
    if (EFI_ERROR(status)) {
      DEBUG((DEBUG_ERROR, "M7: HashLogExtendEvent seq=%lu: %r\n", seq, status));
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    return HbResult<void>::Ok();
  }

  HbResult<void> CheckComplete() override
  {
    if (protocol_ == nullptr) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    EFI_PHYSICAL_ADDRESS location = 0;
    EFI_PHYSICAL_ADDRESS lastEntry = 0;
    BOOLEAN truncated = FALSE;
    EFI_STATUS status = protocol_->GetEventLog(
      protocol_, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &location, &lastEntry, &truncated);
    if (EFI_ERROR(status) || truncated) {
      DEBUG((DEBUG_ERROR, "M7: TCG Event Log неполон: %r truncated=%u\n", status, truncated));
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    return HbResult<void>::Ok();
  }

 private:
  EFI_TCG2_PROTOCOL* protocol_;
};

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

EFI_STATUS WriteBootEvent(M7Context* context)
{
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(HbEventCode::BootStageDxeOk);
  event.subject = JournalSubject::Unspecified;
  event.time = ReadRtcTime();
  event.timeValid = JournalTimeIsValid(event.time);

  HbResult<void> appended = context->Core->Append(event);
  if (!appended) {
    HaltJournal(appended.Error());
  }
  HbResult<void> complete = context->Core->CheckMeasurementComplete();
  if (!complete) {
    HaltJournal(complete.Error());
  }
  DEBUG((DEBUG_INFO, "JOURNAL-OK seq=%lu head=%02x%02x%02x%02x state=%a\n",
         context->Core->Snapshot().seq,
         context->Core->Snapshot().head[0], context->Core->Snapshot().head[1],
         context->Core->Snapshot().head[2], context->Core->Snapshot().head[3],
         JournalWindowStateName(context->Core->State())));
  return EFI_SUCCESS;
}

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

  HbResult<void> verified = context->Core->Verify();
  if (!verified) {
    HaltJournal(verified.Error());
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
  return WriteBootEvent(context);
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

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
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

  // Архивируем исходные байты, включая повреждённый заголовок.
  // Если место закончилось или копия не читается, якорь остаётся прежним.
  HbResult<void> ArchiveRing() override
  {
    CHAR16 name[] = { 'H','b','J','o','u','r','n','a','l','B','a','c','k','u','p',0 };
    UINTN size = 0;
    UINT32 attributes = 0;
    EFI_STATUS status = gRT->GetVariable(mJournalVariableName, &guid_, &attributes, &size, nullptr);
    if (status == EFI_NOT_FOUND) {
      return HbResult<void>::Ok();
    }
    constexpr UINT32 flags = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;
    if (status != EFI_BUFFER_TOO_SMALL || !size || size > kJournalRingSize || attributes != flags) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    auto* data = static_cast<UINT8*>(AllocatePool(size * 2));
    if (!data) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    UINTN length = size;
    const bool saved =
        !EFI_ERROR(gRT->GetVariable(mJournalVariableName, &guid_, &attributes, &length, data)) &&
        length == size && attributes == flags &&
        !EFI_ERROR(gRT->SetVariable(name, &guid_, flags, size, data)) &&
        !EFI_ERROR(gRT->GetVariable(name, &guid_, &attributes, &length, data + size)) &&
        length == size && attributes == flags && CompareMem(data, data + size, size) == 0;
    FreePool(data);
    return saved ? HbResult<void>::Ok() : HbResult<void>::Fail(HbError::JournalCorrupt);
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

/// Для новой эпохи M10 выдаёт независимые случайные байты.
/// Секрет lockoutAuth не должен попадать в M7 (.ledger/firmware.md).
class M10Entropy final : public IJournalEntropy {
 public:
  explicit M10Entropy(ISecureStore& store) : store_(store) {}

  HbResult<void> FillEpoch(std::uint8_t (&epoch)[kJournalEpochSize]) override
  {
    return store_.GetRandom(epoch, sizeof(epoch));
  }

 private:
  ISecureStore& store_;
};


} // namespace

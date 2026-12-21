// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
constexpr std::size_t kMaxNvEntries = 16;
constexpr std::size_t kNvCapacity = 512;

struct NvEntry {
  bool defined = false;
  std::uint32_t index = 0;
  std::size_t size = 0;
  std::uint8_t data[kNvCapacity] = {};
};

enum class WriteFault {
  None,
  UnknownAfterCommit,
  UnknownBeforeCommit,
  NotCommitted,
};

class FakeNv : public ITpmBackend {
 public:
  bool available = true;
  std::uint32_t banks = 0x2;
  WriteFault nextWriteFault = WriteFault::None;
  bool failReads = false;
  bool failReadsAfterWrite = false;

  HbResult<bool> NvDefined(std::uint32_t nvIndex) override
  {
    return HbResult<bool>::Ok(Find(nvIndex) != nullptr);
  }

  HbResult<void> NvDefine(std::uint32_t nvIndex, std::size_t size) override
  {
    if (Find(nvIndex) != nullptr || size > kNvCapacity || count_ >= kMaxNvEntries) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    NvEntry& entry = entries_[count_++];
    entry.defined = true;
    entry.index = nvIndex;
    entry.size = size;
    for (std::size_t i = 0; i < size; ++i) {
      entry.data[i] = 0xFF; // стёртое состояние TPM
    }
    return HbResult<void>::Ok();
  }

  HbResult<std::size_t> NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size) override
  {
    if (failReads) {
      return HbResult<std::size_t>::Fail(HbError::TpmUnavailable);
    }
    NvEntry* entry = Find(nvIndex);
    if (entry == nullptr || size != entry->size) {
      return HbResult<std::size_t>::Fail(HbError::AuthStorageCorrupt);
    }
    for (std::size_t i = 0; i < size; ++i) {
      data[i] = entry->data[i];
    }
    return HbResult<std::size_t>::Ok(size);
  }

  HbResult<NvWriteOutcome> NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                  std::size_t size) override
  {
    NvEntry* entry = Find(nvIndex);
    if (entry == nullptr || size != entry->size) {
      return HbResult<NvWriteOutcome>::Fail(HbError::AuthStorageCorrupt);
    }
    const WriteFault fault = nextWriteFault;
    nextWriteFault = WriteFault::None;
    if (fault == WriteFault::NotCommitted) {
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::NotCommitted);
    }
    if (fault == WriteFault::UnknownBeforeCommit) {
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
    }
    for (std::size_t i = 0; i < size; ++i) {
      entry->data[i] = data[i];
    }
    if (fault == WriteFault::UnknownAfterCommit) {
      if (failReadsAfterWrite) {
        failReads = true; // исход записи различить нельзя до перезапуска
      }
      return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Unknown);
    }
    return HbResult<NvWriteOutcome>::Ok(NvWriteOutcome::Committed);
  }

  NvEntry* Find(std::uint32_t nvIndex)
  {
    for (std::size_t i = 0; i < count_; ++i) {
      if (entries_[i].defined && entries_[i].index == nvIndex) {
        return &entries_[i];
      }
    }
    return nullptr;
  }

  void EraseEntry(std::uint32_t nvIndex)
  {
    NvEntry* entry = Find(nvIndex);
    if (entry != nullptr) {
      entry->defined = false;
    }
  }

  void CorruptByte(std::uint32_t nvIndex, std::size_t offset)
  {
    NvEntry* entry = Find(nvIndex);
    if (entry != nullptr) {
      entry->data[offset] ^= 0x5A;
    }
  }

 private:
  NvEntry entries_[kMaxNvEntries];
  std::size_t count_ = 0;
};

} // namespace

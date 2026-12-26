// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
constexpr std::uint8_t kTimeByte = 0x42;

JournalTime ValidTime()
{
  JournalTime time = {};
  time.year = 2026;
  time.month = 12;
  time.day = 19;
  time.hour = 10;
  time.minute = 30;
  time.second = 15;
  return time;
}

JournalEvent MakeEvent(std::uint16_t code = 0x0203)
{
  JournalEvent event;
  event.code = code;
  event.subject = JournalSubject::Administrator;
  event.time = ValidTime();
  event.timeValid = true;
  return event;
}

class FakeNv final : public IJournalNv {
 public:
  bool hasRing = false;
  bool failReads = false;
  bool failNextWrite = false;
  int writes = 0;
  int exports = 0;
  std::uint8_t ring[kJournalRingSize] = {};
  std::uint8_t exported[kJournalRingSize] = {};

  HbResult<void> ReadRing(std::uint8_t* data, std::size_t size) override
  {
    if (failReads || size != sizeof(ring)) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    if (!hasRing) {
      InitializeJournalRing(data);
    } else {
      for (std::size_t i = 0; i < size; ++i) {
        data[i] = ring[i];
      }
    }
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteRing(const std::uint8_t* data, std::size_t size) override
  {
    if (failNextWrite) {
      failNextWrite = false;
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    if (size != sizeof(ring)) {
      return HbResult<void>::Fail(HbError::InvalidArgument);
    }
    for (std::size_t i = 0; i < size; ++i) {
      ring[i] = data[i];
    }
    hasRing = true;
    ++writes;
    return HbResult<void>::Ok();
  }

  bool archiveFailure = false;
  std::uint8_t archive[kJournalRingSize] = {};
  HbResult<void> ArchiveRing() override
  {
    if (archiveFailure) {
      return HbResult<void>::Fail(HbError::JournalCorrupt);
    }
    CopyJournalBytes(archive, ring, sizeof(ring));
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteExport(const std::uint8_t* data, std::size_t size) override
  {
    if (size != sizeof(exported)) {
      return HbResult<void>::Fail(HbError::InvalidArgument);
    }
    for (std::size_t i = 0; i < size; ++i) {
      exported[i] = data[i];
    }
    ++exports;
    return HbResult<void>::Ok();
  }
};

class FakeSnapshotStore final : public IJournalSnapshotStore {
 public:
  bool defined = false;
  bool failReads = false;
  bool failNextWrite = false;
  int writes = 0;
  JournalSnapshot value = {};

  HbResult<void> Read(bool& isDefined, JournalSnapshot& snapshot) override
  {
    if (failReads) {
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    isDefined = defined;
    snapshot = value;
    return HbResult<void>::Ok();
  }

  HbResult<void> Write(const JournalSnapshot& snapshot) override
  {
    if (failNextWrite) {
      failNextWrite = false;
      return HbResult<void>::Fail(HbError::TpmUnavailable);
    }
    value = snapshot;
    defined = true;
    ++writes;
    return HbResult<void>::Ok();
  }
};
} // namespace

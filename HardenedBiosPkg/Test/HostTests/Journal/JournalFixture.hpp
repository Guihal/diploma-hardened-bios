// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
class FakeEntropy final : public IJournalEntropy {
 public:
  int calls = 0;
  HbResult<void> FillEpoch(std::uint8_t (&epoch)[kJournalEpochSize]) override
  {
    ++calls;
    for (std::size_t i = 0; i < kJournalEpochSize; ++i) {
      epoch[i] = static_cast<std::uint8_t>(0xE0 + i + calls - 1);
    }
    return HbResult<void>::Ok();
  }
};

class FakeMeasurement final : public IJournalMeasurement {
 public:
  bool failNext = false;
  bool checkFails = false;
  int measures = 0;
  int checks = 0;
  std::uint64_t lastSeq = 0;

  HbResult<void> Measure(std::uint64_t seq, const std::uint8_t* slot) override
  {
    (void)slot;
    if (failNext) {
      failNext = false;
      return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
    }
    lastSeq = seq;
    ++measures;
    return HbResult<void>::Ok();
  }

  HbResult<void> CheckComplete() override
  {
    ++checks;
    return checkFails ? HbResult<void>::Fail(HbError::TpmEventLogIncomplete)
                      : HbResult<void>::Ok();
  }
};

struct Fixture {
  FakeNv nv;
  FakeSnapshotStore snapshots;
  FakeEntropy entropy;
  FakeMeasurement measurement;
  JournalCore core;

  Fixture() : core(nv, snapshots, entropy, measurement) {}
};

bool Equal(const std::uint8_t* left, const std::uint8_t* right, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    if (left[i] != right[i]) {
      return false;
    }
  }
  return true;
}
} // namespace

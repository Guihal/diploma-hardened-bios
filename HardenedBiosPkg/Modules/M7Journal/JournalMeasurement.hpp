// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "TcgEvidence.hpp"
namespace {
/// PCR 6 + TCG Event Log. Ошибка расширения или усечение журнала = останов.
class TcgMeasurement final : public IJournalMeasurement {
 public:
  explicit TcgMeasurement(EFI_TCG2_PROTOCOL* protocol) : protocol_(protocol) {}

  HbResult<void> Measure(std::uint64_t seq, const std::uint8_t* slot) override
  {
    (void)seq;
    return MeasurePcr6(protocol_, SIGNATURE_32('H','B','J','R'), slot, kJournalSlotSize, kJournalSlotSize);
  }

  HbResult<void> CheckComplete() override
  {
    return CheckEventLog(protocol_);
  }

 private:
  EFI_TCG2_PROTOCOL* protocol_;
};


} // namespace

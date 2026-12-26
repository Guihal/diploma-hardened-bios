/** @file
  Ядро M7 Journal: кольцо, хеш-цепочка, снимок TPM и автомат восстановления.

  Ядро не зависит от EDK II и не обращается к TPM напрямую: NV-кольцо, снимок
  (M10), источник эпохи и измерение PCR 6 передаются интерфейсами. Один
  исходник собирается в прошивку и в host-тесты.

  Инварианты:

  - снимок TPM фиксируется до записи слота в NVRAM; последний слот
    подтверждается только снимком, никогда одной NVRAM;
  - цепочка проверяется от базы окна WB до головы из TPM; правка любого
    живого слота меняет голову;
  - следующая запись запрещена, пока результат предыдущей не сверен;
  - повреждённый журнал не даёт загрузки, а не «чинится» доверием к NVRAM.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbJournalFormat.hpp"
#include "HbResult.hpp"

namespace hb {

inline constexpr std::uint64_t kJournalProtocolSignature = 0x4C4E524A425348ULL; // "HBJRNL"

/// Состояние окна журнала по таблице 2.6.
enum class JournalWindowState : std::uint8_t {
  Uninitialized = 0,
  Consistent = 1,
  BeforeCommit = 2,
  AfterCommit = 3,
  Wrapped = 4,
  Corrupt = 5,
  TpmStateLost = 6,
};

const char* JournalWindowStateName(JournalWindowState state);

/// Кольцо в переменной NV+BS и справочная копия BS+RT.
class IJournalNv {
 public:
  virtual ~IJournalNv() = default;
  virtual HbResult<void> ReadRing(std::uint8_t* ring, std::size_t size) = 0;
  virtual HbResult<void> WriteRing(const std::uint8_t* ring, std::size_t size) = 0;
  virtual HbResult<void> ArchiveRing() = 0;
  virtual HbResult<void> WriteExport(const std::uint8_t* ring, std::size_t size) = 0;
};

/// Защищённый снимок в TPM NV (M10).
class IJournalSnapshotStore {
 public:
  virtual ~IJournalSnapshotStore() = default;
  virtual HbResult<void> Read(bool& defined, JournalSnapshot& snapshot) = 0;
  virtual HbResult<void> Write(const JournalSnapshot& snapshot) = 0;
};

/// Источник случайного идентификатора эпохи (энтропия принадлежит M10/TPM).
class IJournalEntropy {
 public:
  virtual ~IJournalEntropy() = default;
  virtual HbResult<void> FillEpoch(std::uint8_t (&epoch)[kJournalEpochSize]) = 0;
};

/// Измерение события в PCR 6 и TCG Event Log.
class IJournalMeasurement {
 public:
  virtual ~IJournalMeasurement() = default;
  virtual HbResult<void> Measure(std::uint64_t seq, const std::uint8_t* slot) = 0;
  virtual HbResult<void> CheckComplete() = 0;
};

/// Контракт M7 для остальных модулей изделия.
class IJournal {
 public:
  virtual ~IJournal() = default;
  virtual HbResult<void> Append(const JournalEvent& event) = 0;
  virtual HbResult<void> Verify() = 0;
  virtual HbResult<void> Export() = 0;
  virtual HbResult<void> CheckMeasurementComplete() {
    return HbResult<void>::Fail(HbError::TpmEventLogIncomplete);
  }
  virtual HbResult<void> StartNewEpoch(const JournalEvent&) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
};

/// Протокол DXE: M7 отдаёт журнал другим модулям.
struct JournalProtocol {
  std::uint64_t Signature;
  IJournal* Journal;
};

class JournalCore final : public IJournal {
 public:
  JournalCore(IJournalNv& nv, IJournalSnapshotStore& snapshot, IJournalEntropy& entropy,
              IJournalMeasurement& measurement)
      : nv_(nv), snapshotStore_(snapshot), entropy_(entropy), measurement_(measurement)
  {
  }

  /// Прочитать снимок и кольцо, классифицировать окно, при необходимости
  /// восстановить только последний слот из TPM и записать исправленное кольцо.
  HbResult<void> Verify() override;

  /// Добавить событие: проверить окно, зафиксировать снимок TPM, записать слот,
  /// сверить окно, затем измерить событие в PCR 6.
  HbResult<void> Append(const JournalEvent& event) override;

  /// Экспортировать справочную копию BS+RT (без NV) после проверки журнала.
  HbResult<void> Export() override;

  /// Проверить полноту TCG Event Log и Final Events перед закрытием TPM.
  HbResult<void> CheckMeasurementComplete() override;
  /// Только из сервисного маршрута M2 после проверки секрета выпуска.
  HbResult<void> StartNewEpoch(const JournalEvent& event) override;

  JournalWindowState State() const { return state_; }
  const JournalSnapshot& Snapshot() const { return snapshot_; }
  bool IsVerified() const { return verified_; }
  bool IsWriteBlocked() const { return writeBlocked_; }

 private:
  HbResult<void> CommitEvent(const JournalEvent& event);
  HbResult<void> VerifyWindow(const JournalSnapshot& snapshot, bool useTpmLastSlot) const;
  bool NextSlotPresent(const JournalSnapshot& snapshot) const;
  bool RingHasAnySlot() const;
  std::uint64_t HighestRingSeq() const;
  HbResult<void> ReadRing();
  HbResult<void> CommitSnapshot(const JournalSnapshot& snapshot);
  HbResult<void> VerifyCommittedRing(const JournalSnapshot& snapshot);

  IJournalNv& nv_;
  IJournalSnapshotStore& snapshotStore_;
  IJournalEntropy& entropy_;
  IJournalMeasurement& measurement_;

  std::uint8_t ring_[kJournalRingSize] = {};
  JournalSnapshot snapshot_ = {};
  JournalWindowState state_ = JournalWindowState::Uninitialized;
  bool verified_ = false;
  bool writeBlocked_ = false;
};

} // namespace hb

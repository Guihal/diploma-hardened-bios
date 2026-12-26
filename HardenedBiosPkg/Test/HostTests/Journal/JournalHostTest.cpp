/** @file
  Host-тесты M7 Journal (U5): формат слота, кольцо, цепочка, снимок TPM,
  автомат таблицы 2.6 и сценарии обрыва/отката.

  Ядро и формат собираются из тех же исходных файлов, что и в прошивке:
  второй копии логики нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
extern "C" {
#include <Uefi.h>
#include <Library/UnitTestLib.h>
#include <Library/DebugLib.h>
}

#include <cstddef>
#include <cstdint>

#include <HbJournalCore.hpp>

// Один исходник на прошивку и host-тест (правило двух поверхностей).
// Владелец журнальных исходников здесь — cpp: все файлы ядра перечислены
// включениями, INF содержит только JournalHostTest.cpp.
#include "../../Library/HbJournalCore/HbJournalFormat.cpp"
#include "../../Library/HbJournalCore/HbJournalCore.cpp"
#include "../../Library/HbJournalCore/JournalWindow.cpp"
#include "../../Library/HbJournalCore/JournalCommit.cpp"
#include "../../Library/HbJournalCore/JournalSnapshot.cpp"
#include "../../Library/HbJournalCore/JournalFields.cpp"

#define UNIT_TEST_NAME     "Hardened BIOS journal"
#define UNIT_TEST_VERSION  "0.1"

using namespace hb;

#include "JournalStorageFixture.hpp"
#include "JournalFixture.hpp"

namespace {
UNIT_TEST_STATUS EFIAPI RecoveryEpoch(UNIT_TEST_CONTEXT)
{
  Fixture fixture;
  JournalEvent start = MakeEvent(static_cast<std::uint16_t>(HbEventCode::SecurityJournalEpochStarted));
  start.subject = JournalSubject::ReleaseSecret;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_FALSE(fixture.core.StartNewEpoch(start).IsOk());
  fixture.nv.ring[kJournalRingHeaderSize] ^= 1;
  UT_ASSERT_FALSE(fixture.core.Verify().IsOk());
  UT_ASSERT_FALSE(fixture.core.StartNewEpoch(MakeEvent()).IsOk());
  fixture.nv.archiveFailure = true;
  UT_ASSERT_FALSE(fixture.core.StartNewEpoch(start).IsOk());
  UT_ASSERT_EQUAL(fixture.snapshots.writes, 2);
  fixture.nv.archiveFailure = false;
  const auto previous = fixture.snapshots.value;
  UT_ASSERT_TRUE(fixture.core.StartNewEpoch(start).IsOk());
  UT_ASSERT_EQUAL(fixture.measurement.measures, 3);
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, 0);
  UT_ASSERT_FALSE(Equal(fixture.snapshots.value.epoch, previous.epoch, kJournalEpochSize));
  UT_ASSERT_TRUE(fixture.nv.archive[kJournalRingHeaderSize] != previous.lastSlot[0]);
  UT_ASSERT_TRUE(JournalSlotErased(fixture.nv.ring + kJournalRingHeaderSize + kJournalSlotSize));
  DecodedJournalSlot first;
  UT_ASSERT_TRUE(DecodeJournalSlot(fixture.snapshots.value.lastSlot, first).IsOk());
  UT_ASSERT_EQUAL(first.code, start.code);
  UT_ASSERT_EQUAL(first.subject, JournalSubject::ReleaseSecret);
  // Сбой после фиксации снимка и до замены кольца.
  CopyJournalBytes(fixture.nv.ring, fixture.nv.archive, kJournalRingSize);
  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(JournalSlotErased(fixture.nv.ring + kJournalRingHeaderSize + kJournalSlotSize));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
SlotRoundTrip (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  JournalEvent event = MakeEvent(0x0102);
  const std::uint8_t result = 1;
  const char resource[] = "ESP:/EFI/Linux/hb.efi";
  UT_ASSERT_TRUE(AddJournalField(event, JournalFieldTag::Result, &result, 1).IsOk());
  UT_ASSERT_TRUE(AddJournalField(event, JournalFieldTag::ResourceName, resource,
                                 static_cast<std::uint8_t>(sizeof(resource) - 1)).IsOk());

  std::uint8_t epoch[kJournalEpochSize];
  std::uint8_t prev[kJournalHeadSize];
  for (std::size_t i = 0; i < sizeof(epoch); ++i) {
    epoch[i] = static_cast<std::uint8_t>(i + 1);
  }
  for (std::size_t i = 0; i < sizeof(prev); ++i) {
    prev[i] = static_cast<std::uint8_t>(0xA0 + i);
  }

  std::uint8_t slot[kJournalSlotSize] = {};
  UT_ASSERT_TRUE(EncodeJournalSlot(event, epoch, 7, prev, slot).IsOk());
  DecodedJournalSlot decoded;
  UT_ASSERT_TRUE(DecodeJournalSlot(slot, decoded).IsOk());
  UT_ASSERT_EQUAL(decoded.seq, static_cast<std::uint64_t>(7));
  UT_ASSERT_EQUAL(decoded.code, static_cast<std::uint16_t>(0x0102));
  UT_ASSERT_TRUE(decoded.subject == JournalSubject::Administrator);
  UT_ASSERT_TRUE(decoded.timeValid);
  UT_ASSERT_EQUAL(decoded.payloadSize, event.payloadSize);
  UT_ASSERT_TRUE(Equal(decoded.epoch, epoch, sizeof(epoch)));
  UT_ASSERT_TRUE(Equal(decoded.prevHead, prev, sizeof(prev)));
  UT_ASSERT_TRUE(Equal(decoded.payload, event.payload, event.payloadSize));

  std::uint16_t offset = 0;
  JournalFieldView field;
  UT_ASSERT_TRUE(NextJournalField(decoded.payload, decoded.payloadSize, offset, field).IsOk());
  UT_ASSERT_TRUE(field.tag == JournalFieldTag::Result && field.size == 1 && field.data[0] == 1);
  UT_ASSERT_TRUE(NextJournalField(decoded.payload, decoded.payloadSize, offset, field).IsOk());
  UT_ASSERT_TRUE(field.tag == JournalFieldTag::ResourceName);
  HbResult<bool> more = NextJournalField(decoded.payload, decoded.payloadSize, offset, field);
  UT_ASSERT_TRUE(more.IsOk());
  UT_ASSERT_FALSE(more.Value());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
SlotRejectsCorruption (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  JournalEvent event = MakeEvent();
  std::uint8_t epoch[kJournalEpochSize] = {};
  std::uint8_t prev[kJournalHeadSize] = {};
  std::uint8_t slot[kJournalSlotSize] = {};
  UT_ASSERT_TRUE(EncodeJournalSlot(event, epoch, 0, prev, slot).IsOk());
  DecodedJournalSlot decoded;

  slot[kSlotMagicOffset] ^= 0xFF;
  UT_ASSERT_FALSE(DecodeJournalSlot(slot, decoded).IsOk());

  UT_ASSERT_TRUE(EncodeJournalSlot(event, epoch, 0, prev, slot).IsOk());
  slot[kSlotVersionOffset] = 2;
  UT_ASSERT_FALSE(DecodeJournalSlot(slot, decoded).IsOk());

  UT_ASSERT_TRUE(EncodeJournalSlot(event, epoch, 0, prev, slot).IsOk());
  slot[kSlotSubjectOffset] = 0xFF;
  UT_ASSERT_FALSE(DecodeJournalSlot(slot, decoded).IsOk());

  UT_ASSERT_TRUE(EncodeJournalSlot(event, epoch, 0, prev, slot).IsOk());
  slot[kSlotFlagsOffset] = 0x80;
  UT_ASSERT_FALSE(DecodeJournalSlot(slot, decoded).IsOk());

  JournalEvent tooMuch = MakeEvent();
  std::uint8_t value[kJournalPayloadMax] = {};
  UT_ASSERT_FALSE(AddJournalField(tooMuch, JournalFieldTag::MediaId, value,
                                  static_cast<std::uint8_t>(sizeof(value))).IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
SnapshotRoundTripAndBounds (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  JournalSnapshot snapshot;
  snapshot.flags = 0;
  snapshot.seq = 129;
  snapshot.wb = 2;
  for (std::size_t i = 0; i < kJournalEpochSize; ++i) {
    snapshot.epoch[i] = static_cast<std::uint8_t>(i);
  }
  std::uint8_t encoded[kJournalSnapshotBytes] = {};
  EncodeJournalSnapshot(snapshot, encoded);

  JournalSnapshot decoded;
  UT_ASSERT_TRUE(DecodeJournalSnapshot(encoded, sizeof(encoded), decoded).IsOk());
  UT_ASSERT_EQUAL(decoded.seq, snapshot.seq);
  UT_ASSERT_EQUAL(decoded.wb, snapshot.wb);
  UT_ASSERT_TRUE(Equal(decoded.epoch, snapshot.epoch, kJournalEpochSize));

  UT_ASSERT_FALSE(DecodeJournalSnapshot(encoded, sizeof(encoded) - 1, decoded).IsOk());
  encoded[kSnapshotFlagsOffset] = 0x80;
  UT_ASSERT_FALSE(DecodeJournalSnapshot(encoded, sizeof(encoded), decoded).IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
FirstAppendCreatesEpoch (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::Uninitialized);

  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_EQUAL(fixture.entropy.calls, 1);
  UT_ASSERT_EQUAL(fixture.measurement.measures, 1);
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, static_cast<std::uint64_t>(0));
  UT_ASSERT_EQUAL(fixture.core.Snapshot().wb, static_cast<std::uint64_t>(0));
  UT_ASSERT_FALSE(fixture.core.Snapshot().IsEmpty());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::Consistent);

  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(fixture.core.Export().IsOk());
  UT_ASSERT_EQUAL(fixture.nv.exports, 1);
  UT_ASSERT_TRUE(Equal(fixture.nv.ring, fixture.nv.exported, kJournalRingSize));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
LastSlotIsRecoveredFromTpm (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  const JournalSnapshot before = fixture.core.Snapshot();

  // Порча последнего слота в NVRAM: остальные живы, TPM подтверждает последний.
  fixture.nv.ring[kJournalRingHeaderSize + kJournalSlotSize + 3] ^= 0x5A;
  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::AfterCommit);
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, before.seq);

  // Восстановленное кольцо снова проходит точную сверку.
  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::Consistent);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
EarlierSlotCorruptionIsNotTrusted (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());

  fixture.nv.ring[kJournalRingHeaderSize + 1] ^= 0x5A; // старейший живой слот
  HbResult<void> result = fixture.core.Verify();
  UT_ASSERT_FALSE(result.IsOk());
  UT_ASSERT_EQUAL(static_cast<std::uint32_t>(result.Error()),
                  static_cast<std::uint32_t>(HbError::JournalCorrupt));
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::Corrupt);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
NvramRollbackAgainstTpmIsRejected (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  const JournalSnapshot first = fixture.core.Snapshot();
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());

  fixture.snapshots.value = first; // откат TPM-снимка на две записи назад
  HbResult<void> result = fixture.core.Verify();
  UT_ASSERT_FALSE(result.IsOk());
  UT_ASSERT_EQUAL(static_cast<std::uint32_t>(result.Error()),
                  static_cast<std::uint32_t>(HbError::TpmAnchorMismatch));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
CrashBeforeSnapshotKeepsOldWindow (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  const JournalSnapshot before = fixture.core.Snapshot();

  // Кольцо содержит следующий слот, снимок TPM остался прежним.
  JournalEvent next = MakeEvent();
  std::uint8_t slot[kJournalSlotSize] = {};
  UT_ASSERT_TRUE(EncodeJournalSlot(next, before.epoch, before.seq + 1, before.head, slot).IsOk());
  for (std::size_t i = 0; i < kJournalSlotSize; ++i) {
    fixture.nv.ring[kJournalRingHeaderSize +
                    static_cast<std::size_t>((before.seq + 1) % kJournalSlotCount) * kJournalSlotSize + i] = slot[i];
  }

  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::BeforeCommit);
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, before.seq);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
SnapshotWriteFailurePreservesOldWindow (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  const JournalSnapshot before = fixture.core.Snapshot();
  const std::uint8_t ringBefore[kJournalSlotSize] = {};
  (void)ringBefore;

  fixture.snapshots.failNextWrite = true;
  UT_ASSERT_FALSE(fixture.core.Append(MakeEvent()).IsOk());

  // Новый запуск: снимок и кольцо остались прежними.
  Fixture reboot;
  reboot.snapshots = fixture.snapshots;
  reboot.nv = fixture.nv;
  UT_ASSERT_TRUE(reboot.core.Verify().IsOk());
  UT_ASSERT_EQUAL(reboot.core.Snapshot().seq, before.seq);
  UT_ASSERT_TRUE(reboot.core.State() == JournalWindowState::Consistent);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
RingWriteFailureRecoversFromTpm (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());

  fixture.nv.failNextWrite = true;
  UT_ASSERT_FALSE(fixture.core.Append(MakeEvent()).IsOk());

  // После перезапуска последний слот подставляется из уже зафиксированного снимка.
  Fixture reboot;
  reboot.nv = fixture.nv;
  reboot.snapshots = fixture.snapshots;
  UT_ASSERT_TRUE(reboot.core.Verify().IsOk());
  UT_ASSERT_TRUE(reboot.core.State() == JournalWindowState::AfterCommit);
  UT_ASSERT_TRUE(reboot.core.Verify().IsOk());
  UT_ASSERT_TRUE(reboot.core.State() == JournalWindowState::Consistent);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
LostTpmStateIsNotTrusted (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  fixture.snapshots.defined = false;

  HbResult<void> result = fixture.core.Verify();
  UT_ASSERT_FALSE(result.IsOk());
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::TpmStateLost);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
MeasurementFailureDoesNotUndoCommit (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  fixture.measurement.failNext = true;
  HbResult<void> result = fixture.core.Append(MakeEvent());
  UT_ASSERT_FALSE(result.IsOk());
  UT_ASSERT_EQUAL(static_cast<std::uint32_t>(result.Error()),
                  static_cast<std::uint32_t>(HbError::TpmEventLogIncomplete));
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, static_cast<std::uint64_t>(1));

  Fixture reboot;
  reboot.nv = fixture.nv;
  reboot.snapshots = fixture.snapshots;
  UT_ASSERT_TRUE(reboot.core.Verify().IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
RingWrapsAndKeepsWindow (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  for (int i = 0; i < 130; ++i) {
    UT_ASSERT_TRUE(fixture.core.Append(MakeEvent()).IsOk());
  }
  UT_ASSERT_EQUAL(fixture.core.Snapshot().seq, static_cast<std::uint64_t>(129));
  UT_ASSERT_EQUAL(fixture.core.Snapshot().wb, static_cast<std::uint64_t>(2));
  UT_ASSERT_TRUE(fixture.core.State() == JournalWindowState::Wrapped);
  UT_ASSERT_TRUE(fixture.core.Verify().IsOk());

  // Старейший живой слот испорчен: это уже не восстановимо снимком.
  fixture.nv.ring[kJournalRingHeaderSize + 2 * kJournalSlotSize + 5] ^= 0x5A;
  UT_ASSERT_FALSE(fixture.core.Verify().IsOk());
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
MeasurementCompletenessIsChecked (
  IN UNIT_TEST_CONTEXT Context
  )
{
  (void)Context;
  Fixture fixture;
  UT_ASSERT_TRUE(fixture.core.CheckMeasurementComplete().IsOk());
  fixture.measurement.checkFails = true;
  UT_ASSERT_FALSE(fixture.core.CheckMeasurementComplete().IsOk());
  const auto append = fixture.core.Append(MakeEvent());
  UT_ASSERT_EQUAL(append.Error(), HbError::TpmEventLogIncomplete);
  UT_ASSERT_TRUE(fixture.core.IsWriteBlocked());
  UT_ASSERT_FALSE(fixture.core.Append(MakeEvent()).IsOk());
  UT_ASSERT_EQUAL(fixture.measurement.measures, 1);
  UT_ASSERT_EQUAL(fixture.measurement.checks, 3);
  return UNIT_TEST_PASSED;
}

} // namespace

EFI_STATUS
EFIAPI
UefiTestMain (
  VOID
  )
{
  EFI_STATUS             Status;
  UNIT_TEST_FRAMEWORK_HANDLE Framework;
  UNIT_TEST_SUITE_HANDLE FormatSuite;
  UNIT_TEST_SUITE_HANDLE RecoverySuite;

  Framework = NULL;
  DEBUG((DEBUG_INFO, "%a v%a\n", UNIT_TEST_NAME, UNIT_TEST_VERSION));

  Status = InitUnitTestFramework(&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR(Status)) {
    DEBUG((DEBUG_ERROR, "InitUnitTestFramework: %r\n", Status));
    return Status;
  }
  if (EFI_ERROR(CreateUnitTestSuite(&FormatSuite, Framework, "Journal format", "Journal.Format", NULL, NULL)) ||
      EFI_ERROR(CreateUnitTestSuite(&RecoverySuite, Framework, "Journal recovery", "Journal.Recovery", NULL, NULL))) {
    FreeUnitTestFramework(Framework);
    return EFI_OUT_OF_RESOURCES;
  }

  AddTestCase(FormatSuite, "slot round-trip", "SlotRoundTrip", SlotRoundTrip, NULL, NULL, NULL);
  AddTestCase(FormatSuite, "slot rejects corruption", "SlotCorrupt", SlotRejectsCorruption, NULL, NULL, NULL);
  AddTestCase(FormatSuite, "snapshot round-trip and bounds", "Snapshot", SnapshotRoundTripAndBounds, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "archive before epoch switch", "Epoch", RecoveryEpoch, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "first append creates epoch", "FirstAppend", FirstAppendCreatesEpoch, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "last slot from TPM", "LastSlot", LastSlotIsRecoveredFromTpm, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "earlier corruption is not trusted", "EarlierSlot", EarlierSlotCorruptionIsNotTrusted, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "NVRAM rollback rejected", "Rollback", NvramRollbackAgainstTpmIsRejected, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "crash before snapshot", "BeforeCommit", CrashBeforeSnapshotKeepsOldWindow, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "snapshot write failure", "SnapshotWrite", SnapshotWriteFailurePreservesOldWindow, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "ring write failure", "RingWrite", RingWriteFailureRecoversFromTpm, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "lost TPM state", "TpmLost", LostTpmStateIsNotTrusted, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "measurement failure", "Measurement", MeasurementFailureDoesNotUndoCommit, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "ring wraps", "Wrap", RingWrapsAndKeepsWindow, NULL, NULL, NULL);
  AddTestCase(RecoverySuite, "measurement completeness", "CheckComplete", MeasurementCompletenessIsChecked, NULL, NULL, NULL);

  Status = RunAllTestSuites(Framework);
  FreeUnitTestFramework(Framework);
  return Status;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  return UefiTestMain();
}

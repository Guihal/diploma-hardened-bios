// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

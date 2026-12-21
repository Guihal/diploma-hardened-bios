// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

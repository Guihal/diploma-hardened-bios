// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
  return UNIT_TEST_PASSED;
}
} // namespace

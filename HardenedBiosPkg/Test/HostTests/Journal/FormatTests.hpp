// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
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
} // namespace

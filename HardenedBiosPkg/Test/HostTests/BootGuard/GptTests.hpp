// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <HbErrors.hpp>

#include "GptFixture.hpp"

namespace {

inline void SealHeader(std::uint8_t* sector)
{
  Put32(sector + 16, 0);
  Put32(sector + 16, hb::bootguard::Crc32(sector, 92));
}

UNIT_TEST_STATUS EFIAPI AcceptsValidGptPair(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  UT_ASSERT_EQUAL(fixture.VerifyPair(), hb::HbError::None);
  UT_ASSERT_EQUAL(hb::bootguard::Crc32("123456789", 9), 0xCBF43926u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsBadGptSignature(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  fixture.primaryHeader[0] = 'X';
  const auto result = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                              fixture.primaryEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Primary,
                                              fixture.diskLastLba);
  UT_ASSERT_FALSE(result.IsOk());
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsBadHeaderCrc(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  fixture.primaryHeader[16] ^= 0xFF;
  const auto result = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                              fixture.primaryEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Primary,
                                              fixture.diskLastLba);
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsBadEntriesCrc(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  fixture.primaryEntries[56] ^= 0xFF; // имя записи: разобранные поля не меняются
  const auto result = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                              fixture.primaryEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Primary,
                                              fixture.diskLastLba);
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongMyLba(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  Put64(fixture.primaryHeader + 24, 2);
  SealHeader(fixture.primaryHeader);
  const auto result = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                              fixture.primaryEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Primary,
                                              fixture.diskLastLba);
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongAlternateLba(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  Put64(fixture.backupHeader + 32, 2);
  SealHeader(fixture.backupHeader);
  const auto result = hb::bootguard::ParseGpt(fixture.backupHeader, kSector,
                                              fixture.backupEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Backup,
                                              fixture.diskLastLba);
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMismatchedDiskGuid(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  fixture.backupHeader[56] ^= 0xFF;
  SealHeader(fixture.backupHeader);
  UT_ASSERT_EQUAL(fixture.VerifyPair(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMismatchedEntries(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  Put64(fixture.backupEntries + kEntrySize + 32, 150); // firstLba второй записи в границах
  Put32(fixture.backupHeader + 88, hb::bootguard::Crc32(fixture.backupEntries, kEntriesBytes));
  SealHeader(fixture.backupHeader);
  UT_ASSERT_EQUAL(fixture.VerifyPair(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsEntryBeyondDisk(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  Put64(fixture.primaryEntries + 32, kDiskLastLba);
  Put64(fixture.primaryEntries + 40, kDiskLastLba);
  Put32(fixture.primaryHeader + 88, hb::bootguard::Crc32(fixture.primaryEntries, kEntriesBytes));
  SealHeader(fixture.primaryHeader);
  const auto result = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                              fixture.primaryEntries, kEntriesBytes,
                                              hb::bootguard::GptCopy::Primary,
                                              fixture.diskLastLba);
  UT_ASSERT_EQUAL(result.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI FindsSingleEsp(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  const auto primary = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                               fixture.primaryEntries, kEntriesBytes,
                                               hb::bootguard::GptCopy::Primary,
                                               fixture.diskLastLba);
  UT_ASSERT_TRUE(primary.IsOk());
  const auto esp = hb::bootguard::FindEspPartition(primary.Value());
  UT_ASSERT_TRUE(esp.IsOk());
  UT_ASSERT_EQUAL(static_cast<int>(esp.Value()), 0);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsTwoEspPartitions(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  DiskFixture::WritePartition(fixture.primaryEntries, 2, kEspType, 201, 300);
  Put32(fixture.primaryHeader + 88, hb::bootguard::Crc32(fixture.primaryEntries, kEntriesBytes));
  SealHeader(fixture.primaryHeader);
  const auto primary = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                               fixture.primaryEntries, kEntriesBytes,
                                               hb::bootguard::GptCopy::Primary,
                                               fixture.diskLastLba);
  UT_ASSERT_TRUE(primary.IsOk());
  const auto esp = hb::bootguard::FindEspPartition(primary.Value());
  UT_ASSERT_EQUAL(esp.Error(), hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMissingEspPartition(UNIT_TEST_CONTEXT)
{
  DiskFixture fixture;
  std::memset(fixture.primaryEntries, 0, kEntrySize);
  Put32(fixture.primaryHeader + 88, hb::bootguard::Crc32(fixture.primaryEntries, kEntriesBytes));
  SealHeader(fixture.primaryHeader);
  const auto primary = hb::bootguard::ParseGpt(fixture.primaryHeader, kSector,
                                               fixture.primaryEntries, kEntriesBytes,
                                               hb::bootguard::GptCopy::Primary,
                                               fixture.diskLastLba);
  UT_ASSERT_TRUE(primary.IsOk());
  const auto esp = hb::bootguard::FindEspPartition(primary.Value());
  UT_ASSERT_EQUAL(esp.Error(), hb::HbError::BootDeviceUnavailable);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsProtectiveMbr(UNIT_TEST_CONTEXT)
{
  std::uint8_t mbr[kSector] {};
  mbr[446 + 4] = 0xEE;
  Put32(mbr + 446 + 8, 1);
  Put32(mbr + 446 + 12, static_cast<std::uint32_t>(kDiskLastLba));
  mbr[510] = 0x55;
  mbr[511] = 0xAA;
  UT_ASSERT_EQUAL(hb::bootguard::VerifyProtectiveMbr(mbr, kDiskLastLba), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsBadProtectiveMbr(UNIT_TEST_CONTEXT)
{
  std::uint8_t mbr[kSector] {};
  mbr[446 + 4] = 0xEE;
  Put32(mbr + 446 + 8, 1);
  Put32(mbr + 446 + 12, static_cast<std::uint32_t>(kDiskLastLba));
  mbr[510] = 0x55;
  mbr[511] = 0xAA;

  std::uint8_t wrongType[kSector];
  std::memcpy(wrongType, mbr, kSector);
  wrongType[446 + 4] = 0x83;
  UT_ASSERT_EQUAL(hb::bootguard::VerifyProtectiveMbr(wrongType, kDiskLastLba),
                  hb::HbError::BootRecordsMismatch);

  std::uint8_t wrongSize[kSector];
  std::memcpy(wrongSize, mbr, kSector);
  Put32(wrongSize + 446 + 12, 10);
  UT_ASSERT_EQUAL(hb::bootguard::VerifyProtectiveMbr(wrongSize, kDiskLastLba),
                  hb::HbError::BootRecordsMismatch);

  std::uint8_t noSignature[kSector];
  std::memcpy(noSignature, mbr, kSector);
  noSignature[510] = 0;
  UT_ASSERT_EQUAL(hb::bootguard::VerifyProtectiveMbr(noSignature, kDiskLastLba),
                  hb::HbError::BootRecordsMismatch);
  return UNIT_TEST_PASSED;
}

} // namespace

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <HbErrors.hpp>

#include "../../../Modules/M2DxeIntegrity/DxeIntegrityCore.hpp"
#include "DxeFvFixture.hpp"

namespace {

hb::HbError DxeError(const fixture::Volume& volume)
{
  return hb::VerifyDxeFv(fixture::Input(volume)).Error();
}

hb::HbError StructureError(const fixture::Volume& volume)
{
  return hb::VerifyDxeFvStructure(fixture::Input(volume)).Error();
}

fixture::Volume ReferenceVolume()
{
  return fixture::MakeVolume(0x10000, {
      fixture::MakeFile(0x10, 0x07, 0x120),
      fixture::MakeFile(0x30, 0x09, 0x60),
      fixture::MakeFile(0x50, 0x02, 0x40),
  });
}

UNIT_TEST_STATUS EFIAPI AcceptsReferenceVolume(UNIT_TEST_CONTEXT)
{
  const fixture::Volume volume = ReferenceVolume();
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::None);
  UT_ASSERT_EQUAL(DxeError(volume), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongRangeOffset(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges[1].offset += 8;
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongRangeLength(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges[2].length -= 1;
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMissingRangeEntry(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges.pop_back();
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsExtraRangeEntry(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges.push_back(volume.ranges.back());
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsOverlappingRanges(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges[1].offset = volume.ranges[0].offset;
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsRangeBeyondVolume(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.ranges[2].length = volume.bytes.size();
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDuplicateGuid(UNIT_TEST_CONTEXT)
{
  std::vector<fixture::FileSpec> files = {
      fixture::MakeFile(0x10, 0x07, 0x40),
      fixture::MakeFile(0x10, 0x07, 0x40),
  };
  const fixture::Volume volume = fixture::MakeVolume(0x10000, files);
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDeletedFileState(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  // При erase polarity 1 логический бит EFI_FILE_DELETED сбрасывается в 0.
  volume.bytes[volume.ranges[1].offset + 23] &= static_cast<std::uint8_t>(~0x10);
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsCorruptVolumeHeader(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.bytes[40] ^= 0xFF; // сигнатура _FVH
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsHeaderLengthMismatch(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  fixture::WriteU64(volume.bytes, 32, volume.bytes.size() + 8);
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsJunkInFreeTail(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.bytes.back() = 0x00; // хвост обязан быть стёрт целиком
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::DxeFvStructure);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsChangedBodyByte(UNIT_TEST_CONTEXT)
{
  fixture::Volume volume = ReferenceVolume();
  volume.bytes[volume.ranges[1].offset + fixture::kFfsHeaderSize + 3] ^= 0x01;
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::None); // структура цела
  UT_ASSERT_EQUAL(DxeError(volume), hb::HbError::DxeFileModified);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsEachWrongDigest(UNIT_TEST_CONTEXT)
{
  for (int field = 0; field < 3; ++field) {
    fixture::Volume volume = ReferenceVolume();
    hb::DigestTriple& digest = volume.ranges[0].digest;
    if (field == 0) {
      digest.sha256.bytes[0] ^= 0x01;
    } else if (field == 1) {
      digest.sha512.bytes[0] ^= 0x01;
    } else {
      digest.streebog256.bytes[0] ^= 0x01;
    }
    UT_ASSERT_EQUAL(DxeError(volume), hb::HbError::DxeFileModified);
  }
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsChangedHeaderByte(UNIT_TEST_CONTEXT)
{
  // Заголовок FFS входит в диапазон: правка GUID с исправленной контрольной
  // суммой проходит структуру, но меняет дайджест диапазона.
  fixture::Volume volume = ReferenceVolume();
  const std::size_t offset = volume.ranges[0].offset;
  volume.bytes[offset] ^= 0x01;
  fixture::RecomputeHeaderChecksum(volume, offset);
  UT_ASSERT_EQUAL(StructureError(volume), hb::HbError::None);
  UT_ASSERT_EQUAL(DxeError(volume), hb::HbError::DxeFileModified);
  return UNIT_TEST_PASSED;
}

} // namespace

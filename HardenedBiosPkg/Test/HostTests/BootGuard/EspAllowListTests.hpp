// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <cstring>

#include <HbErrors.hpp>

#include "../../../Modules/M5BootGuard/BootGuardCore.hpp"

namespace {

constexpr const char* kUkiPath = "/EFI/Linux/hb-linux.efi";

hb::EspEntry Expected(hb::EspEntryKind kind, std::uint64_t attributes, const char* path)
{
  hb::EspEntry entry {};
  entry.kind = kind;
  entry.attributes = attributes;
  std::strncpy(entry.path, path, hb::kMaxManifestPath - 1);
  return entry;
}

hb::bootguard::EspItem Actual(hb::bootguard::EspItemKind kind, std::uint64_t attributes,
                              const char* path)
{
  return {kind, attributes, path};
}

struct EspFixture {
  hb::EspEntry expected[4];
  hb::bootguard::EspItem actual[8];
  std::size_t expectedCount = 4;
  std::size_t actualCount = 4;

  EspFixture()
  {
    expected[0] = Expected(hb::EspEntryKind::Directory, hb::kEfiFileDirectory, "/EFI");
    expected[1] = Expected(hb::EspEntryKind::Directory, hb::kEfiFileDirectory, "/EFI/Linux");
    expected[2] = Expected(hb::EspEntryKind::File, 0x20, kUkiPath);
    expected[3] = Expected(hb::EspEntryKind::File, 0x01, "/loader/random-seed");
    actual[0] = Actual(hb::bootguard::EspItemKind::Directory, hb::kEfiFileDirectory, "/EFI");
    actual[1] = Actual(hb::bootguard::EspItemKind::Directory, hb::kEfiFileDirectory, "/EFI/Linux");
    actual[2] = Actual(hb::bootguard::EspItemKind::File, 0x20, kUkiPath);
    actual[3] = Actual(hb::bootguard::EspItemKind::File, 0x01, "/loader/random-seed");
  }

  hb::HbError Match() const
  {
    return hb::bootguard::MatchEspEntries(expected, expectedCount, actual, actualCount, kUkiPath);
  }
};

UNIT_TEST_STATUS EFIAPI AcceptsExactAllowList(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::None);
  // FAT не различает регистр: путь из прошивки может быть в другом регистре.
  fixture.actual[1].path = "/efi/linux";
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::None);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsExtraItem(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actual[4] = Actual(hb::bootguard::EspItemKind::File, 0x20, "/EFI/BOOT/BOOTX64.EFI");
  fixture.actualCount = 5;
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsMissingDirectory(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  // Есть EFI, UKI и random-seed, нет каталога /EFI/Linux.
  fixture.actualCount = 3;
  fixture.actual[1] = Actual(hb::bootguard::EspItemKind::File, 0x20, kUkiPath);
  fixture.actual[2] = Actual(hb::bootguard::EspItemKind::File, 0x01, "/loader/random-seed");
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ReportsMissingUki(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actualCount = 3;
  fixture.actual[2] = fixture.actual[3]; // каталоги и random-seed, UKI нет
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootUkiMissing);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongAttributes(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actual[3].attributes = 0x21; // манифест: 0x01
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsWrongKind(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actual[0].kind = hb::bootguard::EspItemKind::File;
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDuplicateActual(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actual[3] = fixture.actual[2];
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsNonCanonicalActual(UNIT_TEST_CONTEXT)
{
  EspFixture fixture;
  fixture.actual[1].path = "/EFI/../Linux";
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  fixture.actual[1].path = "/EFI//Linux";
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  fixture.actual[1].path = "/EFI/Linux/";
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ExtraWinsOverMissingUki(UNIT_TEST_CONTEXT)
{
  // Порядок отказов: лишний элемент (04) раньше отсутствующего UKI (05).
  EspFixture fixture;
  fixture.actualCount = 2;
  fixture.actual[2] = Actual(hb::bootguard::EspItemKind::File, 0x20, "/extra");
  fixture.actualCount = 3;
  UT_ASSERT_EQUAL(fixture.Match(), hb::HbError::BootEspMismatch);
  return UNIT_TEST_PASSED;
}

} // namespace

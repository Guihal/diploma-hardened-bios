// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <cstring>

#include "HbManifestFields.hpp"
#include "../../../Modules/M6ImageGate/M6ImageGateCore.hpp"

namespace {

hb::DigestTriple Triple(std::uint8_t sha256, std::uint8_t sha512, std::uint8_t streebog)
{
  hb::DigestTriple digest {};
  std::memset(digest.sha256.bytes, sha256, sizeof(digest.sha256.bytes));
  std::memset(digest.sha512.bytes, sha512, sizeof(digest.sha512.bytes));
  std::memset(digest.streebog256.bytes, streebog, sizeof(digest.streebog256.bytes));
  return digest;
}

UNIT_TEST_STATUS EFIAPI AcceptsFirmwareVolume(UNIT_TEST_CONTEXT)
{
  // Модуль прошивки: дайджест UKI к нему не применяется.
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::FirmwareVolume, true, Triple(1, 2, 3),
                         Triple(9, 9, 9)),
                  hb::m6::GateAction::Allow);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsNonImage(UNIT_TEST_CONTEXT)
{
  // Нет буфера — не образ; подпись и содержимое проверять нечего.
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, false, Triple(1, 2, 3),
                         Triple(9, 9, 9)),
                  hb::m6::GateAction::Allow);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsMatchingUki(UNIT_TEST_CONTEXT)
{
  const hb::DigestTriple uki = Triple(0xA1, 0xB2, 0xC3);
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, uki, uki),
                  hb::m6::GateAction::Allow);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSha256Mismatch(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(1, 2, 3),
                         Triple(4, 2, 3)),
                  hb::m6::GateAction::DenyUkiDigest);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsSha512Mismatch(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(1, 2, 3),
                         Triple(1, 4, 3)),
                  hb::m6::GateAction::DenyUkiDigest);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsStreebogMismatch(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(1, 2, 3),
                         Triple(1, 2, 4)),
                  hb::m6::GateAction::DenyUkiDigest);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsZeroManifestDigest(UNIT_TEST_CONTEXT)
{
  // Нулевой дайджест = UKI не описан в манифесте; это не разрешение.
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(0, 0, 0),
                         Triple(1, 2, 3)),
                  hb::m6::GateAction::DenyManifest);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsZeroActualDigest(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(1, 2, 3),
                         Triple(0, 0, 0)),
                  hb::m6::GateAction::DenyUkiDigest);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsBothZero(UNIT_TEST_CONTEXT)
{
  // Оба нулевые: манифест не описывает UKI, а не «совпало».
  UT_ASSERT_EQUAL(hb::m6::Decide(hb::m6::ImageOrigin::External, true, Triple(0, 0, 0),
                         Triple(0, 0, 0)),
                  hb::m6::GateAction::DenyManifest);
  return UNIT_TEST_PASSED;
}

} // namespace

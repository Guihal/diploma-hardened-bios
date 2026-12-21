// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
STATIC
UNIT_TEST_STATUS
EFIAPI
EventCatalogIsConsistent(
  IN UNIT_TEST_CONTEXT Context
  )
{
  std::size_t count = 0;
  const EventInfo* catalog = EventCatalog(count);
  UT_ASSERT_TRUE(catalog != nullptr);
  UT_ASSERT_TRUE(count > 0);
  for (std::size_t i = 0; i < count; ++i) {
    UT_ASSERT_TRUE(catalog[i].name != nullptr);
    UT_ASSERT_TRUE(catalog[i].name[0] != '\0');
    UT_ASSERT_TRUE(static_cast<std::uint8_t>(catalog[i].severity)
                   <= static_cast<std::uint8_t>(EventSeverity::Debug));
    const HbResult<EventInfo> lookup = LookupEvent(static_cast<std::uint16_t>(catalog[i].code));
    UT_ASSERT_TRUE(lookup.IsOk());
    UT_ASSERT_EQUAL(static_cast<std::uint16_t>(lookup.Value().code),
                    static_cast<std::uint16_t>(catalog[i].code));
    for (std::size_t j = i + 1; j < count; ++j) {
      UT_ASSERT_TRUE(catalog[i].code != catalog[j].code);
    }
  }
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
EventLookupKnownAndUnknown(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const HbResult<EventInfo> known = LookupEvent(static_cast<std::uint16_t>(HbEventCode::AuthLoginFailure));
  UT_ASSERT_TRUE(known.IsOk());
  UT_ASSERT_TRUE(std::strcmp(known.Value().name, "Неуспешная попытка входа") == 0);
  UT_ASSERT_TRUE(known.Value().table == GostEventTable::Authentication);
  UT_ASSERT_TRUE(known.Value().severity == EventSeverity::High);

  const HbResult<EventInfo> unknown = LookupEvent(0xFFFF);
  UT_ASSERT_FALSE(unknown.IsOk());
  UT_ASSERT_EQUAL(Code(unknown.Error()), Code(HbError::EventUnknown));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ErrorTableIsComplete(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const auto last = static_cast<std::uint16_t>(HbError::InvalidArgument);
  for (std::uint16_t value = 0; value <= last; ++value) {
    const HbError error = static_cast<HbError>(value);
    const char* code = HbErrorCode(error);
    const char* text = HbErrorText(error);
    UT_ASSERT_TRUE(code != nullptr && code[0] != '\0');
    UT_ASSERT_TRUE(text != nullptr && text[0] != '\0');
    const bool productCode = std::strncmp(code, "HB-", 3) == 0;
    UT_ASSERT_TRUE(productCode == IsProductError(error));
    UT_ASSERT_TRUE(IsProductError(error) == (value != 0 && value <= static_cast<std::uint16_t>(HbError::SecureBootEnrollConflict)));
  }
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::SecDigestMismatch), "HB-SEC-01") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::JournalCorrupt), "HB-JRN-01") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::TpmBankMismatch), "HB-TPM-03") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::BootUkiDigestMismatch), "HB-BOOT-02") == 0);
  UT_ASSERT_TRUE(std::strcmp(HbErrorCode(HbError::SecureBootEnrollConflict), "HB-SB-01") == 0);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ResultCarriesValueOrError(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const HbResult<int> ok = HbResult<int>::Ok(42);
  UT_ASSERT_TRUE(ok.IsOk());
  UT_ASSERT_EQUAL(ok.Value(), 42);
  UT_ASSERT_EQUAL(ok.ValueOr(7), 42);

  const HbResult<int> failed = HbResult<int>::Fail(HbError::ManifestBadMagic);
  UT_ASSERT_FALSE(failed.IsOk());
  UT_ASSERT_EQUAL(Code(failed.Error()), Code(HbError::ManifestBadMagic));
  UT_ASSERT_EQUAL(failed.ValueOr(7), 7);

  const HbResult<void> done = HbResult<void>::Ok();
  UT_ASSERT_TRUE(done.IsOk());
  const HbResult<void> undone = HbResult<void>::Fail(HbError::TpmUnavailable);
  UT_ASSERT_FALSE(undone.IsOk());
  UT_ASSERT_EQUAL(Code(undone.Error()), Code(HbError::TpmUnavailable));
  return UNIT_TEST_PASSED;
}
} // namespace

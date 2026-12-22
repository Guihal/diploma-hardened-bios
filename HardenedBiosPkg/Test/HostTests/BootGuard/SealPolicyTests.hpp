// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include "../../../Modules/M5BootGuard/BootGuardCore.hpp"

namespace {

using hb::bootguard::DecideSeal;
using hb::bootguard::SealDecision;

// Экспорт и Lock успешны: запуск разрешён.
UNIT_TEST_STATUS EFIAPI SealProceedsOnSuccess(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(true, true, true), (int)SealDecision::Proceed);
  return UNIT_TEST_PASSED;
}

// Справочная копия не записана, но журнал проверен: предупреждение, не останов.
UNIT_TEST_STATUS EFIAPI SealWarnsWhenCopyFails(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(false, true, true), (int)SealDecision::WarnExportFailed);
  return UNIT_TEST_PASSED;
}

// Основная запись не подтверждена: запуск запрещён.
UNIT_TEST_STATUS EFIAPI SealHaltsOnCorruptJournal(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(false, false, true), (int)SealDecision::HaltJournalCorrupt);
  return UNIT_TEST_PASSED;
}

// Неподтверждённый журнал важнее неудачи Lock: нельзя опираться на закрытие TPM.
UNIT_TEST_STATUS EFIAPI SealCorruptJournalBeatsLockFailure(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(false, false, false), (int)SealDecision::HaltJournalCorrupt);
  return UNIT_TEST_PASSED;
}

// Отказ Lock запрещает запуск даже при успешном экспорте.
UNIT_TEST_STATUS EFIAPI SealHaltsWhenLockFails(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(true, true, false), (int)SealDecision::HaltTpmUnavailable);
  return UNIT_TEST_PASSED;
}

// Отказ Lock запрещает запуск и после успешной проверки журнала.
UNIT_TEST_STATUS EFIAPI SealHaltsWhenVerifiedButLockFails(UNIT_TEST_CONTEXT)
{
  UT_ASSERT_EQUAL((int)DecideSeal(false, true, false), (int)SealDecision::HaltTpmUnavailable);
  return UNIT_TEST_PASSED;
}

} // namespace

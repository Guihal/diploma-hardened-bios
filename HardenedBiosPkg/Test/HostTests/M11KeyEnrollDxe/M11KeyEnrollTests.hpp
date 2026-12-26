// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <cstring>

#include "HbManifestFormat.hpp"
#include "HbVaultFormat.hpp"
#include "../../../Modules/M11KeyEnrollDxe/M11KeyEnrollCore.hpp"

namespace {

using hb::m11::Action;
using hb::m11::DecideEnroll;
using hb::m11::EnrollInput;
using hb::m11::EnrollPlan;
using hb::m11::FlagState;
using hb::m11::KeyState;
using hb::m11::KeyStateOf;
using hb::m11::KeyView;
using hb::m11::ManifestKeysUsable;
using hb::m11::Phase;
using hb::m11::PhaseFromVault;
using hb::SecureBootKey;
using hb::SecureBootKeys;
using hb::KeyBlob;

hb::KeyBlob Blob(std::uint8_t fill, std::uint32_t size)
{
  hb::KeyBlob blob {};
  blob.size = size;
  for (std::uint32_t i = 0; i < size && i < hb::kMaxKeyBlob; ++i) {
    blob.data[i] = fill;
  }
  return blob;
}

hb::KeyBlob& Slot(hb::SecureBootKeys& keys, SecureBootKey key)
{
  switch (key) {
    case SecureBootKey::Pk: return keys.pk;
    case SecureBootKey::Kek: return keys.kek;
    case SecureBootKey::Db: return keys.db;
    case SecureBootKey::Dbt: return keys.dbt;
    case SecureBootKey::Dbx: return keys.dbx;
  }
  return keys.pk;
}

/// Эталон манифеста: все пять записей непусты и различны.
hb::SecureBootKeys ExpectedKeys()
{
  hb::SecureBootKeys keys {};
  Slot(keys, SecureBootKey::Pk) = Blob(0x01, 8);
  Slot(keys, SecureBootKey::Kek) = Blob(0x02, 8);
  Slot(keys, SecureBootKey::Db) = Blob(0x03, 8);
  Slot(keys, SecureBootKey::Dbt) = Blob(0x04, 8);
  Slot(keys, SecureBootKey::Dbx) = Blob(0x05, 8);
  return keys;
}

/// Вход с эталоном и хранилищем фактических значений переменных.
struct Fixture {
  EnrollInput input;
  std::uint8_t storage[hb::kSecureBootKeyCount][hb::kMaxKeyBlob];

  Fixture()
  {
    input.expected = ExpectedKeys();
    input.setupMode = FlagState::One;
    input.customMode = FlagState::Zero;
  }

  std::size_t Index(SecureBootKey key) const { return static_cast<std::size_t>(key); }

  void SetActual(SecureBootKey key, const hb::KeyBlob& blob)
  {
    const std::size_t index = Index(key);
    std::memcpy(storage[index], blob.data, blob.size);
    input.actual[index] = KeyView {storage[index], blob.size};
  }

  void RemoveActual(SecureBootKey key) { input.actual[Index(key)] = KeyView {}; }

  void MatchAll()
  {
    for (std::size_t i = 0; i < hb::kSecureBootKeyCount; ++i) {
      const SecureBootKey key = static_cast<SecureBootKey>(i);
      SetActual(key, Slot(input.expected, key));
    }
  }
};

// --- Решение ---------------------------------------------------------------

UNIT_TEST_STATUS EFIAPI CleanPlatformStartsEnrollment(UNIT_TEST_CONTEXT)
{
  // Чистая платформа: SetupMode=1, фазы нет, ни ролей, ни ключей.
  Fixture fixture;
  fixture.input.phase = Phase::Absent;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Enroll);
  UT_ASSERT_TRUE(plan.markStarted);
  UT_ASSERT_TRUE(plan.reset);
  UT_ASSERT_EQUAL(plan.writeCount, 5u);
  // Порядок записи закреплён архитектурой: db, dbx, dbt, KEK, PK.
  UT_ASSERT_EQUAL(plan.writeOrder[0], SecureBootKey::Db);
  UT_ASSERT_EQUAL(plan.writeOrder[1], SecureBootKey::Dbx);
  UT_ASSERT_EQUAL(plan.writeOrder[2], SecureBootKey::Dbt);
  UT_ASSERT_EQUAL(plan.writeOrder[3], SecureBootKey::Kek);
  UT_ASSERT_EQUAL(plan.writeOrder[4], SecureBootKey::Pk);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ContinuationSkipsMatchingKeys(UNIT_TEST_CONTEXT)
{
  // Фаза «начато», все созданные переменные совпадают: ничего не переписываем.
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.MatchAll();
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_FALSE(plan.markStarted);
  UT_ASSERT_TRUE(plan.reset);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ContinuationWritesOnlyMissingKeys(UNIT_TEST_CONTEXT)
{
  // Прерывание после db: db совпадает, остальные отсутствуют и пишутся по порядку.
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.SetActual(SecureBootKey::Db, Slot(fixture.input.expected, SecureBootKey::Db));
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Enroll);
  UT_ASSERT_FALSE(plan.markStarted);
  UT_ASSERT_EQUAL(plan.writeCount, 4u);
  UT_ASSERT_EQUAL(plan.writeOrder[0], SecureBootKey::Dbx);
  UT_ASSERT_EQUAL(plan.writeOrder[1], SecureBootKey::Dbt);
  UT_ASSERT_EQUAL(plan.writeOrder[2], SecureBootKey::Kek);
  UT_ASSERT_EQUAL(plan.writeOrder[3], SecureBootKey::Pk);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ContinuationConflictHalts(UNIT_TEST_CONTEXT)
{
  // Фаза «начато», одна запись не совпадает: HB-SB-01.
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.MatchAll();
  fixture.SetActual(SecureBootKey::Kek, Blob(0x99, 8));
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  UT_ASSERT_EQUAL(plan.haltError, hb::HbError::SecureBootEnrollConflict);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI StartedWithSetupModeZeroSkips(UNIT_TEST_CONTEXT)
{
  // SetupMode=0 при фазе «начато»: ключи повторно не пишутся.
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.input.setupMode = FlagState::Zero;
  fixture.MatchAll();
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_FALSE(plan.markStarted);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  UT_ASSERT_FALSE(plan.reset);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI StartedWithRolesSkips(UNIT_TEST_CONTEXT)
{
  // SetupMode=1 при заданных верификаторах и фазе «начато»: M11 не зачисляет,
  // политику NVRAM решает M2 (HB-NVR-04). Для фазы «завершено» T-SB-6
  // останавливается в M11 (см. CompletedWithSetupModeHalts).
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.input.userRoleDefined = true;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI CompletedWithSetupModeHalts(UNIT_TEST_CONTEXT)
{
  // Повторное обнаружение SetupMode после отмеченного завершения.
  Fixture fixture;
  fixture.input.phase = Phase::Completed;
  fixture.MatchAll();
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  UT_ASSERT_EQUAL(plan.haltError, hb::HbError::SecureBootEnrollConflict);
  // T-SB-6 (решение C): нарушение регистрируется до останова.
  UT_ASSERT_EQUAL(plan.haltEvent, hb::HbEventCode::BootSetupModeRollback);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  UT_ASSERT_FALSE(plan.reset);
  fixture.input.customMode = FlagState::Invalid;
  UT_ASSERT_EQUAL(DecideEnroll(fixture.input).haltEvent, hb::HbEventCode::BootSetupModeRollback);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RollbackUsesJournalOnce(UNIT_TEST_CONTEXT)
{
  struct Recorder final : hb::IJournal {
    unsigned calls = 0;
    std::uint16_t recorded = 0;
    hb::HbResult<void> Append(const hb::JournalEvent& event) override
    {
      ++calls;
      recorded = event.code;
      return hb::HbResult<void>::Fail(hb::HbError::TpmEventLogIncomplete);
    }
    hb::HbResult<void> Verify() override { return hb::HbResult<void>::Ok(); }
    hb::HbResult<void> Export() override { return hb::HbResult<void>::Ok(); }
  } recorder;
  Fixture fixture;
  fixture.input.phase = Phase::Completed;
  fixture.input.userRoleDefined = true;
  const auto code = DecideEnroll(fixture.input).haltEvent;
  hb::JournalProtocol protocol {0, &recorder};
  UT_ASSERT_FALSE(hb::m11::RecordEvent(nullptr, code, {}).IsOk());
  UT_ASSERT_FALSE(hb::m11::RecordEvent(&protocol, code, {}).IsOk());
  UT_ASSERT_EQUAL(recorder.calls, 0u);
  protocol.Signature = hb::kJournalProtocolSignature;
  UT_ASSERT_EQUAL(hb::m11::RecordEvent(&protocol, code, {}).Error(),
                  hb::HbError::TpmEventLogIncomplete);
  UT_ASSERT_EQUAL(recorder.calls, 1u);
  UT_ASSERT_EQUAL(recorder.recorded, 0x0209u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI OtherHaltsDoNotRecordViolation(UNIT_TEST_CONTEXT)
{
  // Регистрация нарушения относится только к откату SetupMode при
  // завершённом зачислении, а не к прочим отказам M11.
  Fixture fixture;
  fixture.input.phase = Phase::Started;
  fixture.MatchAll();
  fixture.SetActual(SecureBootKey::Kek, Blob(0x99, 8));
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  UT_ASSERT_EQUAL(plan.haltEvent, hb::HbEventCode::SecurityKeyEnrollFailed);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI CompletedInNormalModeSkips(UNIT_TEST_CONTEXT)
{
  Fixture fixture;
  fixture.input.phase = Phase::Completed;
  fixture.input.setupMode = FlagState::Zero;
  fixture.MatchAll();
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_FALSE(plan.reset);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AbsentPhaseWithRoleSkips(UNIT_TEST_CONTEXT)
{
  // Неполное состояние: роль существует, а фазы зачисления нет.
  Fixture fixture;
  fixture.input.phase = Phase::Absent;
  fixture.input.adminRoleDefined = true;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AbsentPhaseWithKeysSkips(UNIT_TEST_CONTEXT)
{
  // Ключи без отметки хода зачисления: не чистая платформа.
  Fixture fixture;
  fixture.input.phase = Phase::Absent;
  fixture.SetActual(SecureBootKey::Db, Blob(0x77, 8));
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AbsentPhaseInNormalModeSkips(UNIT_TEST_CONTEXT)
{
  Fixture fixture;
  fixture.input.phase = Phase::Absent;
  fixture.input.setupMode = FlagState::Zero;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI CustomModeSkips(UNIT_TEST_CONTEXT)
{
  // CustomMode=1: зачисление не начинается, отказ HB-NVR-03 выдаёт M2.
  Fixture fixture;
  fixture.input.phase = Phase::Absent;
  fixture.input.customMode = FlagState::One;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Skip);
  UT_ASSERT_EQUAL(plan.writeCount, 0u);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI TpmReadErrorExcludesEnrollment(UNIT_TEST_CONTEXT)
{
  Fixture fixture;
  fixture.input.tpmReadable = false;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  UT_ASSERT_EQUAL(plan.haltError, hb::HbError::SecureBootEnrollConflict);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI EmptyManifestKeysRefused(UNIT_TEST_CONTEXT)
{
  // Пустой эталон при SetupMode=1: это не чистая платформа.
  Fixture fixture;
  fixture.input.expected = {};
  fixture.input.phase = Phase::Absent;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  UT_ASSERT_EQUAL(plan.haltError, hb::HbError::SecureBootEnrollConflict);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI InvalidFlagHalts(UNIT_TEST_CONTEXT)
{
  Fixture fixture;
  fixture.input.setupMode = FlagState::Invalid;
  const EnrollPlan plan = DecideEnroll(fixture.input);
  UT_ASSERT_EQUAL(plan.action, Action::Halt);
  return UNIT_TEST_PASSED;
}

// --- Сверка ключей ---------------------------------------------------------

UNIT_TEST_STATUS EFIAPI KeyComparisonByteForByte(UNIT_TEST_CONTEXT)
{
  const hb::KeyBlob expected = Blob(0x42, 16);
  std::uint8_t same[16] = {};
  std::uint8_t other[16] = {};
  std::memset(same, 0x42, sizeof(same));
  std::memset(other, 0x43, sizeof(other));
  UT_ASSERT_EQUAL(KeyStateOf(expected, KeyView {same, sizeof(same)}), KeyState::Match);
  UT_ASSERT_EQUAL(KeyStateOf(expected, KeyView {other, sizeof(other)}), KeyState::Conflict);
  UT_ASSERT_EQUAL(KeyStateOf(expected, KeyView {}), KeyState::Absent);
  UT_ASSERT_EQUAL(KeyStateOf(expected, KeyView {same, 15}), KeyState::Conflict);
  UT_ASSERT_EQUAL(KeyStateOf({}, KeyView {}), KeyState::Match);
  UT_ASSERT_EQUAL(KeyStateOf({}, KeyView {same, 1}), KeyState::Conflict);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI ManifestKeysUsability(UNIT_TEST_CONTEXT)
{
  hb::SecureBootKeys keys = ExpectedKeys();
  UT_ASSERT_TRUE(ManifestKeysUsable(keys));
  // dbt и dbx допустимо пусты (так делает ValidateManifest).
  Slot(keys, SecureBootKey::Dbt) = {};
  Slot(keys, SecureBootKey::Dbx) = {};
  UT_ASSERT_TRUE(ManifestKeysUsable(keys));
  Slot(keys, SecureBootKey::Pk) = {};
  UT_ASSERT_FALSE(ManifestKeysUsable(keys));
  keys = ExpectedKeys();
  Slot(keys, SecureBootKey::Db).size = hb::kMaxKeyBlob + 1;
  UT_ASSERT_FALSE(ManifestKeysUsable(keys));
  return UNIT_TEST_PASSED;
}

// --- Формат фазы -----------------------------------------------------------

UNIT_TEST_STATUS EFIAPI PhaseValueContract(UNIT_TEST_CONTEXT)
{
  std::uint8_t started[hb::kKeyEnrollPhaseSize] = {};
  std::uint8_t completed[hb::kKeyEnrollPhaseSize] = {};
  hb::m11::EncodePhase(hb::m11::kPhaseStartedValue, started);
  hb::m11::EncodePhase(hb::m11::kPhaseCompletedValue, completed);
  // uint32 little-endian: 1 = 01 00 00 00, 2 = 02 00 00 00.
  UT_ASSERT_EQUAL(started[0], 1u);
  UT_ASSERT_EQUAL(started[1], 0u);
  UT_ASSERT_EQUAL(completed[0], 2u);

  UT_ASSERT_EQUAL(PhaseFromVault(false, nullptr, 0), Phase::Absent);
  UT_ASSERT_EQUAL(PhaseFromVault(true, started, sizeof(started)), Phase::Started);
  UT_ASSERT_EQUAL(PhaseFromVault(true, completed, sizeof(completed)), Phase::Completed);
  const std::uint8_t zero[hb::kKeyEnrollPhaseSize] = {};
  UT_ASSERT_EQUAL(PhaseFromVault(true, zero, sizeof(zero)), Phase::Absent);
  // Неизвестная длина и неизвестное значение: запрещены и запись ключей, и вход.
  UT_ASSERT_EQUAL(PhaseFromVault(true, started, 3), Phase::Invalid);
  const std::uint8_t unknown[hb::kKeyEnrollPhaseSize] = {7, 0, 0, 0};
  UT_ASSERT_EQUAL(PhaseFromVault(true, unknown, sizeof(unknown)), Phase::Invalid);
  Fixture fixture;
  fixture.input.phase = Phase::Invalid;
  fixture.input.setupMode = FlagState::One;
  UT_ASSERT_EQUAL(DecideEnroll(fixture.input).action, Action::Halt);
  fixture.input.setupMode = FlagState::Zero;
  UT_ASSERT_EQUAL(DecideEnroll(fixture.input).action, Action::Halt);
  return UNIT_TEST_PASSED;
}

} // namespace

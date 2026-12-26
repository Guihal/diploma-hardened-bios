// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "M11KeyEnrollCore.hpp"

#include "HbCrypto.hpp"

namespace hb::m11 {
namespace {

/// Порядок записи закреплён архитектурой: db, dbx, dbt, KEK, PK.
constexpr SecureBootKey kWriteOrder[kSecureBootKeyCount] = {
    SecureBootKey::Db,  SecureBootKey::Dbx, SecureBootKey::Dbt,
    SecureBootKey::Kek, SecureBootKey::Pk,
};

constexpr std::size_t KeyIndex(SecureBootKey key)
{
  return static_cast<std::size_t>(key);
}

EnrollPlan Halt(HbError error)
{
  EnrollPlan plan;
  plan.action = Action::Halt;
  plan.haltError = error;
  return plan;
}

bool AnyKeyPresent(const EnrollInput& input)
{
  for (std::size_t i = 0; i < kSecureBootKeyCount; ++i) {
    if (input.actual[i].size != 0) {
      return true;
    }
  }
  return false;
}

KeyBlob ExpectedKey(const SecureBootKeys& keys, SecureBootKey key)
{
  switch (key) {
    case SecureBootKey::Pk: return keys.pk;
    case SecureBootKey::Kek: return keys.kek;
    case SecureBootKey::Db: return keys.db;
    case SecureBootKey::Dbt: return keys.dbt;
    case SecureBootKey::Dbx: return keys.dbx;
  }
  return KeyBlob {};
}

/// Совпавшие записи пропускаются, отсутствующие становятся записями плана,
/// конфликт останавливает зачисление (HB-SB-01).
EnrollPlan PlanWrites(const EnrollInput& input, bool markStarted)
{
  EnrollPlan plan;
  plan.markStarted = markStarted;
  for (const SecureBootKey key : kWriteOrder) {
    switch (KeyStateOf(ExpectedKey(input.expected, key), input.actual[KeyIndex(key)])) {
      case KeyState::Match:
        break;
      case KeyState::Absent:
        plan.writeOrder[plan.writeCount++] = key;
        break;
      case KeyState::Conflict:
      default:
        return Halt(HbError::SecureBootEnrollConflict);
    }
  }
  plan.action = plan.writeCount != 0 ? Action::Enroll : Action::Skip;
  return plan;
}

/// Продолжение после прерывания: только при SetupMode=1 и без заданных ролей.
EnrollPlan ContinueEnrollment(const EnrollInput& input)
{
  if (!ManifestKeysUsable(input.expected)) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  EnrollPlan plan = PlanWrites(input, false);
  if (plan.action == Action::Halt) {
    return plan;
  }
  plan.reset = true;
  return plan;
}

/// Чистая платформа: ни ролей, ни ключей, фаза не начиналась.
EnrollPlan StartEnrollment(const EnrollInput& input)
{
  if (!ManifestKeysUsable(input.expected)) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  EnrollPlan plan = PlanWrites(input, true);
  if (plan.action == Action::Halt) {
    return plan;
  }
  plan.reset = true;
  return plan;
}

} // namespace

KeyState KeyStateOf(const KeyBlob& expected, const KeyView& actual)
{
  if (expected.size > kMaxKeyBlob) {
    return KeyState::Conflict;
  }
  if (actual.size == 0) {
    return expected.size == 0 ? KeyState::Match : KeyState::Absent;
  }
  if (actual.data == nullptr || actual.size != expected.size) {
    return KeyState::Conflict;
  }
  return ConstTimeEqual(expected.data, actual.data, actual.size) ? KeyState::Match
                                                                 : KeyState::Conflict;
}

bool ManifestKeysUsable(const SecureBootKeys& keys)
{
  const KeyBlob all[kSecureBootKeyCount] = {keys.pk, keys.kek, keys.db, keys.dbt, keys.dbx};
  for (const KeyBlob& key : all) {
    if (key.size > kMaxKeyBlob) {
      return false;
    }
  }
  // ValidateManifest требует непустые PK/KEK/db; dbt и dbx могут быть пусты.
  return keys.pk.size != 0 && keys.kek.size != 0 && keys.db.size != 0;
}

EnrollPlan DecideEnroll(const EnrollInput& input)
{
  if (!input.tpmReadable || input.setupMode == FlagState::Invalid) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  // При отсутствии SetupMode действует то же значение по умолчанию, что у M2.
  const bool setupMode = input.setupMode != FlagState::Zero;
  // T-SB-6 (.ledger/INDEX.md, решение C): откат определяется по фазе и
  // SetupMode. Ошибка чтения остальных переменных не должна скрывать его.
  if (input.phase == Phase::Completed && setupMode) {
    EnrollPlan plan = Halt(HbError::SecureBootEnrollConflict);
    plan.haltEvent = HbEventCode::BootSetupModeRollback;
    return plan;
  }
  if (input.customMode == FlagState::Invalid) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  const bool customMode = input.customMode == FlagState::One;
  const bool rolesDefined = input.userRoleDefined || input.adminRoleDefined;

  switch (input.phase) {
    case Phase::Completed:
      return EnrollPlan {};
    case Phase::Started:
      if (!setupMode) {
        // Подтверждение после перезапуска принадлежит M2 (глава 2, §2.3.1).
        return EnrollPlan {};
      }
      if (rolesDefined || customMode) {
        // M2 выдаст HB-NVR-04 (откат) или HB-NVR-03 (CustomMode).
        return EnrollPlan {};
      }
      return ContinueEnrollment(input);
    case Phase::Invalid:
    default:
      return Halt(HbError::SecureBootEnrollConflict);
    case Phase::Absent:
      if (!setupMode) {
        // Нормальная работа: зачисление не начинается, политика за M2.
        return EnrollPlan {};
      }
      if (rolesDefined || customMode || AnyKeyPresent(input)) {
        // Не чистая платформа: ключи без отметки хода зачисления или роли.
        return EnrollPlan {};
      }
      return StartEnrollment(input);
  }
}

} // namespace hb::m11

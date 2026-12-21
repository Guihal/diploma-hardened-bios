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

bool AllKeysMatch(const EnrollInput& input)
{
  for (std::size_t i = 0; i < kSecureBootKeyCount; ++i) {
    const SecureBootKey key = static_cast<SecureBootKey>(i);
    if (KeyStateOf(ExpectedKey(input.expected, key), input.actual[i]) != KeyState::Match) {
      return false;
    }
  }
  return true;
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
  plan.markCompleted = true;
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
  plan.markCompleted = true;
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

Phase PhaseFromVault(bool defined, const std::uint8_t* data, std::size_t size)
{
  if (!defined) {
    return Phase::Absent;
  }
  if (size != kKeyEnrollPhaseSize || data == nullptr) {
    return Phase::Completed;
  }
  const std::uint32_t value = static_cast<std::uint32_t>(data[0]) |
                              (static_cast<std::uint32_t>(data[1]) << 8) |
                              (static_cast<std::uint32_t>(data[2]) << 16) |
                              (static_cast<std::uint32_t>(data[3]) << 24);
  if (value == 0) {
    return Phase::Absent;
  }
  return value == kPhaseStartedValue ? Phase::Started : Phase::Completed;
}

void EncodePhase(std::uint32_t value, std::uint8_t (&out)[kKeyEnrollPhaseSize])
{
  out[0] = static_cast<std::uint8_t>(value & 0xFF);
  out[1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
  out[2] = static_cast<std::uint8_t>((value >> 16) & 0xFF);
  out[3] = static_cast<std::uint8_t>((value >> 24) & 0xFF);
}

EnrollPlan DecideEnroll(const EnrollInput& input)
{
  if (!input.tpmReadable) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  if (input.setupMode == FlagState::Invalid || input.customMode == FlagState::Invalid) {
    return Halt(HbError::SecureBootEnrollConflict);
  }
  // Отсутствие переменной = значение по умолчанию: SetupMode=1 без PK,
  // CustomMode=0 (то же разрешение, что у M2).
  const bool setupMode = input.setupMode != FlagState::Zero;
  const bool customMode = input.customMode == FlagState::One;
  const bool rolesDefined = input.userRoleDefined || input.adminRoleDefined;

  switch (input.phase) {
    case Phase::Completed:
      // Повторное обнаружение SetupMode после отмеченного завершения.
      return setupMode ? Halt(HbError::SecureBootEnrollConflict) : EnrollPlan {};
    case Phase::Started:
      if (!setupMode) {
        // Ключи уже созданы (PK есть): повторно не пишем. Завершение фазы
        // отмечается только при полном совпадении; иначе политику решает M2.
        if (!AllKeysMatch(input)) {
          return EnrollPlan {};
        }
        EnrollPlan plan;
        plan.markCompleted = true;
        return plan;
      }
      if (rolesDefined || customMode) {
        // M2 выдаст HB-NVR-04 (откат) или HB-NVR-03 (CustomMode).
        return EnrollPlan {};
      }
      return ContinueEnrollment(input);
    case Phase::Absent:
    default:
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

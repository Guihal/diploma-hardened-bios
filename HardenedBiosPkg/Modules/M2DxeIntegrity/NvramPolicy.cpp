/** @file
  M2 DxeIntegrity: политика Secure Boot в NVRAM.

  Порядок отказов закреплён архитектурой: откат SetupMode (HB-NVR-04), затем
  CustomMode (HB-NVR-03), затем SecureBoot и неописанные состояния
  (HB-NVR-05), затем PK/KEK/db/dbt (HB-NVR-01) и dbx (HB-NVR-02).

  Идущее зачисление (SetupMode=1, SecureBoot=0) допустимо: ключи в этот момент
  ещё пишутся, M11 сверяет их перед повтором. Сверка с выпуском начинается
  только в нормальной работе (SetupMode=0).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "DxeIntegrityCore.hpp"

#include "HbCrypto.hpp"
#include "HbErrors.hpp"

namespace hb {
namespace {

bool ResolveFlag(FlagState state, bool absentDefault, bool& value)
{
  switch (state) {
    case FlagState::Zero:
      value = false;
      return true;
    case FlagState::One:
      value = true;
      return true;
    case FlagState::Absent:
      value = absentDefault;
      return true;
    case FlagState::Invalid:
    default:
      return false;
  }
}

bool KeyEquals(const KeyBlob& expected, const KeyValueView& actual)
{
  if (expected.size > kMaxKeyBlob || actual.size != expected.size) {
    return false;
  }
  if (actual.size == 0) {
    return true;
  }
  if (actual.data == nullptr) {
    return false;
  }
  return ConstTimeEqual(expected.data, actual.data, actual.size);
}

bool AnyKeyPresent(const SecureBootPolicyInput& input)
{
  return input.pk.size != 0 || input.kek.size != 0 || input.db.size != 0 ||
         input.dbt.size != 0 || input.dbx.size != 0;
}

} // namespace

HbResult<PolicyAction> VerifySecureBootPolicy(const SecureBootPolicyInput& input, bool service)
{
  bool setupMode = true;
  bool secureBoot = false;
  bool customMode = false;
  const bool setupKnown = ResolveFlag(input.setupMode, true, setupMode);
  const bool secureKnown = ResolveFlag(input.secureBoot, false, secureBoot);
  const bool customKnown = ResolveFlag(input.customMode, false, customMode);

  // 1. Откат NVRAM: SetupMode=1 при завершённом зачислении или заданных ролях.
  if (setupKnown && setupMode &&
      (input.roleVerifiersDefined || input.enrollPhase == KeyEnrollPhase::Completed)) {
    return HbResult<PolicyAction>::Fail(HbError::NvramSetupModeRollback);
  }
  // 2. Отладочный режим настройки ключей.
  if (customKnown && customMode) {
    return HbResult<PolicyAction>::Fail(HbError::NvramCustomMode);
  }
  // 3. Флаги политики: значения обязаны быть известны и непротиворечивы.
  if (!setupKnown || !secureKnown || !customKnown || input.enrollPhase == KeyEnrollPhase::Invalid) {
    return HbResult<PolicyAction>::Fail(HbError::NvramSecureBootDisabled);
  }
  if (setupMode) {
    // Зачисление идёт: SecureBoot обязан быть 0, иначе состояние не описано.
    if (secureBoot) {
      return HbResult<PolicyAction>::Fail(HbError::NvramSecureBootDisabled);
    }
    // Ключи без отметки хода зачисления: состояние не установить.
    if (AnyKeyPresent(input) && input.enrollPhase != KeyEnrollPhase::Started) {
      return HbResult<PolicyAction>::Fail(HbError::NvramSecureBootDisabled);
    }
    return HbResult<PolicyAction>::Ok(PolicyAction::ContinueEnrollment);
  }
  if (!secureBoot) {
    return HbResult<PolicyAction>::Fail(HbError::NvramSecureBootDisabled);
  }
  // 4. Ключи платформы и разрешающие базы.
  if (!KeyEquals(input.expected.pk, input.pk) || !KeyEquals(input.expected.kek, input.kek) ||
      !KeyEquals(input.expected.db, input.db) || !KeyEquals(input.expected.dbt, input.dbt)) {
    return HbResult<PolicyAction>::Fail(HbError::NvramKeysMismatch);
  }
  // 5. Запрещающая база отзывов.
  if (!KeyEquals(input.expected.dbx, input.dbx)) {
    return HbResult<PolicyAction>::Fail(HbError::NvramDbxMismatch);
  }
  // Глава 2, §2.3.1: готовые ключи без отметки в M10 не подтверждают
  // первичную настройку. Завершение допустимо лишь после всех сверок.
  if (input.enrollPhase == KeyEnrollPhase::Absent) {
    if (service && !input.roleVerifiersDefined) {
      return HbResult<PolicyAction>::Ok(PolicyAction::RecoverEnrollment);
    }
    return HbResult<PolicyAction>::Fail(HbError::NvramSecureBootDisabled);
  }
  return HbResult<PolicyAction>::Ok(input.enrollPhase == KeyEnrollPhase::Started
      ? PolicyAction::CompleteEnrollment : PolicyAction::Operating);
}

} // namespace hb

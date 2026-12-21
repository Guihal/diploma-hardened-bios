/** @file
  Границы политики аутентификации: единственный владелец чисел и правила.

  Политику выпуска задаёт манифест (PolicyConstants), а исполняет M3
  AuthProvider. Чтобы манифест нельзя было собрать с политикой, которую
  прошивка отклонит, ValidateAuthPolicy (M3) и проверка манифеста вызывают
  одну и ту же функцию ValidatePolicyBounds. Числа здесь — не копия: это их
  единственное определение.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbErrors.hpp"
#include "HbLockoutCore.hpp"
#include "HbManifestFormat.hpp"

namespace hb {

// Пределы секрета и верификатора (буфер ввода M3 и запись NV).
inline constexpr std::size_t kAuthSaltSize = 16;
inline constexpr std::size_t kAuthVerifierSize = 32;
inline constexpr std::size_t kAuthVerifierRecordSize = kAuthSaltSize + kAuthVerifierSize;
inline constexpr std::size_t kAuthSecretBufferSize = 128;
inline constexpr std::size_t kAuthPasswordMinLength = 15;
inline constexpr std::size_t kAuthPasswordMaxLength = 64;
inline constexpr std::uint32_t kAuthPbkdf2Iterations = 600000;
// blockCount > kLockoutFirstDelayCount (первая задержка) и не больше 1000.
inline constexpr std::uint32_t kAuthLockoutMaxBlockCount = 1000;

/// Проверить политику выпуска по границам, которые применяет M3.
inline HbError ValidatePolicyBounds(const PolicyConstants& policy)
{
  if (policy.passwordMinLength == 0 || policy.passwordMaxLength > kAuthPasswordMaxLength ||
      policy.passwordMinLength > policy.passwordMaxLength) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.pbkdf2Iterations == 0 || policy.saltSize != kAuthSaltSize ||
      policy.verifierSize != kAuthVerifierSize) {
    return HbError::ManifestPolicyInvalid;
  }
  if (policy.lockoutBaseDelaySeconds == 0 ||
      policy.lockoutDelayCapSeconds < policy.lockoutBaseDelaySeconds ||
      policy.lockoutUserBlockCount <= kLockoutFirstDelayCount ||
      policy.lockoutUserBlockCount > kAuthLockoutMaxBlockCount) {
    return HbError::ManifestPolicyInvalid;
  }
  return HbError::None;
}

} // namespace hb

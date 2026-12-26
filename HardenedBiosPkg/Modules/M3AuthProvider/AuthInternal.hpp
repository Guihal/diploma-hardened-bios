// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbAuthProvider.hpp"
#include "HbCrypto.hpp"

namespace hb {

inline AuthStatus AuthResult(const HbResult<void>& result, AuthStatus success = AuthStatus::Success)
{
  return result ? success : AuthFailure(result.Error());
}

inline void SecureWipe(void* data, std::size_t size)
{
  volatile std::uint8_t* bytes = static_cast<volatile std::uint8_t*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = 0;
  }
}

inline bool PasswordLengthAllowed(const PolicyConstants& policy, std::size_t length)
{
  return length >= policy.passwordMinLength && length <= policy.passwordMaxLength &&
         length <= kAuthPasswordMaxLength;
}

// Нельзя копировать буфер ввода. Очистка выполняется и при раннем отказе.
struct AuthInput {
  std::uint8_t bytes[kAuthSecretBufferSize] = {};
  AuthInput() = default;
  AuthInput(const AuthInput&) = delete;
  AuthInput& operator=(const AuthInput&) = delete;
  ~AuthInput() { SecureWipe(bytes, sizeof(bytes)); }
};

} // namespace hb

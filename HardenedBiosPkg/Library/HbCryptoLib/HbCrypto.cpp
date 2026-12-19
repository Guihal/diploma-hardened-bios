/** @file
  Публичный криптографический фасад M8 поверх ядра Стрибога и BaseCryptLib.

  SHA-256/SHA-512, PBKDF2 и HKDF не реализуются заново: это тонкие адаптеры
  к штатным функциям EDK II (PLAN §6.3). Собственный код здесь только для
  Стрибога (HbStreebog.cpp) и сравнения за постоянное время.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <cstddef>
#include <cstdint>

extern "C" {
#include <Uefi.h>
#include <Library/BaseCryptLib.h>
}

#include "HbCrypto.hpp"
#include "HbStreebogInternal.hpp"

namespace hb {

HbResult<void> Hash (HashAlgorithm algorithm, const void* data, std::size_t size,
                     std::uint8_t* digest, std::size_t digestSize)
{
  if ((digest == nullptr) || (digestSize != HashDigestSize(algorithm))) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if ((data == nullptr) && (size != 0)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }

  switch (algorithm) {
    case HashAlgorithm::Sha256:
      if (!Sha256HashAll(data, size, digest)) {
        return HbResult<void>::Fail(HbError::InvalidArgument);
      }
      return HbResult<void>::Ok();
    case HashAlgorithm::Sha512:
      if (!Sha512HashAll(data, size, digest)) {
        return HbResult<void>::Fail(HbError::InvalidArgument);
      }
      return HbResult<void>::Ok();
    case HashAlgorithm::Streebog256:
      detail::StreebogDigest(data, size, detail::StreebogOutput::Bits256, digest);
      return HbResult<void>::Ok();
  }
  return HbResult<void>::Fail(HbError::InvalidArgument);
}

HbResult<void> Pbkdf2 (const void* password, std::size_t passwordSize,
                       const void* salt, std::size_t saltSize,
                       std::uint32_t iterations,
                       std::uint8_t* out, std::size_t outSize)
{
  // Pkcs5HashPassword отвергает пустые пароль/соль/выход и нулевые итерации;
  // проверяем это до вызова, чтобы отказ был нашим кодом, а не FALSE без причины.
  if ((password == nullptr) || (passwordSize == 0) ||
      (salt == nullptr) || (saltSize == 0) ||
      (out == nullptr) || (outSize == 0) || (iterations == 0)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }

  if (!Pkcs5HashPassword(passwordSize, static_cast<const CHAR8*>(password),
                         saltSize, static_cast<const UINT8*>(salt),
                         iterations, kSha256DigestSize, outSize, out)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  return HbResult<void>::Ok();
}

HbResult<void> Hkdf (const void* key, std::size_t keySize,
                     const void* salt, std::size_t saltSize,
                     const void* info, std::size_t infoSize,
                     std::uint8_t* out, std::size_t outSize)
{
  // Предел длины выхода задан RFC 5869: L <= 255 * HashLen.
  if ((out == nullptr) || (outSize == 0) || (outSize > 255 * kSha256DigestSize)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if ((key == nullptr) || ((salt == nullptr) && (saltSize != 0)) ||
      ((info == nullptr) && (infoSize != 0))) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }

  if (!HkdfSha256ExtractAndExpand(static_cast<const UINT8*>(key), keySize,
                                 static_cast<const UINT8*>(salt), saltSize,
                                 static_cast<const UINT8*>(info), infoSize,
                                 out, outSize)) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  return HbResult<void>::Ok();
}

bool ConstTimeEqual (const void* left, const void* right, std::size_t size)
{
  if (size == 0) {
    return true;
  }
  if ((left == nullptr) || (right == nullptr)) {
    return false;
  }

  const std::uint8_t* a = static_cast<const std::uint8_t*>(left);
  const std::uint8_t* b = static_cast<const std::uint8_t*>(right);
  std::uint8_t difference = 0;
  // Цикл не выходит досрочно: число чтений зависит только от size.
  for (std::size_t i = 0; i < size; ++i) {
    difference |= static_cast<std::uint8_t>(a[i] ^ b[i]);
  }
  return difference == 0;
}

} // namespace hb

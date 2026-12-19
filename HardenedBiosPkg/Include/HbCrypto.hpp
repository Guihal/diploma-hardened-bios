/** @file
  Криптографический фасад M8: хеши и KDF изделия.

  Единственная точка хеширования для M1/M2/M5/M6/M7/M10 и M3:

  - Streebog256 — собственная реализация ГОСТ Р 34.11-2012 (RFC 6986);
  - Sha256/Sha512 — фасады BaseCryptLib, своей реализации нет;
  - Pbkdf2/Hkdf — обёртки штатных Pkcs5HashPassword/HkdfSha256ExtractAndExpand;
  - ConstTimeEqual — сравнение за постоянное время.

  Все функции возвращают HbResult: исключений в изделии нет. Нулевая длина
  входа допустима (пустое сообщение хешируется), нулевой указатель при
  ненулевой длине и неверный размер выходного буфера отвергаются.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbResult.hpp"

namespace hb {

inline constexpr std::size_t kSha256DigestSize = 32;
inline constexpr std::size_t kSha512DigestSize = 64;
inline constexpr std::size_t kStreebog256DigestSize = 32;

/// Размер выхода алгоритма; фиксирован типом, а не переданным числом.
enum class HashAlgorithm : std::uint8_t {
  Sha256 = 1,
  Sha512 = 2,
  Streebog256 = 3,
};

constexpr std::size_t HashDigestSize(HashAlgorithm algorithm)
{
  return algorithm == HashAlgorithm::Sha512 ? kSha512DigestSize : kSha256DigestSize;
}

/// Один проход по буферу. digestSize обязан совпадать с HashDigestSize(algorithm).
HbResult<void> Hash(HashAlgorithm algorithm, const void* data, std::size_t size,
                    std::uint8_t* digest, std::size_t digestSize);

/// Удобные формы с размером выхода из типа: неверный размер не компилируется.
inline HbResult<void> Sha256(const void* data, std::size_t size,
                             std::uint8_t (&digest)[kSha256DigestSize])
{
  return Hash(HashAlgorithm::Sha256, data, size, digest, kSha256DigestSize);
}

inline HbResult<void> Sha512(const void* data, std::size_t size,
                             std::uint8_t (&digest)[kSha512DigestSize])
{
  return Hash(HashAlgorithm::Sha512, data, size, digest, kSha512DigestSize);
}

inline HbResult<void> Streebog256(const void* data, std::size_t size,
                                  std::uint8_t (&digest)[kStreebog256DigestSize])
{
  return Hash(HashAlgorithm::Streebog256, data, size, digest, kStreebog256DigestSize);
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) поверх штатного Pkcs5HashPassword.
/// password/salt непусты, iterations >= 1, outSize > 0.
HbResult<void> Pbkdf2(const void* password, std::size_t passwordSize,
                      const void* salt, std::size_t saltSize,
                      std::uint32_t iterations,
                      std::uint8_t* out, std::size_t outSize);

/// HKDF-SHA256 extract-and-expand (RFC 5869) поверх BaseCryptLib.
/// outSize <= 255 * 32; salt/info могут быть пустыми.
HbResult<void> Hkdf(const void* key, std::size_t keySize,
                    const void* salt, std::size_t saltSize,
                    const void* info, std::size_t infoSize,
                    std::uint8_t* out, std::size_t outSize);

/// Сравнение без ветвлений по содержимому: число обращений к памяти зависит
/// только от size. Нужно для верификаторов и дайджестов.
bool ConstTimeEqual(const void* left, const void* right, std::size_t size);

} // namespace hb

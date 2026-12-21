/** @file
  Тройной дайджест (Стрибог-256, SHA-256, SHA-512): сравнение и вычисление.

  Один владелец правила «совпали все три»: M5 сверяет записи и файлы ESP,
  M6 — буфер UKI. Типы дайджестов различны (HbManifestFields), поэтому
  перепутать алгоритм при сравнении нельзя.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstring>

#include "HbCrypto.hpp"
#include "HbManifestFields.hpp"

namespace hb {

/// Совпали все три дайджеста (побайтово, без учёта времени: данные публичны).
inline bool DigestTripleMatches(const DigestTriple& expected, const DigestTriple& actual)
{
  return std::memcmp(expected.sha256.bytes, actual.sha256.bytes, sizeof(actual.sha256.bytes)) == 0 &&
         std::memcmp(expected.sha512.bytes, actual.sha512.bytes, sizeof(actual.sha512.bytes)) == 0 &&
         std::memcmp(expected.streebog256.bytes, actual.streebog256.bytes,
                     sizeof(actual.streebog256.bytes)) == 0;
}

/// Тройной дайджест буфера через M8; отказ хеширования возвращается как есть.
inline HbError HashDigestTriple(const void* data, std::size_t size, DigestTriple& digest)
{
  if (!Sha256(data, size, digest.sha256.bytes)) {
    return HbError::InvalidArgument;
  }
  if (!Sha512(data, size, digest.sha512.bytes)) {
    return HbError::InvalidArgument;
  }
  if (!Streebog256(data, size, digest.streebog256.bytes)) {
    return HbError::InvalidArgument;
  }
  return HbError::None;
}

} // namespace hb

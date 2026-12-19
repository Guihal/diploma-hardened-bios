/** @file
  Внутренний контракт ядра Стрибога между HbStreebog.cpp и HbCrypto.cpp.

  Не входит в Include пакета: снаружи виден только HbCrypto.hpp.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

namespace hb {
namespace detail {

enum class StreebogOutput : std::uint8_t {
  Bits256 = 1,
  Bits512 = 2,
};

/// ГОСТ Р 34.11-2012. digest принимает 32 (Bits256) или 64 (Bits512) байта
/// в обычном порядке байтов дайджеста (младший байт первым, как у rhash/gostsum).
void StreebogDigest(const void* data, std::size_t size, StreebogOutput output, std::uint8_t* digest);

} // namespace detail
} // namespace hb

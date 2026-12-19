/** @file
  Контракт сборки изделия: значения профиля платформы, общие для прошивки и host-тестов.

  Один источник истины для чисел, которые одновременно нужны платформенным DSC/FDF
  и проверкам стенда. Владелец: U1 (HardenedBiosPkg/Platform).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef HB_BUILD_PROFILE_HPP
#define HB_BUILD_PROFILE_HPP

#include <stdint.h>

namespace hb {

/// Наименование изделия в отчётах сборки и журнале.
inline constexpr char kProductName[] = "Hardened BIOS";

/// Размер pflash-профиля эталонного стенда: 4 МиБ (OVMF_CODE.secboot.4m.fd).
inline constexpr uint32_t kPflashSize = 4u * 1024u * 1024u;

/// Гранулярность стирания pflash.
inline constexpr uint32_t kPflashBlockSize = 0x1000u;

/// Один поддерживаемый размер прошивки: ровно 4 МиБ.
constexpr bool
IsSupportedPflashSize (
  uint32_t Size
  ) noexcept
{
  return Size == kPflashSize;
}

/// Выравнивание вниз до степени двойки (проверка арифметики размеров на границах).
constexpr uint32_t
AlignDown (
  uint32_t Value,
  uint32_t Alignment
  ) noexcept
{
  return Value & ~(Alignment - 1u);
}

} // namespace hb

#endif // HB_BUILD_PROFILE_HPP

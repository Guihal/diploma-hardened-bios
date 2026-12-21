/** @file
  Открытие манифеста выпуска из SEC FV по fixed PCD платформы.

  Общий шаг M5 и M6: границы SEC FV берутся из PCD, единственный манифест
  находит LocateSecManifest (HbSecCheckCore). Заголовок лежит рядом с
  HbSecCheckCore.hpp и подключается модулями, которые уже компилируют
  SecManifest.cpp в свой образ: HbSecManifestCheckLib заявлена только для SEC.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <Uefi.h>

#include <Library/PcdLib.h>

#include "HbManifest.hpp"
#include "HbSecCheckCore.hpp"

namespace hb {

/// true: reader открыт на манифест выпуска внутри SEC FV.
inline bool OpenPlatformManifest(ManifestReader& reader)
{
  const UINTN base = FixedPcdGet32(PcdOvmfFdBaseAddress);
  const UINTN total = FixedPcdGet32(PcdOvmfFirmwareFdSize);
  const UINTN offset = FixedPcdGet32(PcdHbSecFvOffset);
  const UINTN size = FixedPcdGet32(PcdHbSecFvSize);
  if (base == 0 || offset >= total || size == 0 || size > total - offset) {
    return false;
  }
  const auto location =
      LocateSecManifest(reinterpret_cast<const std::uint8_t*>(base + offset), size);
  if (!location) {
    return false;
  }
  const auto opened = ManifestReader::Open(location.Value().data, location.Value().size);
  if (!opened) {
    return false;
  }
  reader = opened.Value();
  return true;
}

} // namespace hb

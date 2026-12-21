/** @file
  Ядро M6 ImageGate: решение по образу вне прошивки.

  Ядро не зависит от EDK II (только типы манифеста и сравнение тройного
  дайджеста), поэтому один исходник собирается в прошивку и в host-тесты.
  Контракт: docs/architecture.md#modules (M6 ImageGate).

  Границы:
  - образы из FV прошивки проверяют M1/M2, а не M6;
  - не-образ (нет буфера) M6 не проверяет;
  - для образа вне прошивки буфер обязан совпасть с UKI манифеста по всем
    трём дайджестам; нулевой дайджест манифеста означает «UKI не описан» и
    не разрешает загрузку;
  - подпись UKI проверяет штатный DxeImageVerificationLib в той же
    Security2-таблице SecurityStubDxe (M6 регистрируется после него).

  Отказ M6 даёт HB-BOOT-02.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstdint>

#include "HbManifestFields.hpp"

namespace hb::m6 {

/// Что делать с одним вызовом LoadImage.
enum class GateAction : std::uint8_t {
  Allow = 0,
  DenyUkiDigest, ///< HB-BOOT-02: буфер не совпал с UKI манифеста
  DenyManifest,  ///< манифест не описывает UKI (нулевой дайджест)
};

/// Откуда взят образ.
enum class ImageOrigin : std::uint8_t {
  FirmwareVolume = 0,
  External = 1,
};

/// Решение шлюза.
/// @param origin      источник образа (FV прошивки или вне неё);
/// @param hasBuffer   передан ли буфер образа;
/// @param expected    тройной дайджест UKI из манифеста;
/// @param actual      тройной дайджест переданного буфера.
GateAction Decide(ImageOrigin origin, bool hasBuffer, const DigestTriple& expected,
                  const DigestTriple& actual);

} // namespace hb::m6

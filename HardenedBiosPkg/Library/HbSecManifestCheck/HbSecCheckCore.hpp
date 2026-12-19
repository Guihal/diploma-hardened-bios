/** @file
  Ядро M1 PlatformSec: структурный разбор SEC FV и FVMAIN_COMPACT без EDK II.

  Чистый freestanding C++: работает по байтовым буферам и не зависит от
  служб прошивки, поэтому проверяется и в SEC, и host-инструментом.
  Контракт с прошивкой и формой отказа — HbSec.hpp.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbCrypto.hpp"
#include "HbManifest.hpp"
#include "HbResult.hpp"

namespace hb {

struct SecFvMainCheck {
  const std::uint8_t* secFv;
  std::size_t secFvSize;
  const std::uint8_t* fvMain;
  std::size_t fvMainSize;
};

struct SecManifestLocation {
  const std::uint8_t* data;
  std::size_t size;
  std::size_t offset; // от начала SEC FV
};

struct SecGuidedSectionLocation {
  const std::uint8_t* data;
  std::size_t size;
  std::size_t offset; // от начала FVMAIN_COMPACT
};

struct SecFvMainReport {
  SecManifestLocation manifest;
  SecGuidedSectionLocation section;
  DigestTriple actual;
};

/// Найти единственный манифест выпуска (FREEFORM-файл SEC FV) и проверить его.
/// Отказ — HbError::SecManifestInvalid.
HbResult<SecManifestLocation>
LocateSecManifest (
  const std::uint8_t* secFv,
  std::size_t         secFvSize
  );

/// Найти единственную GUIDED-секцию единственного FV_IMAGE-файла FVMAIN_COMPACT.
/// Отказ структуры — HbError::SecDigestMismatch (в SEC причина неотличима).
HbResult<SecGuidedSectionLocation>
LocateFvMainSection (
  const std::uint8_t* fvMain,
  std::size_t         fvMainSize
  );

/// Полная проверка: структура FVMAIN, манифест, три дайджеста секции.
HbResult<SecFvMainReport>
VerifyFvMainCompact (
  const SecFvMainCheck& input
  );

} // namespace hb

/** @file
  Внутренние объявления M9 InventoryGuard.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

extern "C" {
#include <Uefi.h>
}

#include "HbErrors.hpp"
#include "HbManifestFields.hpp"

namespace hb::m9 {

/// POST-код M9 (см. HbInventoryGuard.hpp: занятые коды).
constexpr UINT8 kPostInventory = 0x8B;

/// Останов с продуктовым кодом; возврата нет (CpuDeadLoop).
void Halt(HbError error, const char* reason);

/// Прочитать фактический инвентарь: PCI/PCIe через корневые мосты и
/// накопители через BlockIo/DiskIo. false: источники недоступны.
bool ReadActualInventory(HardwareInventory& inventory);

} // namespace hb::m9

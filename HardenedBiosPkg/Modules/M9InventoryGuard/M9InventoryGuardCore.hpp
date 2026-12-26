/** @file
  Ядро M9 InventoryGuard: сверка фактического состава аппаратуры с манифестом.

  Ядро не зависит от EDK II (только типы манифеста), поэтому один исходник
  собирается в прошивку и в host-тесты. Контракт: docs/architecture.md#modules
  (M9 InventoryGuard), раздел «Контроль состава аппаратуры».

  Границы:
  - PCI/PCIe сравниваются как мультимножество по всей тройке
    {VendorID, DeviceID, ClassCode, RevisionID, SubsystemVID, SubsystemID};
  - накопители сравниваются по типу шины, PCI-идентичности контроллера и
    серийному номеру либо DiskGUID для virtio-blk;
  - летучие поля (номера шин, BAR, адреса) в инвентарь не входят;
  - пустой или неполный инвентарь манифеста не разрешает загрузку.

  Отказы: HB-HW-01 (PCI/PCIe), HB-HW-02 (накопитель).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstdint>

#include "HbManifestFields.hpp"

namespace hb::m9 {

/// Решение по одному сравнению инвентаря.
enum class InventoryAction : std::uint8_t {
  Allow = 0,
  DenyDevice, ///< HB-HW-01: состав PCI/PCIe отличается от выпуска
  DenyDisk,   ///< HB-HW-02: идентификатор накопителя отличается от выпуска
};

/// Ответ Identify Device, Identify Controller или VPD Unit Serial Number.
bool DecodeSerial(DiskBusKind kind, const std::uint8_t* response, std::size_t length, Guid& result);

/// Устойчивый к порядку перечисления образ для PCR 6.
bool CanonicalizeInventory(HardwareInventory& inventory);

/// Сравнить инвентарь манифеста выпуска с фактическим.
/// @param expected  инвентарь из манифеста выпуска;
/// @param actual    инвентарь, прочитанный с аппаратуры;
/// @return Allow при полном совпадении, иначе первый отличающийся класс.
InventoryAction CompareInventory(const HardwareInventory& expected,
                                 const HardwareInventory& actual);

} // namespace hb::m9

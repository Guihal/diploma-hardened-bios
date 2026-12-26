// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <Library/UnitTestLib.h>

#include <cstring>

#include "HbManifestFields.hpp"
#include "HbCrypto.hpp"
#include "../../../Modules/M9InventoryGuard/M9InventoryGuardCore.hpp"

namespace {

hb::PciDeviceId Pci(std::uint16_t vendor, std::uint16_t device, std::uint16_t subsystemVendor,
                    std::uint16_t subsystemDevice, std::uint8_t base, std::uint8_t sub,
                    std::uint8_t prog, std::uint8_t revision)
{
  hb::PciDeviceId id {};
  id.vendorId = vendor;
  id.deviceId = device;
  id.subsystemVendorId = subsystemVendor;
  id.subsystemDeviceId = subsystemDevice;
  id.classCode[0] = base;
  id.classCode[1] = sub;
  id.classCode[2] = prog;
  id.revisionId = revision;
  return id;
}

hb::DiskId Disk(hb::DiskBusKind kind, std::uint16_t vendor, std::uint16_t device,
                std::uint8_t guidByte)
{
  hb::DiskId id {};
  id.busKind = kind;
  id.vendorId = vendor;
  id.deviceId = device;
  id.subsystemVendorId = 0x1AF4;
  id.subsystemDeviceId = 0x0002;
  std::memset(id.diskGuid.bytes, guidByte, sizeof(id.diskGuid.bytes));
  return id;
}

// Эталонный состав эталонной ВМ: два PCI-устройства и virtio-blk.
hb::HardwareInventory Reference()
{
  hb::HardwareInventory inventory {};
  inventory.pciCount = 2;
  inventory.pciDevices[0] = Pci(0x8086, 0x29C0, 0x1AF4, 0x1100, 0x06, 0x00, 0x00, 0x00);
  inventory.pciDevices[1] = Pci(0x1AF4, 0x1001, 0x1AF4, 0x0002, 0x01, 0x00, 0x00, 0x00);
  inventory.diskCount = 1;
  inventory.disks[0] = Disk(hb::DiskBusKind::Virtio, 0x1AF4, 0x1001, 0x90);
  return inventory;
}

// Один и тот же заводской номер в трёх форматах. Меняем только последний
// символ, сохраняя инвентарь PCI и все данные на носителе.
UNIT_TEST_STATUS EFIAPI SerialIdentity(UNIT_TEST_CONTEXT)
{
  using namespace hb;
  constexpr char serial[] = "1234567890123456789A";
  Sha256Digest expected {};
  UT_ASSERT_TRUE(Sha256(serial, sizeof(serial) - 1, expected.bytes).IsOk());
  constexpr DiskBusKind buses[] = {DiskBusKind::Ata, DiskBusKind::Nvme, DiskBusKind::Scsi};
  for (auto bus : buses) {
    std::uint8_t data[4096] {};
    const bool ata = bus == DiskBusKind::Ata;
    const bool scsi = bus == DiskBusKind::Scsi;
    const std::size_t length = ata ? 512 : scsi ? 24 : 4096;
    if (scsi) {
      data[1] = 0x80;
      data[3] = 20;
    }
    const std::size_t start = ata ? 20 : 4;
    for (std::size_t i = 0; i < 20; ++i) data[start + (ata ? (i ^ 1) : i)] = serial[i];
    auto reference = Reference();
    auto& disk = reference.disks[0];
    disk.busKind = bus;
    UT_ASSERT_TRUE(m9::DecodeSerial(bus, data, length, disk.diskGuid));
    UT_ASSERT_EQUAL(std::memcmp(disk.diskGuid.bytes, expected.bytes, 16), 0);
    auto actual = reference;
    data[start + (ata ? 18 : 19)] = 'B';
    UT_ASSERT_TRUE(m9::DecodeSerial(bus, data, length, actual.disks[0].diskGuid));
    UT_ASSERT_EQUAL(m9::CompareInventory(reference, actual), m9::InventoryAction::DenyDisk);
    UT_ASSERT_FALSE(m9::DecodeSerial(bus, data, length - 1, disk.diskGuid));
    std::memset(data + start, ' ', 20);
    UT_ASSERT_FALSE(m9::DecodeSerial(bus, data, length, disk.diskGuid));
  }
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsReference(UNIT_TEST_CONTEXT)
{
  // T-HW-3: эталонный состав совпал с манифестом.
  const hb::HardwareInventory reference = Reference();
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(reference, reference), hb::m9::InventoryAction::Allow);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI AcceptsOrderIndependent(UNIT_TEST_CONTEXT)
{
  // Порядок обхода шин не входит в инвентарь: это мультимножество.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciDevices[0] = expected.pciDevices[1];
  actual.pciDevices[1] = expected.pciDevices[0];
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual), hb::m9::InventoryAction::Allow);
  // Перестановка PCI и дисков не меняет байты, измеряемые в PCR 6.
  auto canonical = expected;
  canonical.diskCount = actual.diskCount = 2;
  canonical.disks[1] = Disk(hb::DiskBusKind::Virtio, 0x1AF4, 0x1001, 0x80);
  actual.disks[1] = canonical.disks[0];
  actual.disks[0] = canonical.disks[1];
  UT_ASSERT_TRUE(hb::m9::CanonicalizeInventory(canonical));
  UT_ASSERT_TRUE(hb::m9::CanonicalizeInventory(actual));
  UT_ASSERT_TRUE(std::memcmp(&actual, &canonical, sizeof(actual)) == 0);
  actual.disks[0].diskGuid.bytes[0] ^= 1;
  UT_ASSERT_TRUE(hb::m9::CanonicalizeInventory(actual));
  UT_ASSERT_TRUE(std::memcmp(&actual, &canonical, sizeof(actual)) != 0);
  actual.pciCount = hb::kMaxPciDevices + 1;
  UT_ASSERT_FALSE(hb::m9::CanonicalizeInventory(actual));
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsPciVendorChange(UNIT_TEST_CONTEXT)
{
  // T-HW-1: изменён VID устройства -> HB-HW-01.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciDevices[0].vendorId = 0x1234;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsPciSubsystemChange(UNIT_TEST_CONTEXT)
{
  // T-HW-1: изменён subsystem контроллера -> HB-HW-01.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciDevices[1].subsystemDeviceId = 0x9999;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsPciAdded(UNIT_TEST_CONTEXT)
{
  // T-HW-1: добавлено PCI-устройство -> HB-HW-01.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciDevices[actual.pciCount++] =
      Pci(0x1234, 0x1111, 0x1AF4, 0x1100, 0x03, 0x00, 0x00, 0x02);
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsPciRemoved(UNIT_TEST_CONTEXT)
{
  // T-HW-1: удалено PCI-устройство -> HB-HW-01.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciCount = 1;
  std::memcpy(&actual.pciDevices[0], &expected.pciDevices[0], sizeof(hb::PciDeviceId));
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsPciCountMismatch(UNIT_TEST_CONTEXT)
{
  // Счётчик манифеста не совпадает с числом записей фактического инвентаря.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.pciCount = 1;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDiskGuidChange(UNIT_TEST_CONTEXT)
{
  // T-HW-2: DiskGUID изменён при неизменном PCI-профиле -> HB-HW-02.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.disks[0].diskGuid.bytes[0] ^= 0xFF;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual), hb::m9::InventoryAction::DenyDisk);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDiskControllerChange(UNIT_TEST_CONTEXT)
{
  // Идентичность контроллера накопителя входит в DiskId.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.disks[0].subsystemDeviceId = 0x0001;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual), hb::m9::InventoryAction::DenyDisk);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsDiskCountMismatch(UNIT_TEST_CONTEXT)
{
  // Накопитель не найден: пустой фактический список -> HB-HW-02.
  const hb::HardwareInventory expected = Reference();
  hb::HardwareInventory actual = Reference();
  actual.diskCount = 0;
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(expected, actual), hb::m9::InventoryAction::DenyDisk);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS EFIAPI RejectsEmptyManifest(UNIT_TEST_CONTEXT)
{
  // Пустой инвентарь манифеста не разрешает загрузку даже при пустой аппаратуре.
  const hb::HardwareInventory empty {};
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(empty, empty), hb::m9::InventoryAction::DenyDevice);
  UT_ASSERT_EQUAL(hb::m9::CompareInventory(empty, Reference()),
                  hb::m9::InventoryAction::DenyDevice);
  return UNIT_TEST_PASSED;
}

} // namespace

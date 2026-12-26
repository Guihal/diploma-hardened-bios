// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "M9InventoryGuardCore.hpp"

#include <cstring>

#include "HbCrypto.hpp"

namespace hb::m9 {
namespace {

bool GuidEqual(const Guid& left, const Guid& right)
{
  return std::memcmp(left.bytes, right.bytes, sizeof(left.bytes)) == 0;
}

bool PciEqual(const PciDeviceId& left, const PciDeviceId& right)
{
  return left.vendorId == right.vendorId && left.deviceId == right.deviceId &&
         left.subsystemVendorId == right.subsystemVendorId &&
         left.subsystemDeviceId == right.subsystemDeviceId &&
         left.classCode[0] == right.classCode[0] && left.classCode[1] == right.classCode[1] &&
         left.classCode[2] == right.classCode[2] && left.revisionId == right.revisionId;
}

// Порядок задаёт только каноническую раскладку мультимножества: поля
// сравниваются по одному, чтобы не зависеть от выравнивания структур.
int PciOrder(const PciDeviceId& left, const PciDeviceId& right)
{
  if (left.vendorId != right.vendorId) {
    return left.vendorId < right.vendorId ? -1 : 1;
  }
  if (left.deviceId != right.deviceId) {
    return left.deviceId < right.deviceId ? -1 : 1;
  }
  if (left.subsystemVendorId != right.subsystemVendorId) {
    return left.subsystemVendorId < right.subsystemVendorId ? -1 : 1;
  }
  if (left.subsystemDeviceId != right.subsystemDeviceId) {
    return left.subsystemDeviceId < right.subsystemDeviceId ? -1 : 1;
  }
  if (left.classCode[0] != right.classCode[0]) {
    return left.classCode[0] < right.classCode[0] ? -1 : 1;
  }
  if (left.classCode[1] != right.classCode[1]) {
    return left.classCode[1] < right.classCode[1] ? -1 : 1;
  }
  if (left.classCode[2] != right.classCode[2]) {
    return left.classCode[2] < right.classCode[2] ? -1 : 1;
  }
  if (left.revisionId != right.revisionId) {
    return left.revisionId < right.revisionId ? -1 : 1;
  }
  return 0;
}

bool DiskEqual(const DiskId& left, const DiskId& right)
{
  return left.busKind == right.busKind && left.vendorId == right.vendorId &&
         left.deviceId == right.deviceId && left.subsystemVendorId == right.subsystemVendorId &&
         left.subsystemDeviceId == right.subsystemDeviceId &&
         GuidEqual(left.diskGuid, right.diskGuid);
}

int DiskOrder(const DiskId& left, const DiskId& right)
{
  if (left.busKind != right.busKind) {
    return left.busKind < right.busKind ? -1 : 1;
  }
  if (left.vendorId != right.vendorId) {
    return left.vendorId < right.vendorId ? -1 : 1;
  }
  if (left.deviceId != right.deviceId) {
    return left.deviceId < right.deviceId ? -1 : 1;
  }
  if (left.subsystemVendorId != right.subsystemVendorId) {
    return left.subsystemVendorId < right.subsystemVendorId ? -1 : 1;
  }
  if (left.subsystemDeviceId != right.subsystemDeviceId) {
    return left.subsystemDeviceId < right.subsystemDeviceId ? -1 : 1;
  }
  return std::memcmp(left.diskGuid.bytes, right.diskGuid.bytes, sizeof(left.diskGuid.bytes));
}

template <typename T, typename Less>
void Sort(T* items, std::uint32_t count, Less less)
{
  for (std::uint32_t i = 1; i < count; ++i) {
    const T value = items[i];
    std::uint32_t j = i;
    while (j > 0 && less(value, items[j - 1]) < 0) {
      items[j] = items[j - 1];
      --j;
    }
    items[j] = value;
  }
}

bool SamePciSet(const HardwareInventory& expected, const HardwareInventory& actual)
{
  PciDeviceId left[kMaxPciDevices] {};
  PciDeviceId right[kMaxPciDevices] {};
  for (std::uint32_t i = 0; i < expected.pciCount; ++i) {
    left[i] = expected.pciDevices[i];
  }
  for (std::uint32_t i = 0; i < actual.pciCount; ++i) {
    right[i] = actual.pciDevices[i];
  }
  Sort(left, expected.pciCount, PciOrder);
  Sort(right, actual.pciCount, PciOrder);
  for (std::uint32_t i = 0; i < expected.pciCount; ++i) {
    if (!PciEqual(left[i], right[i])) {
      return false;
    }
  }
  return true;
}

bool SameDiskSet(const HardwareInventory& expected, const HardwareInventory& actual)
{
  DiskId left[kMaxDisks] {};
  DiskId right[kMaxDisks] {};
  for (std::uint32_t i = 0; i < expected.diskCount; ++i) {
    left[i] = expected.disks[i];
  }
  for (std::uint32_t i = 0; i < actual.diskCount; ++i) {
    right[i] = actual.disks[i];
  }
  Sort(left, expected.diskCount, DiskOrder);
  Sort(right, actual.diskCount, DiskOrder);
  for (std::uint32_t i = 0; i < expected.diskCount; ++i) {
    if (!DiskEqual(left[i], right[i])) {
      return false;
    }
  }
  return true;
}

} // namespace

// Глава 2, §2.3.3. Различие в любом байте серийного номера должно
// обнаруживаться даже при полном клонировании GPT. В ABI 2 помещается
// 128-битный отпечаток, исходный номер до хеширования не обрезается.
bool DecodeSerial(DiskBusKind kind, const std::uint8_t* response, std::size_t length, Guid& result)
{
  if (!response) return false;
  std::uint8_t ata[20];
  const std::uint8_t* serial = nullptr;
  std::size_t size = 0;
  switch (kind) {
    case DiskBusKind::Ata:
      if (length != 512) return false;
      // IDENTIFY DEVICE: слова 10..19, старший символ слова идёт первым.
      size = sizeof(ata);
      for (std::size_t i = 0; i < size; ++i) ata[i] = response[20 + (i ^ 1)];
      serial = ata;
      break;
    case DiskBusKind::Nvme:
      if (length != 4096) return false;
      serial = response + 4; // Identify Controller: SN, байты 4..23.
      size = 20;
      break;
    case DiskBusKind::Scsi:
      if (length < 4 || response[1] != 0x80 || (response[0] >> 5) != 0) return false;
      serial = response + 4;
      size = (static_cast<std::size_t>(response[2]) << 8) | response[3];
      if (size > length - 4) return false;
      break;
    default:
      return false;
  }
  // Нормализация для выпуска: ASCII, удалить только правое заполнение.
  while (size && (serial[size - 1] == ' ' || serial[size - 1] == 0)) --size;
  if (!size) return false;
  for (std::size_t i = 0; i < size; ++i) {
    if (serial[i] < 0x20 || serial[i] > 0x7e) return false;
  }
  Sha256Digest digest {};
  if (!Sha256(serial, size, digest.bytes)) return false;
  std::memcpy(result.bytes, digest.bytes, sizeof(result.bytes));
  return true;
}

bool CanonicalizeInventory(HardwareInventory& inventory)
{
  static_assert(sizeof(PciDeviceId) == 12 && sizeof(DiskId) == 28 &&
                sizeof(HardwareInventory) == 616, "HBIV: manifest ABI 2, X64 LE");
  if (inventory.pciCount > kMaxPciDevices || inventory.diskCount > kMaxDisks) return false;
  Sort(inventory.pciDevices, inventory.pciCount, PciOrder);
  Sort(inventory.disks, inventory.diskCount, DiskOrder);
  return true;
}

InventoryAction CompareInventory(const HardwareInventory& expected,
                                 const HardwareInventory& actual)
{
  if (expected.pciCount == 0 || expected.pciCount > kMaxPciDevices ||
      actual.pciCount > kMaxPciDevices) {
    return InventoryAction::DenyDevice;
  }
  if (expected.diskCount == 0 || expected.diskCount > kMaxDisks ||
      actual.diskCount > kMaxDisks) {
    return InventoryAction::DenyDisk;
  }
  if (expected.pciCount != actual.pciCount || !SamePciSet(expected, actual)) {
    return InventoryAction::DenyDevice;
  }
  if (expected.diskCount != actual.diskCount || !SameDiskSet(expected, actual)) {
    return InventoryAction::DenyDisk;
  }
  return InventoryAction::Allow;
}

} // namespace hb::m9

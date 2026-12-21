// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifest.hpp"
#include <limits>
#include "ManifestText.hpp"

namespace hb::manifest {
inline HbError ValidateRange(const RangeDigest& range)
{
  if (range.length == 0) {
    return HbError::ManifestRangeOrder;
  }
  if (range.offset > std::numeric_limits<std::uint64_t>::max() - range.length) {
    return HbError::ManifestRangeOverflow;
  }
  return HbError::None;
}

inline HbError ValidateEspEntry(const EspEntry& entry)
{
  for (std::uint8_t byte : entry.reserved) {
    if (byte != 0) {
      return HbError::ManifestReservedNotZero;
    }
  }
  HbError error = ValidatePath(entry.path);
  if (error != HbError::None) {
    return error;
  }
  if ((entry.attributes & ~kEfiFileValidAttributes) != 0) {
    return HbError::ManifestInvalidAttribute;
  }
  const bool isDirectoryBit = (entry.attributes & kEfiFileDirectory) != 0;
  switch (entry.kind) {
    case EspEntryKind::File:
      if (isDirectoryBit) {
        return HbError::ManifestInvalidAttribute;
      }
      break;
    case EspEntryKind::Directory:
      if (!isDirectoryBit) {
        return HbError::ManifestInvalidAttribute;
      }
      if (!IsZero(entry.digest)) {
        return HbError::ManifestInvalidAttribute;
      }
      break;
    default:
      return HbError::ManifestInvalidAttribute;
  }
  return HbError::None;
}

inline HbError ValidateInventory(const HardwareInventory& inventory)
{
  if (inventory.pciCount > kMaxPciDevices || inventory.diskCount > kMaxDisks) {
    return HbError::ManifestCountOutOfRange;
  }
  for (std::uint32_t i = 0; i < inventory.pciCount; ++i) {
    const PciDeviceId& device = inventory.pciDevices[i];
    for (std::uint32_t j = 0; j < i; ++j) {
      const PciDeviceId& other = inventory.pciDevices[j];
      if (device.vendorId == other.vendorId && device.deviceId == other.deviceId
          && device.subsystemVendorId == other.subsystemVendorId
          && device.subsystemDeviceId == other.subsystemDeviceId
          && device.classCode[0] == other.classCode[0]
          && device.classCode[1] == other.classCode[1]
          && device.classCode[2] == other.classCode[2]
          && device.revisionId == other.revisionId) {
        return HbError::ManifestDuplicateEntry;
      }
    }
  }
  for (std::uint32_t i = 0; i < inventory.diskCount; ++i) {
    const DiskId& disk = inventory.disks[i];
    if (disk.busKind < DiskBusKind::Ata || disk.busKind > DiskBusKind::Virtio) {
      return HbError::ManifestInvalidAttribute;
    }
    for (std::uint8_t byte : disk.reserved) {
      if (byte != 0) {
        return HbError::ManifestReservedNotZero;
      }
    }
    for (std::uint32_t j = 0; j < i; ++j) {
      const DiskId& other = inventory.disks[j];
      if (disk.busKind == other.busKind && disk.vendorId == other.vendorId
          && disk.deviceId == other.deviceId && disk.subsystemVendorId == other.subsystemVendorId
          && disk.subsystemDeviceId == other.subsystemDeviceId
          && std::memcmp(disk.diskGuid.bytes, other.diskGuid.bytes, sizeof(disk.diskGuid.bytes)) == 0) {
        return HbError::ManifestDuplicateEntry;
      }
    }
  }
  return HbError::None;
}

inline HbError ValidateKey(const KeyBlob& key)
{
  if (key.size > kMaxKeyBlob) {
    return HbError::ManifestKeyTooLarge;
  }
  if (key.reserved != 0) {
    return HbError::ManifestReservedNotZero;
  }
  for (std::size_t i = key.size; i < kMaxKeyBlob; ++i) {
    if (key.data[i] != 0) {
      return HbError::ManifestReservedNotZero;
    }
  }
  return HbError::None;
}
} // namespace hb::manifest

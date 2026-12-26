// SPDX-License-Identifier: BSD-2-Clause-Patent
// Разделы спецификации выпуска: инвентарь, перечень ESP, карта DXE.
#include "ReleaseSpecInternal.hpp"

#include <cstring>

namespace hb {
namespace release_detail {

bool ParseInventory(Reader& reader, HardwareInventory& inventory)
{
  if (!reader.Consume('{')) {
    return false;
  }
  bool seenPci = false;
  bool seenDisks = false;
  for (;;) {
    char key[16];
    if (!reader.String(key, sizeof(key)) || !reader.Consume(':')) {
      return false;
    }
    if (std::strcmp(key, "pci") == 0 && !seenPci) {
      seenPci = true;
      if (!reader.Consume('[')) {
        return false;
      }
      inventory.pciCount = 0;
      char next = '\0';
      if (!reader.Peek(next)) {
        return false;
      }
      if (next != ']') {
        for (;;) {
          if (inventory.pciCount >= kMaxPciDevices || !reader.Consume('{')) {
            return false;
          }
          PciDeviceId& device = inventory.pciDevices[inventory.pciCount];
          bool fields[6] = {};
          for (;;) {
            char name[32];
            if (!reader.String(name, sizeof(name)) || !reader.Consume(':')) {
              return false;
            }
            bool parsed = false;
            if (std::strcmp(name, "vendorId") == 0 && !fields[0]) {
              fields[0] = parsed = reader.U16(device.vendorId);
            } else if (std::strcmp(name, "deviceId") == 0 && !fields[1]) {
              fields[1] = parsed = reader.U16(device.deviceId);
            } else if (std::strcmp(name, "subsystemVendorId") == 0 && !fields[2]) {
              fields[2] = parsed = reader.U16(device.subsystemVendorId);
            } else if (std::strcmp(name, "subsystemDeviceId") == 0 && !fields[3]) {
              fields[3] = parsed = reader.U16(device.subsystemDeviceId);
            } else if (std::strcmp(name, "classCode") == 0 && !fields[4]) {
              fields[4] = true;
              parsed = reader.Consume('[') &&
                       reader.U8(device.classCode[0]) && reader.Consume(',') &&
                       reader.U8(device.classCode[1]) && reader.Consume(',') &&
                       reader.U8(device.classCode[2]) && reader.Consume(']');
            } else if (std::strcmp(name, "revisionId") == 0 && !fields[5]) {
              fields[5] = parsed = reader.U8(device.revisionId);
            }
            if (!parsed) {
              return false;
            }
            char separator = '\0';
            if (!reader.Peek(separator)) {
              return false;
            }
            if (separator == ',') {
              reader.Consume(',');
              continue;
            }
            if (!reader.Consume('}')) {
              return false;
            }
            for (bool value : fields) {
              if (!value) {
                return false;
              }
            }
            break;
          }
          ++inventory.pciCount;
          if (!reader.Peek(next)) {
            return false;
          }
          if (next == ',') {
            reader.Consume(',');
            continue;
          }
          if (!reader.Consume(']')) {
            return false;
          }
          break;
        }
      } else if (!reader.Consume(']')) {
        return false;
      }
    } else if (std::strcmp(key, "disks") == 0 && !seenDisks) {
      seenDisks = true;
      if (!reader.Consume('[')) {
        return false;
      }
      inventory.diskCount = 0;
      char next = '\0';
      if (!reader.Peek(next)) {
        return false;
      }
      if (next != ']') {
        for (;;) {
          if (inventory.diskCount >= kMaxDisks || !reader.Consume('{')) {
            return false;
          }
          DiskId& disk = inventory.disks[inventory.diskCount];
          bool fields[6] = {};
          bool serial = false;
          for (;;) {
            char name[32];
            if (!reader.String(name, sizeof(name)) || !reader.Consume(':')) {
              return false;
            }
            bool parsed = false;
            if (std::strcmp(name, "busKind") == 0 && !fields[0]) {
              std::uint8_t kind = 0;
              fields[0] = parsed = reader.U8(kind);
              disk.busKind = static_cast<DiskBusKind>(kind);
            } else if (std::strcmp(name, "vendorId") == 0 && !fields[1]) {
              fields[1] = parsed = reader.U16(disk.vendorId);
            } else if (std::strcmp(name, "deviceId") == 0 && !fields[2]) {
              fields[2] = parsed = reader.U16(disk.deviceId);
            } else if (std::strcmp(name, "subsystemVendorId") == 0 && !fields[3]) {
              fields[3] = parsed = reader.U16(disk.subsystemVendorId);
            } else if (std::strcmp(name, "subsystemDeviceId") == 0 && !fields[4]) {
              fields[4] = parsed = reader.U16(disk.subsystemDeviceId);
            } else if (!fields[5] && (std::strcmp(name, "diskGuid") == 0 ||
                                       std::strcmp(name, "serialHash") == 0)) {
              serial = std::strcmp(name, "serialHash") == 0;
              fields[5] = parsed = reader.HexFixed(disk.diskGuid.bytes, sizeof(disk.diskGuid.bytes));
            }
            if (!parsed) {
              return false;
            }
            char separator = '\0';
            if (!reader.Peek(separator)) {
              return false;
            }
            if (separator == ',') {
              reader.Consume(',');
              continue;
            }
            if (!reader.Consume('}')) {
              return false;
            }
            for (bool value : fields) {
              if (!value) {
                return false;
              }
            }
            if (serial != (disk.busKind != DiskBusKind::Virtio)) return false;
            break;
          }
          ++inventory.diskCount;
          if (!reader.Peek(next)) {
            return false;
          }
          if (next == ',') {
            reader.Consume(',');
            continue;
          }
          if (!reader.Consume(']')) {
            return false;
          }
          break;
        }
      } else if (!reader.Consume(']')) {
        return false;
      }
    } else {
      return false;
    }
    char next = '\0';
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    return reader.Consume('}') && seenPci && seenDisks;
  }
}

bool ParseEsp(Reader& reader, ManifestBody& body)
{
  if (!reader.Consume('[')) {
    return false;
  }
  body.espEntryCount = 0;
  char next = '\0';
  if (!reader.Peek(next)) {
    return false;
  }
  if (next == ']') {
    return reader.Consume(']');
  }
  for (;;) {
    if (body.espEntryCount >= kMaxEspEntries || !reader.Consume('{')) {
      return false;
    }
    EspEntry& entry = body.espEntries[body.espEntryCount];
    entry = EspEntry {};
    bool kindSeen = false;
    bool pathSeen = false;
    bool attributesSeen = false;
    bool digestSeen = false;
    for (;;) {
      char name[16];
      if (!reader.String(name, sizeof(name)) || !reader.Consume(':')) {
        return false;
      }
      bool parsed = false;
      if (std::strcmp(name, "kind") == 0 && !kindSeen) {
        kindSeen = true;
        char value[12];
        if (!reader.String(value, sizeof(value))) {
          return false;
        }
        if (std::strcmp(value, "file") == 0) {
          entry.kind = EspEntryKind::File;
          parsed = true;
        } else if (std::strcmp(value, "directory") == 0) {
          entry.kind = EspEntryKind::Directory;
          parsed = true;
        }
      } else if (std::strcmp(name, "path") == 0 && !pathSeen) {
        pathSeen = parsed = reader.String(entry.path, sizeof(entry.path));
      } else if (std::strcmp(name, "attributes") == 0 && !attributesSeen) {
        attributesSeen = parsed = reader.U64(entry.attributes);
      } else if (std::strcmp(name, "digest") == 0 && !digestSeen) {
        digestSeen = parsed = ParseDigest(reader, entry.digest);
      }
      if (!parsed) {
        return false;
      }
      char separator = '\0';
      if (!reader.Peek(separator)) {
        return false;
      }
      if (separator == ',') {
        reader.Consume(',');
        continue;
      }
      if (!reader.Consume('}') || !kindSeen || !pathSeen || !attributesSeen || !digestSeen) {
        return false;
      }
      break;
    }
    ++body.espEntryCount;
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    return reader.Consume(']');
  }
}

bool ParseDxeRanges(Reader& reader, ManifestBody& body)
{
  if (!reader.Consume('[')) {
    return false;
  }
  body.dxeRangeCount = 0;
  char next = '\0';
  if (!reader.Peek(next)) {
    return false;
  }
  if (next == ']') {
    return reader.Consume(']');
  }
  for (;;) {
    if (body.dxeRangeCount >= kMaxDxeRanges || !reader.Consume('{')) {
      return false;
    }
    RangeDigest& range = body.dxeRanges[body.dxeRangeCount];
    range = RangeDigest {};
    bool seen[3] = {};
    for (;;) {
      char name[16];
      if (!reader.String(name, sizeof(name)) || !reader.Consume(':')) {
        return false;
      }
      bool parsed = false;
      if (std::strcmp(name, "offset") == 0 && !seen[0]) {
        seen[0] = parsed = reader.U64(range.offset);
      } else if (std::strcmp(name, "length") == 0 && !seen[1]) {
        seen[1] = parsed = reader.U64(range.length);
      } else if (std::strcmp(name, "digest") == 0 && !seen[2]) {
        seen[2] = parsed = ParseDigest(reader, range.digest);
      }
      if (!parsed) {
        return false;
      }
      char separator = '\0';
      if (!reader.Peek(separator)) {
        return false;
      }
      if (separator == ',') {
        reader.Consume(',');
        continue;
      }
      if (!reader.Consume('}') || !seen[0] || !seen[1] || !seen[2]) {
        return false;
      }
      break;
    }
    ++body.dxeRangeCount;
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    return reader.Consume(']');
  }
}

} // namespace release_detail
} // namespace hb

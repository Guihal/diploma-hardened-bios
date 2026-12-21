/** @file
  M9 InventoryGuard: чтение фактического состава аппаратуры.

  PCI/PCIe: обход всех корневых мостов через EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL
  (номера шин и BAR летучи и в инвентарь не входят). Функции устройства
  читаются только при установленном бите multifunction у функции 0, иначе
  конфигурационное пространство отвечает фантомом.

  Накопители: целые диски (не логические разделы) с BlockIo; идентификатор —
  тип шины, PCI-идентичность контроллера и DiskGUID заголовка GPT (LBA 1)
  через EFI_DISK_IO_PROTOCOL. Серийного номера у virtio-blk нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "M9InventoryGuardInternal.hpp"

extern "C" {
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/AtaPassThru.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DiskIo.h>
#include <Protocol/NvmExpressPassthru.h>
#include <Protocol/PciIo.h>
#include <Protocol/PciRootBridgeIo.h>
#include <Protocol/ScsiPassThruExt.h>
#include <Protocol/VirtioDevice.h>
}

namespace hb::m9 {
namespace {

constexpr std::size_t kSectorSize = 512;
constexpr std::uint64_t kGptHeaderLba = 1;
constexpr std::size_t kGptDiskGuidOffset = 56;
constexpr std::size_t kMaxSeenCoordinates = 64;

/// Обход одного корневого моста: координаты (segment, bus, device, function)
/// дедуплицируют шины, если несколько мостов отображают одно пространство.
class PciScanner final {
 public:
  PciScanner(EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL* root, HardwareInventory& inventory)
      : root_(root), inventory_(inventory)
  {
  }

  void ScanAllBuses()
  {
    for (std::uint32_t bus = 0; bus <= 0xFF; ++bus) {
      for (std::uint8_t device = 0; device < 32; ++device) {
        ScanDevice(static_cast<std::uint8_t>(bus), device);
      }
    }
  }

 private:
  struct Coordinate {
    std::uint32_t segment;
    std::uint8_t bus;
    std::uint8_t device;
    std::uint8_t function;
  };

  bool Read32(std::uint8_t bus, std::uint8_t device, std::uint8_t function, std::uint8_t reg,
              std::uint32_t& value)
  {
    return !EFI_ERROR(root_->Pci.Read(root_, EfiPciWidthUint32,
                                     EFI_PCI_ADDRESS(bus, device, function, reg), 1, &value));
  }

  bool Read8(std::uint8_t bus, std::uint8_t device, std::uint8_t function, std::uint8_t reg,
             std::uint8_t& value)
  {
    return !EFI_ERROR(root_->Pci.Read(root_, EfiPciWidthUint8,
                                     EFI_PCI_ADDRESS(bus, device, function, reg), 1, &value));
  }

  bool NewCoordinate(std::uint8_t bus, std::uint8_t device, std::uint8_t function)
  {
    for (std::size_t i = 0; i < seenCount_; ++i) {
      if (seen_[i].segment == root_->SegmentNumber && seen_[i].bus == bus &&
          seen_[i].device == device && seen_[i].function == function) {
        return false;
      }
    }
    if (seenCount_ >= kMaxSeenCoordinates) {
      return false;
    }
    seen_[seenCount_++] = Coordinate {root_->SegmentNumber, bus, device, function};
    return true;
  }

  void AddFunction(std::uint8_t bus, std::uint8_t device, std::uint8_t function)
  {
    std::uint32_t header0 = 0;
    if (!Read32(bus, device, function, 0, header0) || (header0 & 0xFFFFu) == 0xFFFFu) {
      return;
    }
    if (!NewCoordinate(bus, device, function) || inventory_.pciCount >= kMaxPciDevices) {
      return;
    }
    std::uint32_t classRevision = 0;
    std::uint32_t subsystem = 0;
    (void)Read32(bus, device, function, 8, classRevision);
    (void)Read32(bus, device, function, 0x2C, subsystem);
    PciDeviceId& id = inventory_.pciDevices[inventory_.pciCount];
    id.vendorId = static_cast<std::uint16_t>(header0 & 0xFFFFu);
    id.deviceId = static_cast<std::uint16_t>(header0 >> 16);
    id.revisionId = static_cast<std::uint8_t>(classRevision & 0xFFu);
    id.classCode[2] = static_cast<std::uint8_t>((classRevision >> 8) & 0xFFu);
    id.classCode[1] = static_cast<std::uint8_t>((classRevision >> 16) & 0xFFu);
    id.classCode[0] = static_cast<std::uint8_t>((classRevision >> 24) & 0xFFu);
    id.subsystemVendorId = static_cast<std::uint16_t>(subsystem & 0xFFFFu);
    id.subsystemDeviceId = static_cast<std::uint16_t>(subsystem >> 16);
    ++inventory_.pciCount;
  }

  void ScanDevice(std::uint8_t bus, std::uint8_t device)
  {
    std::uint32_t header0 = 0;
    if (!Read32(bus, device, 0, 0, header0) || (header0 & 0xFFFFu) == 0xFFFFu) {
      return;
    }
    std::uint8_t headerType = 0;
    (void)Read8(bus, device, 0, 0x0E, headerType);
    const std::uint8_t functionCount = (headerType & 0x80u) != 0 ? 8 : 1;
    for (std::uint8_t function = 0; function < functionCount; ++function) {
      AddFunction(bus, device, function);
    }
  }

  EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL* root_;
  HardwareInventory& inventory_;
  Coordinate seen_[kMaxSeenCoordinates] {};
  std::size_t seenCount_ = 0;
};

bool CollectPci(HardwareInventory& inventory)
{
  EFI_HANDLE* handles = nullptr;
  UINTN count = 0;
  const EFI_STATUS status = gBS->LocateHandleBuffer(ByProtocol, &gEfiPciRootBridgeIoProtocolGuid,
                                                   nullptr, &count, &handles);
  if (EFI_ERROR(status) || count == 0 || handles == nullptr) {
    return false;
  }
  for (UINTN i = 0; i < count; ++i) {
    EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL* root = nullptr;
    if (!EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiPciRootBridgeIoProtocolGuid,
                                      reinterpret_cast<VOID**>(&root))) &&
        root != nullptr) {
      PciScanner(root, inventory).ScanAllBuses();
    }
  }
  gBS->FreePool(handles);
  return inventory.pciCount > 0;
}

// --- Накопители -------------------------------------------------------------

EFI_HANDLE FindAncestor(EFI_HANDLE handle, EFI_GUID* guid)
{
  EFI_DEVICE_PATH_PROTOCOL* path = DevicePathFromHandle(handle);
  if (path == nullptr) {
    return nullptr;
  }
  EFI_DEVICE_PATH_PROTOCOL* remaining = path;
  EFI_HANDLE ancestor = nullptr;
  if (EFI_ERROR(gBS->LocateDevicePath(guid, &remaining, &ancestor))) {
    return nullptr;
  }
  return ancestor;
}

bool DetectBusKind(EFI_HANDLE handle, DiskBusKind& kind)
{
  void* protocol = nullptr;
  if (!EFI_ERROR(gBS->HandleProtocol(handle, &gVirtioDeviceProtocolGuid, &protocol)) &&
      protocol != nullptr) {
    kind = DiskBusKind::Virtio;
    return true;
  }
  if (FindAncestor(handle, &gEfiAtaPassThruProtocolGuid) != nullptr) {
    kind = DiskBusKind::Ata;
    return true;
  }
  if (FindAncestor(handle, &gEfiNvmExpressPassThruProtocolGuid) != nullptr) {
    kind = DiskBusKind::Nvme;
    return true;
  }
  if (FindAncestor(handle, &gEfiExtScsiPassThruProtocolGuid) != nullptr) {
    kind = DiskBusKind::Scsi;
    return true;
  }
  return false;
}

bool ReadControllerIdentity(EFI_HANDLE handle, DiskId& id)
{
  const EFI_HANDLE pciHandle = FindAncestor(handle, &gEfiPciIoProtocolGuid);
  EFI_PCI_IO_PROTOCOL* pciIo = nullptr;
  if (pciHandle == nullptr ||
      EFI_ERROR(gBS->HandleProtocol(pciHandle, &gEfiPciIoProtocolGuid,
                                    reinterpret_cast<VOID**>(&pciIo))) ||
      pciIo == nullptr) {
    return false;
  }
  std::uint16_t vendor = 0;
  std::uint16_t device = 0;
  std::uint16_t subsystemVendor = 0;
  std::uint16_t subsystemDevice = 0;
  if (EFI_ERROR(pciIo->Pci.Read(pciIo, EfiPciIoWidthUint16, 0, 1, &vendor)) ||
      EFI_ERROR(pciIo->Pci.Read(pciIo, EfiPciIoWidthUint16, 2, 1, &device)) ||
      EFI_ERROR(pciIo->Pci.Read(pciIo, EfiPciIoWidthUint16, 0x2C, 1, &subsystemVendor)) ||
      EFI_ERROR(pciIo->Pci.Read(pciIo, EfiPciIoWidthUint16, 0x2E, 1, &subsystemDevice))) {
    return false;
  }
  id.vendorId = vendor;
  id.deviceId = device;
  id.subsystemVendorId = subsystemVendor;
  id.subsystemDeviceId = subsystemDevice;
  return true;
}

bool ReadDiskGuid(EFI_DISK_IO_PROTOCOL* diskIo, std::uint32_t mediaId, Guid& guid)
{
  std::uint8_t sector[kSectorSize] {};
  if (diskIo == nullptr ||
      EFI_ERROR(diskIo->ReadDisk(diskIo, mediaId, kGptHeaderLba * kSectorSize, kSectorSize,
                                sector)) ||
      CompareMem(sector, "EFI PART", 8) != 0) {
    return false;
  }
  CopyMem(guid.bytes, sector + kGptDiskGuidOffset, sizeof(guid.bytes));
  return true;
}

void CollectDisks(HardwareInventory& inventory)
{
  EFI_HANDLE* handles = nullptr;
  UINTN count = 0;
  if (EFI_ERROR(gBS->LocateHandleBuffer(ByProtocol, &gEfiBlockIoProtocolGuid, nullptr, &count,
                                       &handles))) {
    return;
  }
  for (UINTN i = 0; i < count && inventory.diskCount < kMaxDisks; ++i) {
    EFI_BLOCK_IO_PROTOCOL* block = nullptr;
    EFI_DISK_IO_PROTOCOL* diskIo = nullptr;
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiBlockIoProtocolGuid,
                                     reinterpret_cast<VOID**>(&block))) ||
        block == nullptr || block->Media == nullptr || !block->Media->MediaPresent ||
        block->Media->LogicalPartition ||
        EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiDiskIoProtocolGuid,
                                      reinterpret_cast<VOID**>(&diskIo))) ||
        diskIo == nullptr) {
      continue;
    }
    DiskId id {};
    if (!DetectBusKind(handles[i], id.busKind)) {
      DEBUG((DEBUG_WARN, "M9: тип шины накопителя не определён, запись пропущена\n"));
      continue;
    }
    if (!ReadControllerIdentity(handles[i], id)) {
      DEBUG((DEBUG_WARN, "M9: PCI-идентичность контроллера накопителя не прочитана\n"));
    }
    if (!ReadDiskGuid(diskIo, block->Media->MediaId, id.diskGuid)) {
      DEBUG((DEBUG_WARN, "M9: заголовок GPT накопителя не прочитан\n"));
      ZeroMem(&id.diskGuid, sizeof(id.diskGuid));
    }
    inventory.disks[inventory.diskCount++] = id;
  }
  if (handles != nullptr) {
    gBS->FreePool(handles);
  }
}

} // namespace

bool ReadActualInventory(HardwareInventory& inventory)
{
  inventory = {};
  if (!CollectPci(inventory)) {
    return false;
  }
  CollectDisks(inventory);
  return true;
}

} // namespace hb::m9

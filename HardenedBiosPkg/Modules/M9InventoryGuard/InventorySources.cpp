/** @file
  M9 InventoryGuard: чтение фактического состава аппаратуры.

  PCI/PCIe: обход всех корневых мостов через EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL
  (номера шин и BAR летучи и в инвентарь не входят). Функции устройства
  читаются только при установленном бите multifunction у функции 0, иначе
  конфигурационное пространство отвечает фантомом.

  Накопители: целые диски (не логические разделы) с BlockIo; идентификатор —
  тип шины, PCI-идентичность контроллера и серийный номер из PassThru.
  Только у virtio-blk вместо серийного номера используется DiskGUID GPT.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "M9InventoryGuardInternal.hpp"
#include "M9InventoryGuardCore.hpp"

extern "C" {
#include <IndustryStandard/Atapi.h>
#include <IndustryStandard/Nvme.h>
#include <IndustryStandard/Scsi.h>
#include <Library/MemoryAllocationLib.h>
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

class PciScanner final {
 public:
  PciScanner(EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL* root, HardwareInventory& inventory)
      : root_(root), inventory_(inventory)
  {
  }

  bool ScanAllBuses()
  {
    for (std::uint32_t bus = 0; bus <= 0xFF; ++bus) {
      for (std::uint8_t device = 0; device < 32; ++device) {
        if (!ScanDevice(static_cast<std::uint8_t>(bus), device)) {
          return false;
        }
      }
    }
    return true;
  }

 private:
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

  bool AddFunction(std::uint8_t bus, std::uint8_t device, std::uint8_t function,
                   std::uint32_t header0)
  {
    if (inventory_.pciCount >= kMaxPciDevices) {
      return false;
    }
    std::uint32_t classRevision = 0;
    std::uint32_t subsystem = 0;
    if (!Read32(bus, device, function, 8, classRevision) ||
        !Read32(bus, device, function, 0x2C, subsystem)) {
      return false;
    }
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
    return true;
  }

  bool ScanDevice(std::uint8_t bus, std::uint8_t device)
  {
    std::uint32_t header = 0;
    if (!Read32(bus, device, 0, 0, header)) {
      return false;
    }
    if ((header & 0xFFFFu) == 0xFFFFu) {
      return true;
    }
    std::uint8_t type = 0;
    if (!Read8(bus, device, 0, 0x0E, type) || !AddFunction(bus, device, 0, header)) {
      return false;
    }
    if (type & 0x80u) {
      for (std::uint8_t function = 1; function < 8; ++function) {
        if (!Read32(bus, device, function, 0, header) ||
            ((header & 0xFFFFu) != 0xFFFFu && !AddFunction(bus, device, function, header))) {
          return false;
        }
      }
    }
    return true;
  }

  EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL* root_;
  HardwareInventory& inventory_;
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
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiPciRootBridgeIoProtocolGuid,
                                      reinterpret_cast<VOID**>(&root))) ||
        !root || !PciScanner(root, inventory).ScanAllBuses()) {
      gBS->FreePool(handles);
      return false;
    }
  }
  gBS->FreePool(handles);
  return inventory.pciCount > 0;
}

// --- Накопители -------------------------------------------------------------

EFI_HANDLE FindAncestor(EFI_HANDLE handle, EFI_GUID* guid, EFI_DEVICE_PATH_PROTOCOL** node = nullptr)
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
  if (node) *node = remaining;
  return ancestor;
}

// Один синхронный запрос к устройству, адресованному остатком его пути.
// Порт, namespace и LUN в манифесте не фиксируются (глава 2, §2.3.3).
constexpr UINT64 kTimeout = 5 * 10000000ULL; // 5 с, единицы 100 нс.

bool Identify(EFI_ATA_PASS_THRU_PROTOCOL* ata, EFI_DEVICE_PATH_PROTOCOL* node,
              UINT8* data, VOID* auxiliary, Guid& result)
{
  UINT16 port, multiplier;
  if (ata->GetDevice(ata, node, &port, &multiplier) != EFI_SUCCESS) return false;
  EFI_ATA_COMMAND_BLOCK cmd {};
  cmd.AtaCommand = ATA_CMD_IDENTIFY_DRIVE;
  cmd.AtaDeviceHead = static_cast<UINT8>(0xe0 | (multiplier == 0xffff ? 0 : multiplier << 4));
  EFI_ATA_PASS_THRU_COMMAND_PACKET packet {};
  packet.Acb = &cmd;
  packet.Asb = static_cast<EFI_ATA_STATUS_BLOCK*>(auxiliary);
  packet.InDataBuffer = data;
  packet.InTransferLength = sizeof(ATA_IDENTIFY_DATA);
  packet.Protocol = EFI_ATA_PASS_THRU_PROTOCOL_PIO_DATA_IN;
  packet.Length = EFI_ATA_PASS_THRU_LENGTH_BYTES | EFI_ATA_PASS_THRU_LENGTH_SECTOR_COUNT;
  packet.Timeout = kTimeout;
  return ata->PassThru(ata, port, multiplier, &packet, nullptr) == EFI_SUCCESS &&
         !(packet.Asb->AtaStatus & (BIT7 | BIT5 | BIT0)) &&
         DecodeSerial(DiskBusKind::Ata, data, packet.InTransferLength, result);
}

bool Identify(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL* nvme, EFI_DEVICE_PATH_PROTOCOL* node,
              UINT8* data, VOID*, Guid& result)
{
  UINT32 ns;
  if (nvme->GetNamespace(nvme, node, &ns) != EFI_SUCCESS || !ns) return false;
  EFI_NVM_EXPRESS_COMMAND cmd {};
  cmd.Cdw0.Opcode = NVME_ADMIN_IDENTIFY_CMD;
  cmd.Cdw10 = 1; // CNS=1, NSID=0: Identify Controller
  cmd.Flags = CDW10_VALID;
  EFI_NVM_EXPRESS_COMPLETION completion {};
  EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET packet {};
  packet.NvmeCmd = &cmd;
  packet.NvmeCompletion = &completion;
  packet.TransferBuffer = data;
  packet.TransferLength = sizeof(NVME_ADMIN_CONTROLLER_DATA);
  packet.CommandTimeout = kTimeout;
  packet.QueueType = NVME_ADMIN_QUEUE;
  return nvme->PassThru(nvme, 0, &packet, nullptr) == EFI_SUCCESS &&
         !(completion.DW3 & 0xfffe0000u) &&
         DecodeSerial(DiskBusKind::Nvme, data, packet.TransferLength, result);
}

bool Identify(EFI_EXT_SCSI_PASS_THRU_PROTOCOL* scsi, EFI_DEVICE_PATH_PROTOCOL* node,
              UINT8* data, VOID* auxiliary, Guid& result)
{
  UINT8 address[TARGET_MAX_BYTES] {};
  UINT8* target = address;
  UINT64 lun;
  if (scsi->GetTargetLun(scsi, node, &target, &lun) != EFI_SUCCESS || !target) return false;
  // INQUIRY, EVPD=1, страница Unit Serial Number.
  UINT8 cdb[] = {EFI_SCSI_OP_INQUIRY, 1, 0x80, 0, 255, 0};
  EFI_EXT_SCSI_PASS_THRU_SCSI_REQUEST_PACKET packet {};
  packet.Cdb = cdb;
  packet.CdbLength = sizeof(cdb);
  packet.InDataBuffer = data;
  packet.InTransferLength = cdb[4];
  packet.SenseData = auxiliary;
  packet.SenseDataLength = sizeof(EFI_SCSI_SENSE_DATA);
  packet.DataDirection = EFI_EXT_SCSI_DATA_DIRECTION_READ;
  packet.Timeout = kTimeout;
  return scsi->PassThru(scsi, target, lun, &packet, nullptr) == EFI_SUCCESS &&
         packet.HostAdapterStatus == EFI_EXT_SCSI_STATUS_HOST_ADAPTER_OK &&
         packet.TargetStatus == EFI_EXT_SCSI_STATUS_TARGET_GOOD &&
         packet.InTransferLength <= cdb[4] &&
         DecodeSerial(DiskBusKind::Scsi, data, packet.InTransferLength, result);
}

template <typename Protocol>
bool ReadSerial(EFI_HANDLE controller, EFI_GUID* guid, EFI_DEVICE_PATH_PROTOCOL* node, Guid& result)
{
  Protocol* protocol = nullptr;
  if (!node || IsDevicePathEnd(node) ||
      EFI_ERROR(gBS->HandleProtocol(controller, guid, reinterpret_cast<VOID**>(&protocol))) ||
      !protocol || !protocol->Mode) return false;
  const UINTN align = protocol->Mode->IoAlign;
  if ((align && (align & (align - 1))) || align > SIZE_64KB) return false;
  const UINTN stride = align > EFI_PAGE_SIZE ? align : EFI_PAGE_SIZE;
  const UINTN pages = EFI_SIZE_TO_PAGES(2 * stride);
  auto* data = static_cast<UINT8*>(AllocateAlignedPages(pages, stride));
  if (!data) return false;
  ZeroMem(data, 2 * stride);
  const bool ok = Identify(protocol, node, data, data + stride, result);
  FreeAlignedPages(data, pages);
  return ok;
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

bool ReadIdentity(EFI_HANDLE handle, UINT32 mediaId, DiskId& id)
{
  VOID* virtio = nullptr;
  if (!EFI_ERROR(gBS->HandleProtocol(handle, &gVirtioDeviceProtocolGuid, &virtio)) && virtio) {
    id.busKind = DiskBusKind::Virtio;
    EFI_DISK_IO_PROTOCOL* io = nullptr;
    return !EFI_ERROR(gBS->HandleProtocol(handle, &gEfiDiskIoProtocolGuid,
                                          reinterpret_cast<VOID**>(&io))) &&
           ReadDiskGuid(io, mediaId, id.diskGuid);
  }
  EFI_DEVICE_PATH_PROTOCOL* node = nullptr;
  if (auto h = FindAncestor(handle, &gEfiAtaPassThruProtocolGuid, &node)) {
    id.busKind = DiskBusKind::Ata;
    return ReadSerial<EFI_ATA_PASS_THRU_PROTOCOL>(h, &gEfiAtaPassThruProtocolGuid, node, id.diskGuid);
  }
  if (auto h = FindAncestor(handle, &gEfiNvmExpressPassThruProtocolGuid, &node)) {
    id.busKind = DiskBusKind::Nvme;
    return ReadSerial<EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL>(h, &gEfiNvmExpressPassThruProtocolGuid,
                                                         node, id.diskGuid);
  }
  if (auto h = FindAncestor(handle, &gEfiExtScsiPassThruProtocolGuid, &node)) {
    id.busKind = DiskBusKind::Scsi;
    return ReadSerial<EFI_EXT_SCSI_PASS_THRU_PROTOCOL>(h, &gEfiExtScsiPassThruProtocolGuid,
                                                      node, id.diskGuid);
  }
  return false;
}

bool CollectDisks(HardwareInventory& inventory)
{
  EFI_HANDLE* handles = nullptr;
  UINTN count = 0;
  if (EFI_ERROR(gBS->LocateHandleBuffer(ByProtocol, &gEfiBlockIoProtocolGuid, nullptr, &count,
                                       &handles))) {
    return false;
  }
  bool complete = true;
  for (UINTN i = 0; i < count; ++i) {
    EFI_BLOCK_IO_PROTOCOL* block = nullptr;
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiBlockIoProtocolGuid,
                                     reinterpret_cast<VOID**>(&block))) ||
        !block || !block->Media) {
      complete = false;
      break;
    }
    if (!block->Media->MediaPresent || block->Media->LogicalPartition) {
      continue;
    }
    DiskId id {};
    if (inventory.diskCount >= kMaxDisks || !ReadControllerIdentity(handles[i], id) ||
        !ReadIdentity(handles[i], block->Media->MediaId, id)) {
      complete = false;
      break;
    }
    inventory.disks[inventory.diskCount++] = id;
  }
  gBS->FreePool(handles);
  return complete;
}

} // namespace

HbError ReadActualInventory(HardwareInventory& inventory)
{
  inventory = {};
  if (!CollectPci(inventory)) {
    return HbError::HardwareDeviceMismatch;
  }
  return CollectDisks(inventory) ? HbError::None : HbError::HardwareDiskMismatch;
}

} // namespace hb::m9

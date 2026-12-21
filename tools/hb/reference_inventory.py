"""Эталонный состав аппаратуры эталонной ВМ.

Единственный владелец ожидаемого инвентаря, который пакет выпуска записывает в
манифест (docs/architecture.md, «Контроль состава аппаратуры»). Значения
прочитаны из конфигурационного пространства стенда q35 (tools/hb/stand.py):

- q35: корневой мост 8086:29C0, ISA-мост 8086:2918, SATA 8086:2922,
  SMBus 8086:2930;
- VGA 1234:1111 (VGA_ARGS стенда);
- virtio-blk 1AF4:1001 (диск стенда).

Устройства q35 отдают subsystem 1AF4:1100, virtio-blk — 1AF4:0002.
Летучие поля (шина, BAR) не входят. Список отсортирован по VID/DID.
"""

PCI_DEVICES = (
    {"vendorId": 0x1234, "deviceId": 0x1111, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x1100, "classCode": [0x03, 0x00, 0x00], "revisionId": 0x02},
    {"vendorId": 0x1AF4, "deviceId": 0x1001, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x0002, "classCode": [0x01, 0x00, 0x00], "revisionId": 0x00},
    {"vendorId": 0x8086, "deviceId": 0x2918, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x1100, "classCode": [0x06, 0x01, 0x00], "revisionId": 0x02},
    {"vendorId": 0x8086, "deviceId": 0x2922, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x1100, "classCode": [0x01, 0x06, 0x01], "revisionId": 0x02},
    {"vendorId": 0x8086, "deviceId": 0x2930, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x1100, "classCode": [0x0C, 0x05, 0x00], "revisionId": 0x02},
    {"vendorId": 0x8086, "deviceId": 0x29C0, "subsystemVendorId": 0x1AF4,
     "subsystemDeviceId": 0x1100, "classCode": [0x06, 0x00, 0x00], "revisionId": 0x00},
)

# DiskBusKind::Virtio (HbManifestFields.hpp).
DISK_BUS_KIND_VIRTIO = 4

# PCI-идентичность контроллера virtio-blk.
DISK_CONTROLLER = {"vendorId": 0x1AF4, "deviceId": 0x1001,
                   "subsystemVendorId": 0x1AF4, "subsystemDeviceId": 0x0002}


def pci_inventory():
    """Копия списка PCI-устройств для спецификации манифеста."""
    return [dict(device) for device in PCI_DEVICES]

/** @file
  M5 BootGuard: проверка носителя (MBR, обе копии GPT, ESP) и разрешающего
  перечня ESP из манифеста выпуска.

  Части:
  - VerifyDisk: MBR по дайджесту манифеста, основная копия GPT по дайджесту
    манифеста (LBA1..34), резервная копия структурно и по равенству записей,
    единственный ESP-раздел;
  - WalkEsp: обход FAT от корня, канонические пути, атрибуты, дайджесты файлов
    (содержимое UKI исключено — его проверяет M6 при LoadImage);
  - CheckBootMedia: связывает ESP-раздел GPT с установленной FAT и сверяет
    перечень.

  DERIVED (UNIT-5.3):
  - размер сектора 512: манифест задаёт LBA дайджестов в 512-байтных секторах;
  - резервная GPT сверяется с основной (равенство записей, DiskGUID, CRC), а не
    с манифестом: манифест содержит только LBA1..34;
  - ESP определяется по типу раздела EFI System Partition и совпадению
    PartitionStart из HardDrive device path с LBA раздела GPT;
  - массив записей GPT начинается с LBA2 (основная) и кончается перед
    заголовком резервной копии; дайджест манифеста покрывает ровно 32 сектора
    записей;
  - имена FAT переводятся в ASCII: не-ASCII имя отвергается, а не угадывается;
  - пределы (64 записи, глубина 16, файл 16 МиБ, UKI 64 МиБ) ограничивают
    враждебный образ ESP.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "BootGuardInternal.hpp"

extern "C" {
#include <Library/DevicePathLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Protocol/DevicePath.h>
}

#include <HbCrypto.hpp>
#include <HbInventoryGuard.hpp>
#include "../../Library/HbSecManifestCheck/PlatformManifest.hpp"

namespace hb::m5 {
namespace {

constexpr std::uint64_t kSectorSize = 512;
constexpr std::uint64_t kManifestGptSectors = 34; // LBA1..34
constexpr std::uint64_t kEntryArraySectors = 32;  // 128 записей по 128 байт

struct AlignedBuffer {
  void* base = nullptr;
  std::uint8_t* data = nullptr;
  std::size_t size = 0;

  bool Allocate(std::size_t bytes, std::size_t alignment)
  {
    if (alignment < sizeof(void*)) {
      alignment = sizeof(void*);
    }
    if ((alignment & (alignment - 1)) != 0) {
      return false;
    }
    base = AllocatePool(bytes + alignment);
    if (base == nullptr) {
      return false;
    }
    const UINTN address = (reinterpret_cast<UINTN>(base) + alignment - 1) & ~(alignment - 1);
    data = reinterpret_cast<std::uint8_t*>(address);
    size = bytes;
    return true;
  }
  ~AlignedBuffer()
  {
    if (base != nullptr) {
      FreePool(base);
    }
  }
};

bool ReadBlocks(EFI_BLOCK_IO_PROTOCOL* io, std::uint64_t lba, std::size_t bytes, void* buffer)
{
  if (io == nullptr || io->Media == nullptr || !io->Media->MediaPresent) {
    return false;
  }
  return !EFI_ERROR(io->ReadBlocks(io, io->Media->MediaId, lba, bytes, buffer)) &&
         (bytes % io->Media->BlockSize) == 0;
}

// --- Диск и GPT ------------------------------------------------------------

HbError VerifyDisk(EFI_BLOCK_IO_PROTOCOL* disk, const ManifestReader& manifest,
                   std::uint64_t& espFirstLba, std::uint64_t& espLastLba)
{
  if (disk == nullptr || disk->Media == nullptr || !disk->Media->MediaPresent ||
      disk->Media->BlockSize != kSectorSize || disk->Media->LastBlock < kManifestGptSectors) {
    return HbError::BootRecordsMismatch;
  }
  const std::uint64_t lastLba = disk->Media->LastBlock;
  AlignedBuffer storage;
  const std::size_t primaryBytes = kManifestGptSectors * kSectorSize;
  const std::size_t entriesBytes = kEntryArraySectors * kSectorSize;
  if (!storage.Allocate(kSectorSize + primaryBytes + kSectorSize + entriesBytes, kSectorSize)) {
    return HbError::BootDeviceUnavailable;
  }
  std::uint8_t* sector0 = storage.data;
  std::uint8_t* primaryBytesBuffer = sector0 + kSectorSize;
  std::uint8_t* backupHeader = primaryBytesBuffer + primaryBytes;
  std::uint8_t* backupEntries = backupHeader + kSectorSize;

  if (!ReadBlocks(disk, 0, kSectorSize, sector0) ||
      !ReadBlocks(disk, 1, primaryBytes, primaryBytesBuffer) ||
      !ReadBlocks(disk, lastLba, kSectorSize, backupHeader) ||
      !ReadBlocks(disk, lastLba - kEntryArraySectors, entriesBytes, backupEntries)) {
    return HbError::BootDeviceUnavailable;
  }

  HbError error = bootguard::VerifyProtectiveMbr(sector0, lastLba);
  if (error != HbError::None) {
    return error;
  }
  DigestTriple digest {};
  error = HashTriple(sector0, kSectorSize, digest);
  if (error != HbError::None || !bootguard::DigestMatches(manifest.DiskSector0Digest(), digest)) {
    if (error == HbError::None) {
      audit::Mismatch(HbEventCode::IntegrityGptMismatch, "MBR", manifest.DiskSector0Digest(), digest);
    }
    return HbError::BootRecordsMismatch;
  }
  DEBUG((DEBUG_INFO, "M5: защитный MBR совпадает с выпуском\n"));
  error = HashTriple(primaryBytesBuffer, primaryBytes, digest);
  if (error != HbError::None || !bootguard::DigestMatches(manifest.DiskGptDigest(), digest)) {
    if (error == HbError::None) {
      audit::Mismatch(HbEventCode::IntegrityGptMismatch, "GPT", manifest.DiskGptDigest(), digest);
    }
    return HbError::BootRecordsMismatch;
  }
  DEBUG((DEBUG_INFO, "M5: основная копия GPT совпадает с выпуском\n"));

  const auto primary = bootguard::ParseGpt(primaryBytesBuffer, kSectorSize,
                                           primaryBytesBuffer + kSectorSize,
                                           primaryBytes - kSectorSize,
                                           bootguard::GptCopy::Primary, lastLba);
  if (!primary || primary.Value().entriesLba != 2) {
    return HbError::BootRecordsMismatch;
  }
  const auto backup = bootguard::ParseGpt(backupHeader, kSectorSize, backupEntries, entriesBytes,
                                          bootguard::GptCopy::Backup, lastLba);
  if (!backup || backup.Value().entriesLba != lastLba - kEntryArraySectors) {
    return HbError::BootRecordsMismatch;
  }
  error = bootguard::VerifyGptCopies(primary.Value(), backup.Value());
  if (error != HbError::None) {
    return error;
  }
  DEBUG((DEBUG_INFO, "M5: резервная копия GPT совпадает с основной\n"));
  const auto esp = bootguard::FindEspPartition(primary.Value());
  if (!esp) {
    return esp.Error();
  }
  espFirstLba = primary.Value().entries[esp.Value()].firstLba;
  espLastLba = primary.Value().entries[esp.Value()].lastLba;
  return HbError::None;
}

// --- ESP -------------------------------------------------------------------


bool HardDriveRange(EFI_HANDLE handle, std::uint64_t& start, std::uint64_t& size)
{
  EFI_DEVICE_PATH_PROTOCOL* node = DevicePathFromHandle(handle);
  for (; node != nullptr && !IsDevicePathEnd(node); node = NextDevicePathNode(node)) {
    if (DevicePathType(node) == MEDIA_DEVICE_PATH &&
        DevicePathSubType(node) == MEDIA_HARDDRIVE_DP) {
      const auto* hardDrive = reinterpret_cast<HARDDRIVE_DEVICE_PATH*>(node);
      start = hardDrive->PartitionStart;
      size = hardDrive->PartitionSize;
      return true;
    }
  }
  return false;
}

// Родительский диск раздела: целый BlockIo, чей device path — префикс пути
// раздела. EFI_BLOCK_IO_MEDIA не хранит ParentHandle, поэтому ищем по пути.
EFI_HANDLE FindParentDisk(EFI_HANDLE partitionHandle)
{
  EFI_DEVICE_PATH_PROTOCOL* partitionPath = DevicePathFromHandle(partitionHandle);
  if (partitionPath == nullptr) {
    return nullptr;
  }
  EFI_HANDLE* handles = nullptr;
  UINTN count = 0;
  if (EFI_ERROR(gBS->LocateHandleBuffer(ByProtocol, &gEfiBlockIoProtocolGuid, nullptr, &count,
                                       &handles))) {
    return nullptr;
  }
  EFI_HANDLE best = nullptr;
  UINTN bestSize = 0;
  const UINTN partitionSize = GetDevicePathSize(partitionPath);
  for (UINTN i = 0; i < count; ++i) {
    EFI_BLOCK_IO_PROTOCOL* io = nullptr;
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiBlockIoProtocolGuid,
                                     reinterpret_cast<VOID**>(&io))) ||
        io == nullptr || io->Media == nullptr || io->Media->LogicalPartition) {
      continue;
    }
    EFI_DEVICE_PATH_PROTOCOL* path = DevicePathFromHandle(handles[i]);
    if (path == nullptr) {
      continue;
    }
    // Без завершающего End-узла: путь раздела продолжается узлом HardDrive.
    const UINTN size = GetDevicePathSize(path) - sizeof(EFI_DEVICE_PATH_PROTOCOL);
    if (size > bestSize && size <= partitionSize &&
        CompareMem(path, partitionPath, size) == 0) {
      best = handles[i];
      bestSize = size;
    }
  }
  FreePool(handles);
  return best;
}

// Структурное чтение GPT: диапазон единственного ESP-раздела без сверки
// дайджестов. Нужно, чтобы отличить ESP от прочего FAT-раздела.
HbError ReadEspRange(EFI_BLOCK_IO_PROTOCOL* disk, std::uint64_t& espFirst,
                     std::uint64_t& espLast)
{
  if (disk == nullptr || disk->Media == nullptr || !disk->Media->MediaPresent ||
      disk->Media->BlockSize != kSectorSize || disk->Media->LastBlock < kManifestGptSectors) {
    return HbError::BootRecordsMismatch;
  }
  const std::uint64_t lastLba = disk->Media->LastBlock;
  AlignedBuffer storage;
  const std::size_t primaryBytes = kManifestGptSectors * kSectorSize;
  if (!storage.Allocate(primaryBytes, kSectorSize) ||
      !ReadBlocks(disk, 1, primaryBytes, storage.data)) {
    return HbError::BootDeviceUnavailable;
  }
  const auto primary = bootguard::ParseGpt(storage.data, kSectorSize,
                                           storage.data + kSectorSize,
                                           primaryBytes - kSectorSize,
                                           bootguard::GptCopy::Primary, lastLba);
  if (!primary) {
    return HbError::BootRecordsMismatch;
  }
  const auto esp = bootguard::FindEspPartition(primary.Value());
  if (!esp) {
    return esp.Error();
  }
  espFirst = primary.Value().entries[esp.Value()].firstLba;
  espLast = primary.Value().entries[esp.Value()].lastLba;
  return HbError::None;
}

} // namespace

void Halt(UINT8 post, HbError error, const char* reason)
{
  if (post == kPostBootMedia) {
    audit::Failure(error == HbError::BootRecordsMismatch ? HbEventCode::IntegrityGptMismatch
                                                       : HbEventCode::IntegrityEspMismatch, error);
  } else if (post == HB_POST_INVENTORY) {
    audit::Failure(HbEventCode::HardwareDeviceChanged, error);
  }
  HbTcgHalt(post, HbErrorCode(error), reason);
  for (;;) {
    CpuDeadLoop();
  }
}

bool OpenManifest(ManifestReader& reader)
{
  return hb::OpenPlatformManifest(reader);
}

EFI_STATUS CheckBootMedia(Context& context)
{
  ManifestReader manifest;
  if (!OpenManifest(manifest)) {
    Halt(kPostBootMedia, HbError::SecManifestInvalid, "manifest");
  }
  const char* ukiPath = manifest.UkiPath();
  if (ukiPath == nullptr || !bootguard::IsCanonicalEspPath(ukiPath)) {
    Halt(kPostBootMedia, HbError::BootEspMismatch, "uki-path");
  }

  // M5 вызывается из PlatformBootManagerAfterConsole до штатного
  // EfiBootManagerConnectAll в BdsEntry. К этому моменту VirtioBlkDxe загружен,
  // но его BlockIo/ESP-хендл ещё не создан, и проверка носителя молча
  // пропускалась при подключённом диске (наблюдение UNIT-5.3). Подключаем
  // контроллеры тем же механизмом, что и обычный маршрут BDS, до перебора
  // EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.
  EfiBootManagerConnectAll();
  DEBUG((DEBUG_INFO, "M5: контроллеры подключены перед проверкой носителя\n"));

  // M9 проверяет состав аппаратуры и идентификатор накопителя до проверок M5:
  // изменение DiskGUID обязан первым увидеть M9 (HB-HW-02), а не GPT M5.
  EFI_GUID inventoryGuid = HB_INVENTORY_GUARD_GUID;
  HB_INVENTORY_GUARD* inventory = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&inventoryGuid, nullptr,
                                   reinterpret_cast<VOID**>(&inventory))) ||
      inventory == nullptr || inventory->RunInventoryCheck == nullptr) {
    Halt(HB_POST_INVENTORY, HbError::HardwareDeviceMismatch, "m9-missing");
  }
  if (EFI_ERROR(inventory->RunInventoryCheck())) {
    // M9 останавливает процессор при любом отказе; возврат ошибки = проверка не выполнена.
    Halt(HB_POST_INVENTORY, HbError::HardwareDeviceMismatch, "m9-incomplete");
  }

  EFI_HANDLE* handles = nullptr;
  UINTN count = 0;
  const EFI_STATUS status = gBS->LocateHandleBuffer(ByProtocol, &gEfiSimpleFileSystemProtocolGuid,
                                                   nullptr, &count, &handles);
  if (EFI_ERROR(status) || count == 0) {
    Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "no-esp");
  }

  EFI_FILE_PROTOCOL* candidateRoot = nullptr;
  std::uint64_t candidateFirst = 0;
  std::uint64_t candidateLast = 0;
  EFI_HANDLE candidateHandle = nullptr;
  for (UINTN i = 0; i < count; ++i) {
    EFI_BLOCK_IO_PROTOCOL* partition = nullptr;
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiBlockIoProtocolGuid,
                                     reinterpret_cast<VOID**>(&partition))) ||
        partition == nullptr || partition->Media == nullptr ||
        !partition->Media->MediaPresent) {
      continue;
    }
    if (!partition->Media->LogicalPartition) {
      Halt(kPostBootMedia, HbError::BootRecordsMismatch, "esp-not-partition");
    }
    DEBUG((DEBUG_INFO, "M5: ESP-раздел: BlockSize=%u LastBlock=%lx\n",
           (UINTN)partition->Media->BlockSize, (UINTN)partition->Media->LastBlock));
    const EFI_HANDLE diskHandle = FindParentDisk(handles[i]);
    EFI_BLOCK_IO_PROTOCOL* disk = nullptr;
    if (diskHandle == nullptr ||
        EFI_ERROR(gBS->HandleProtocol(diskHandle, &gEfiBlockIoProtocolGuid,
                                      reinterpret_cast<VOID**>(&disk))) ||
        disk == nullptr) {
      Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "disk-io");
    }
    DEBUG((DEBUG_INFO, "M5: диск носителя: BlockSize=%u LastBlock=%lx\n",
           (UINTN)disk->Media->BlockSize, (UINTN)disk->Media->LastBlock));
    std::uint64_t espFirst = 0;
    std::uint64_t espLast = 0;
    HbError error = ReadEspRange(disk, espFirst, espLast);
    DEBUG((DEBUG_INFO, "M5: ReadEspRange=%u ESP %lx..%lx\n", (UINTN)error,
           (UINTN)espFirst, (UINTN)espLast));
    if (error == HbError::BootDeviceUnavailable) {
      continue; // на этом диске нет ESP: FAT-раздел не загрузочный
    }
    if (error != HbError::None) {
      Halt(kPostBootMedia, error, "gpt");
    }
    std::uint64_t start = 0;
    std::uint64_t size = 0;
    if (!HardDriveRange(handles[i], start, size)) {
      continue;
    }
    if (start != espFirst || size != espLast - espFirst + 1) {
      continue; // FAT-раздел, не ESP
    }
    error = VerifyDisk(disk, manifest, espFirst, espLast);
    if (error != HbError::None) {
      Halt(kPostBootMedia, error, "disk");
    }
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* fileSystem = nullptr;
    EFI_FILE_PROTOCOL* root = nullptr;
    if (EFI_ERROR(gBS->HandleProtocol(handles[i], &gEfiSimpleFileSystemProtocolGuid,
                                     reinterpret_cast<VOID**>(&fileSystem))) ||
        fileSystem == nullptr || EFI_ERROR(fileSystem->OpenVolume(fileSystem, &root)) ||
        root == nullptr) {
      Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "esp-volume");
    }
    if (candidateHandle != nullptr && candidateHandle != handles[i]) {
      root->Close(root);
      Halt(kPostBootMedia, HbError::BootRecordsMismatch, "esp-ambiguous");
    }
    candidateHandle = handles[i];
    candidateRoot = root;
    candidateFirst = espFirst;
    candidateLast = espLast;
  }
  if (handles != nullptr) {
    gBS->FreePool(handles);
  }
  if (candidateRoot == nullptr) {
    Halt(kPostBootMedia, HbError::BootDeviceUnavailable, "esp-handle");
  }

  const HbError espError = VerifyEspContents(candidateRoot, manifest, ukiPath);
  if (espError != HbError::None) {
    Halt(kPostBootMedia, espError, "esp-contents");
  }
  context.EspHandle = candidateHandle;
  context.EspRoot = candidateRoot;
  context.EspFirstLba = candidateFirst;
  context.EspLastLba = candidateLast;
  AsciiStrCpyS(context.UkiPath, kMaxManifestPath, ukiPath);
  DEBUG((DEBUG_INFO, "M5: MBR, обе копии GPT и ESP проверены (ESP LBA %lx..%lx)\n",
         static_cast<UINTN>(candidateFirst), static_cast<UINTN>(candidateLast)));
  DEBUG((DEBUG_INFO, "M5: состав ESP совпадает с разрешающим перечнем манифеста\n"));
  return EFI_SUCCESS;
}

} // namespace hb::m5

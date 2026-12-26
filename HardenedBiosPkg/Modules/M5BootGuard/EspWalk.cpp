/** @file
  M5 BootGuard: обход ESP и сверка с разрешающим перечнем манифеста.

  Часть M5: канонические пути FAT, атрибуты, дайджесты файлов (содержимое UKI
  исключено), пределы враждебного образа. Ядро сверки перечня общее с
  host-тестами (BootGuardCore.cpp); здесь — работа с EFI_FILE_PROTOCOL.
  Контракт: docs/architecture.md#modules (M5 BootGuard).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "BootGuardInternal.hpp"

#include <HbCrypto.hpp>
#include <HbDigestTriple.hpp>

extern "C" {
#include <Guid/FileInfo.h>
}

namespace hb::m5 {
namespace {

constexpr std::size_t kInfoBufferSize = 1024;

struct EspRecord {
  bootguard::EspItemKind kind;
  std::uint64_t attributes;
  bool digestValid;
  char path[kMaxManifestPath];
  DigestTriple digest;
};

struct EspWalk {
  EspRecord records[kMaxEspRecords];
  std::size_t count;
};


bool ConvertName(const CHAR16* name, char* out, std::size_t capacity)
{
  std::size_t i = 0;
  for (; name[i] != 0; ++i) {
    if (i + 1 >= capacity) {
      return false;
    }
    const CHAR16 value = name[i];
    if (value < 0x20 || value == 0x7F || value == '\\' || value == '/' || value >= 0x80) {
      return false;
    }
    out[i] = static_cast<char>(value);
  }
  out[i] = '\0';
  return i > 0;
}

bool JoinPath(const char* parent, const char* name, char* out)
{
  const std::size_t parentLength = AsciiStrLen(parent);
  const std::size_t nameLength = AsciiStrLen(name);
  if (parentLength + 1 + nameLength + 1 > kMaxManifestPath) {
    return false;
  }
  CopyMem(out, parent, parentLength);
  out[parentLength] = '/';
  CopyMem(out + parentLength + 1, name, nameLength + 1);
  return bootguard::IsCanonicalEspPath(out);
}

HbError ReadFileDigest(EFI_FILE_PROTOCOL* file, UINT64 fileSize, const char* path,
                       const char* ukiPath, EspRecord& record)
{
  if (bootguard::EspPathEquals(path, ukiPath)) {
    return HbError::None; // содержимое UKI проверяет M6 на том же буфере
  }
  if (fileSize > kMaxEspFileSize) {
    return HbError::BootEspMismatch;
  }
  const UINTN size = static_cast<UINTN>(fileSize);
  std::uint8_t* buffer = static_cast<std::uint8_t*>(AllocatePool(size == 0 ? 1 : size));
  if (buffer == nullptr) {
    return HbError::BootEspMismatch;
  }
  UINTN offset = 0;
  HbError error = HbError::None;
  while (offset < size) {
    UINTN chunk = size - offset;
    if (EFI_ERROR(file->Read(file, &chunk, buffer + offset)) || chunk == 0) {
      error = HbError::BootEspMismatch;
      break;
    }
    offset += chunk;
  }
  if (error == HbError::None) {
    error = HashTriple(buffer, size, record.digest);
    record.digestValid = error == HbError::None;
  }
  FreePool(buffer);
  return error;
}

HbError WalkDirectory(EFI_FILE_PROTOCOL* directory, const char* parent, unsigned depth,
                      EspWalk& walk, const char* ukiPath)
{
  if (depth > kMaxEspDepth) {
    return HbError::BootEspMismatch;
  }
  EFI_FILE_INFO* info = static_cast<EFI_FILE_INFO*>(AllocatePool(kInfoBufferSize));
  if (info == nullptr) {
    return HbError::BootEspMismatch;
  }
  HbError result = HbError::None;
  for (;;) {
    UINTN size = kInfoBufferSize;
    const EFI_STATUS status = directory->Read(directory, &size, info);
    if (EFI_ERROR(status)) {
      result = HbError::BootEspMismatch;
      break;
    }
    if (size == 0) {
      break;
    }
    const CHAR16* name16 = info->FileName;
    if (name16[0] == L'.' &&
        (name16[1] == 0 || (name16[1] == L'.' && name16[2] == 0))) {
      continue; // "." и ".."
    }
    char name[kMaxManifestPath];
    char path[kMaxManifestPath];
    if (!ConvertName(name16, name, sizeof(name)) || !JoinPath(parent, name, path) ||
        walk.count >= kMaxEspRecords) {
      result = HbError::BootEspMismatch;
      break;
    }
    EFI_FILE_PROTOCOL* child = nullptr;
    if (EFI_ERROR(directory->Open(directory, &child, info->FileName, EFI_FILE_MODE_READ, 0)) ||
        child == nullptr) {
      result = HbError::BootEspMismatch;
      break;
    }
    EspRecord& record = walk.records[walk.count];
    record.attributes = info->Attribute;
    record.digestValid = false;
    AsciiStrCpyS(record.path, kMaxManifestPath, path);
    if ((info->Attribute & EFI_FILE_DIRECTORY) != 0) {
      record.kind = bootguard::EspItemKind::Directory;
      ++walk.count;
      result = WalkDirectory(child, path, depth + 1, walk, ukiPath);
    } else {
      record.kind = bootguard::EspItemKind::File;
      ++walk.count;
      result = ReadFileDigest(child, info->FileSize, path, ukiPath, record);
    }
    child->Close(child);
    if (result != HbError::None) {
      break;
    }
  }
  FreePool(info);
  return result;
}

} // namespace

HbError HashTriple(const void* data, std::size_t size, DigestTriple& digest)
{
  return HashDigestTriple(data, size, digest) == HbError::None ? HbError::None
                                                               : HbError::BootEspMismatch;
}

HbError VerifyEspContents(EFI_FILE_PROTOCOL* root, const ManifestReader& manifest,
                          const char* ukiPath)
{
  EspWalk* walk = static_cast<EspWalk*>(AllocateZeroPool(sizeof(EspWalk)));
  if (walk == nullptr) {
    return HbError::BootEspMismatch;
  }
  HbError error = WalkDirectory(root, "", 0, *walk, ukiPath);
  if (error == HbError::None) {
    DEBUG((DEBUG_INFO, "M5: ESP прочитан, элементов %u\n", (UINTN)walk->count));
    const std::size_t expectedCount = manifest.EspEntryCount();
    if (expectedCount > kMaxEspEntries) {
      error = HbError::BootEspMismatch;
    }
    EspEntry* expected = static_cast<EspEntry*>(AllocateZeroPool(sizeof(EspEntry) * kMaxEspEntries));
    bootguard::EspItem items[kMaxEspRecords];
    if (expected == nullptr) {
      error = HbError::BootEspMismatch;
    } else {
      for (std::size_t i = 0; i < expectedCount; ++i) {
        expected[i] = manifest.EspEntryAt(i);
      }
      for (std::size_t i = 0; i < walk->count; ++i) {
        items[i] = {walk->records[i].kind, walk->records[i].attributes, walk->records[i].path};
      }
      error = bootguard::MatchEspEntries(expected, expectedCount, items, walk->count, ukiPath);
      for (std::size_t i = 0; error == HbError::None && i < walk->count; ++i) {
        if (!walk->records[i].digestValid) {
          continue;
        }
        bool found = false;
        for (std::size_t j = 0; j < expectedCount; ++j) {
          if (bootguard::EspPathEquals(expected[j].path, walk->records[i].path)) {
            found = true;
            if (!bootguard::DigestMatches(expected[j].digest, walk->records[i].digest)) {
              audit::Mismatch(HbEventCode::IntegrityEspMismatch, expected[j].path,
                              expected[j].digest, walk->records[i].digest);
              error = HbError::BootEspMismatch;
            }
            break;
          }
        }
        if (!found) {
          error = HbError::BootEspMismatch;
        }
      }
      FreePool(expected);
    }
  }
  FreePool(walk);
  return error;
}
} // namespace hb::m5


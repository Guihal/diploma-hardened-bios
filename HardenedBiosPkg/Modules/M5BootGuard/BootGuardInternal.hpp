/** @file
  Внутренний контракт M5 BootGuard между DXE-адаптером и проверкой носителя.

  Части:
  - M5BootGuardDxe.cpp — точка входа, протокол HB_BOOT_GUARD, отключение
    альтернативных путей BDS, единственная загрузка UKI через LoadImage;
  - BootMediaCheck.cpp — поиск ESP, проверка MBR/обеих копий GPT и
    разрешающего перечня ESP.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

extern "C" {
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/SimpleFileSystem.h>
}

#include "BootGuardCore.hpp"
#include <HbErrors.hpp>
#include <HbManifest.hpp>
#include <HbTcg.hpp>

namespace hb::m5 {

/// POST-коды M5: 0x88 проверка носителя/ESP, 0x89 путь UKI.
inline constexpr UINT8 kPostBootMedia = 0x88;
inline constexpr UINT8 kPostBootUki = 0x89;

/// Пределы DERIVED (см. отчёт UNIT-5.3): ESP выпуска содержит единицы
/// записей, UKI ограничен размером ESP.
inline constexpr std::size_t kMaxEspRecords = 64;
inline constexpr unsigned kMaxEspDepth = 16;
inline constexpr std::size_t kMaxEspFileSize = 16u * 1024u * 1024u;
inline constexpr std::size_t kMaxUkiSize = 64u * 1024u * 1024u;

struct Context {
  EFI_HANDLE EspHandle = nullptr;
  EFI_FILE_PROTOCOL* EspRoot = nullptr;   // открыт на всё время загрузки
  std::uint64_t EspFirstLba = 0;
  std::uint64_t EspLastLba = 0;
  char UkiPath[kMaxManifestPath] = {};
  bool ReadyToBootSignaled = false;
};

/// Останов: POST-код, продуктовый код на debugcon, бесконечный цикл.
[[noreturn]] void Halt(UINT8 post, HbError error, const char* reason);

/// Манифест выпуска из SEC FV (общая точка — hb::LocateSecManifest).
bool OpenManifest(ManifestReader& reader);

/// Тройной дайджест буфера (Стрибог-256, SHA-256, SHA-512) через M8.
HbError HashTriple(const void* data, std::size_t size, DigestTriple& digest);

/// Обход ESP и сверка с espEntries манифеста; содержимое UKI не хешируется.
HbError VerifyEspContents(EFI_FILE_PROTOCOL* root, const ManifestReader& manifest,
                          const char* ukiPath);

/// Проверка носителя и ESP. Возвращает EFI_SUCCESS, когда проверка пройдена
/// или носителя ещё нет (тогда Context пуст, а путь UKI откажет позже);
/// при несовпадении останавливает загрузку.
EFI_STATUS CheckBootMedia(Context& context);

} // namespace hb::m5

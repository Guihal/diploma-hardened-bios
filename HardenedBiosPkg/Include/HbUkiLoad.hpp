// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace hb {

// HB_BOOT_GUARD.Context предоставляет M6 только одноразовый допуск.
// M5 открывает его на время единственного синхронного LoadImage после входа.
struct UkiLoad {
  const VOID* buffer = nullptr;
  UINTN size = 0;
  const EFI_DEVICE_PATH_PROTOCOL* path = nullptr;
  bool verified = false;

  bool Matches(const VOID* data, UINTN bytes, const EFI_DEVICE_PATH_PROTOCOL* file) const
  {
    return buffer && !verified && data == buffer && bytes == size && file && file == path;
  }
};

} // namespace hb

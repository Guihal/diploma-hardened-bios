/** @file
  Единая таблица кодов отказа изделия.

  Продуктовые коды HB-* стабильны: они печатаются на консоли, попадают в журнал и
  документацию. Диагностические коды (MANIFEST-*, EVENT-*) не являются кодами
  изделия: они уточняют причину для инструментов и host-тестов, а на границе
  прошивки отображаются на ближайший продуктовый код (манифест -> HB-SEC-02,
  запись журнала -> HB-JRN-01).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstdint>

namespace hb {

enum class HbError : std::uint16_t {
  None = 0,

  // --- Микропрограмма: SEC / DXE -------------------------------------------
  SecDigestMismatch,          // HB-SEC-01
  SecManifestInvalid,         // HB-SEC-02
  SecS3Resume,                // HB-SEC-03
  DxeFvStructure,             // HB-DXE-01
  DxeFileModified,            // HB-DXE-02

  // --- Политика NVRAM -------------------------------------------------------
  NvramKeysMismatch,          // HB-NVR-01
  NvramDbxMismatch,           // HB-NVR-02
  NvramCustomMode,            // HB-NVR-03
  NvramSetupModeRollback,     // HB-NVR-04
  NvramSecureBootDisabled,    // HB-NVR-05

  // --- Аутентификация -------------------------------------------------------
  AuthInvalidSecret,          // HB-AUTH-01
  AuthNotProvisioned,         // HB-AUTH-02
  AuthStorageCorrupt,         // HB-AUTH-03
  AuthUserLockedOut,          // HB-AUTH-04

  // --- Загрузка -------------------------------------------------------------
  BootDeviceUnavailable,      // HB-BOOT-01
  BootUkiDigestMismatch,      // HB-BOOT-02
  BootRecordsMismatch,        // HB-BOOT-03
  BootEspMismatch,            // HB-BOOT-04
  BootUkiMissing,             // HB-BOOT-05

  // --- Журнал ---------------------------------------------------------------
  JournalCorrupt,             // HB-JRN-01

  // --- TPM ------------------------------------------------------------------
  TpmUnavailable,             // HB-TPM-01
  TpmAnchorMismatch,          // HB-TPM-02
  TpmBankMismatch,            // HB-TPM-03
  TpmEventLogIncomplete,      // HB-TPM-04

  // --- Аппаратура -----------------------------------------------------------
  HardwareDeviceMismatch,     // HB-HW-01
  HardwareDiskMismatch,       // HB-HW-02

  // --- Secure Boot ----------------------------------------------------------
  SecureBootEnrollConflict,   // HB-SB-01

  // --- Диагностические коды (не HB-*) --------------------------------------
  ManifestBadMagic,           // MANIFEST-BAD-MAGIC
  ManifestUnsupportedVersion, // MANIFEST-VERSION
  ManifestTruncated,          // MANIFEST-TRUNCATED
  ManifestSizeMismatch,       // MANIFEST-SIZE
  ManifestCountOutOfRange,    // MANIFEST-COUNT
  ManifestRangeOverflow,      // MANIFEST-RANGE
  ManifestRangeOrder,         // MANIFEST-RANGE-ORDER
  ManifestInvalidPath,        // MANIFEST-PATH
  ManifestDuplicateEntry,     // MANIFEST-DUPLICATE
  ManifestUkiMissing,         // MANIFEST-UKI
  ManifestKeyTooLarge,        // MANIFEST-KEY
  ManifestKeyEmpty,           // MANIFEST-KEY-EMPTY
  ManifestPolicyInvalid,      // MANIFEST-POLICY
  ManifestReservedNotZero,    // MANIFEST-RESERVED
  ManifestInvalidAttribute,   // MANIFEST-ATTRIBUTE
  ManifestInvalidText,        // MANIFEST-TEXT
  ManifestIncomplete,         // MANIFEST-INCOMPLETE
  EventUnknown,               // EVENT-UNKNOWN
  BufferTooSmall,             // BUFFER-TOO-SMALL
  InvalidArgument,            // INVALID-ARGUMENT
};

/// Стабильный строковый код отказа ("HB-SEC-01", "MANIFEST-BAD-MAGIC", ...).
const char* HbErrorCode(HbError error);

/// Краткое описание отказа на русском языке.
const char* HbErrorText(HbError error);

/// true, если код относится к продуктовым кодам HB-*.
bool IsProductError(HbError error);

} // namespace hb

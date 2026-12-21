/** @file
  Ядро M2 DxeIntegrity: проверка распакованного DXE FV по карте выпуска и
  проверка политики Secure Boot в NVRAM.

  Ядро не зависит от EDK II: работает по байтовым буферам и простым структурам,
  поэтому один и тот же исходник собирается в прошивку и в host-тесты.
  Контракт с прошивкой: docs/architecture.md (M2 DxeIntegrityDxe).

  Два контракта:

  - VerifyDxeFv/VerifyDxeFvStructure: FV в памяти против ManifestReader.dxeRanges;
    структура или состав дают HB-DXE-01, изменение тела файла — HB-DXE-02;
  - VerifySecureBootPolicy: флаги политики и значения PK/KEK/db/dbt/dbx против
    манифеста; порядок отказов HB-NVR-04 -> 03 -> 05 -> 01 -> 02.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbManifest.hpp"
#include "HbResult.hpp"

namespace hb {

// --- DXE FV ----------------------------------------------------------------

struct DxeFvInput {
  const std::uint8_t* fv = nullptr;
  std::size_t fvSize = 0;              // реальная длина тома из его заголовка
  const RangeDigest* ranges = nullptr; // карта выпуска (ManifestReader.dxeRanges)
  std::size_t rangeCount = 0;
};

/// Структура тома и точное соответствие карте по смещению и длине: заголовок FV,
/// обход FFS, выравнивание, свободные области, единственность GUID.
/// Тела файлов не хеширует. Отказ — HbError::DxeFvStructure (HB-DXE-01).
HbResult<void> VerifyDxeFvStructure(const DxeFvInput& input);

/// VerifyDxeFvStructure плюс три дайджеста каждого диапазона по данным карты.
/// Несовпадение тела файла — HbError::DxeFileModified (HB-DXE-02).
HbResult<void> VerifyDxeFv(const DxeFvInput& input);

// --- Политика NVRAM --------------------------------------------------------

/// Состояние UEFI-переменной политики (SetupMode/SecureBoot/CustomMode).
enum class FlagState : std::uint8_t {
  Absent = 0,  // переменной нет: действует значение по умолчанию
  Zero = 1,
  One = 2,
  Invalid = 3, // есть, но размер не 1 байт или значение не 0/1
};

/// Фаза зачисления ключей (M10 VaultId::KeyEnrollPhase).
enum class KeyEnrollPhase : std::uint8_t {
  Absent = 0,    // записи нет или фаза 0
  Started = 1,   // зачисление идёт: первое включение или продолжение
  Completed = 2, // зачисление завершено либо фаза не распознана (fail closed)
};

struct KeyValueView {
  const std::uint8_t* data = nullptr;
  std::size_t size = 0;
};

struct SecureBootPolicyInput {
  FlagState setupMode = FlagState::Absent;
  FlagState secureBoot = FlagState::Absent;
  FlagState customMode = FlagState::Absent;
  KeyEnrollPhase enrollPhase = KeyEnrollPhase::Absent;
  bool roleVerifiersDefined = false;
  SecureBootKeys expected {};

  // Фактические значения переменных NVRAM (пусто = переменной нет).
  KeyValueView pk {};
  KeyValueView kek {};
  KeyValueView db {};
  KeyValueView dbt {};
  KeyValueView dbx {};
};

/// Проверить политику Secure Boot. Допустимый результат: нормальная работа
/// (SetupMode=0, SecureBoot=1, ключи совпадают) либо идущее зачисление
/// (SetupMode=1, SecureBoot=0, карта ключей ещё не сверяется).
/// Отказы в порядке приоритета: NvramSetupModeRollback, NvramCustomMode,
/// NvramSecureBootDisabled, NvramKeysMismatch, NvramDbxMismatch.
HbResult<void> VerifySecureBootPolicy(const SecureBootPolicyInput& input);

} // namespace hb

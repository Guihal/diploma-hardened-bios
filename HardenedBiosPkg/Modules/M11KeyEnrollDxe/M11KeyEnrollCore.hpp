// SPDX-License-Identifier: BSD-2-Clause-Patent
/** @file
  Ядро M11 KeyEnrollDxe: решение о зачислении ключей Secure Boot.

  Ядро не зависит от EDK II: работает по состоянию переменных, манифестным
  ключам и фазе зачисления из M10, поэтому один исходник собирается в
  прошивку и в host-тесты. Контракт: docs/architecture.md#modules (M11),
  #secureboot, #states; тесты T-SB-1/T-SB-6/T-SB-7/T-SB-8.

  Фаза зачисления (VaultId::KeyEnrollPhase, uint32 little-endian) читается
  общим декодером M11 и M2: записи нет или 0 —
  зачисление не начиналось, 1 — «начато», 2 — «завершено». Любое иное
  значение или некорректная длина запрещают зачисление и загрузку.

  Решение (при SetupMode=1):
  - фаза «завершено» → останов: повторное обнаружение SetupMode после
    отмеченного завершения (docs/architecture.md#secureboot);
  - фаза «начато» → продолжение: совпавшие записи пропускаются, отсутствующие
    пишутся в порядке db, dbx, dbt, KEK, PK, конфликт даёт HB-SB-01;
  - фазы нет на чистой платформе (нет ролей, нет ключей, не CustomMode) →
    полное зачисление; иначе зачисление исключено, политику NVRAM решает M2
    (HB-NVR-04/HB-NVR-03/HB-NVR-05).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <cstdint>

#include "HbErrors.hpp"
#include "Enrollment.hpp"
#include "HbManifestFormat.hpp"
#include "HbVaultFormat.hpp"

namespace hb::m11 {

/// Состояние байтовой UEFI-переменной (SetupMode/CustomMode).
enum class FlagState : std::uint8_t {
  Absent = 0,  // переменной нет: действует значение по умолчанию
  Zero = 1,
  One = 2,
  Invalid = 3, // есть, но размер не 1 байт или значение не 0/1
};

/// Значение переменной Secure Boot (пусто = переменной нет).
struct KeyView {
  const std::uint8_t* data = nullptr;
  std::size_t size = 0;
};

/// Сверка одной записи с эталоном манифеста.
enum class KeyState : std::uint8_t {
  Absent = 0,   // переменной нет, эталон непустой
  Match = 1,    // байт-в-байт равно эталону (или обе стороны пусты)
  Conflict = 2, // переменная есть, но не равна эталону
};

/// Вход решения. Порядок actual[k] — порядок SecureBootKey (Pk, Kek, Db, Dbt, Dbx).
struct EnrollInput {
  /// Фаза и верификаторы M10 прочитаны без ошибки.
  bool tpmReadable = true;
  FlagState setupMode = FlagState::Absent;
  FlagState customMode = FlagState::Absent;
  Phase phase = Phase::Absent;
  bool userRoleDefined = false;
  bool adminRoleDefined = false;
  SecureBootKeys expected {};
  KeyView actual[kSecureBootKeyCount] {};
};

/// Что делать на этом включении.
enum class Action : std::uint8_t {
  Enroll = 0, // записать недостающие ключи
  Skip = 1,   // ничего не писать
  Halt = 2,   // останов HB-SB-01
};

/// План исполнения для DXE-части.
struct EnrollPlan {
  Action action = Action::Skip;
  bool markStarted = false;   // записать фазу «начато» до первой записи ключа
  bool reset = false;         // одна автоматическая перезагрузка без запуска ОС
  SecureBootKey writeOrder[kSecureBootKeyCount] {};
  std::size_t writeCount = 0;
  HbError haltError = HbError::None;
  HbEventCode haltEvent = HbEventCode::SecurityKeyEnrollFailed;
};

/// Решение по состоянию платформы. Чистая функция: ничего не пишет и не читает.
EnrollPlan DecideEnroll(const EnrollInput& input);

/// Сверить значение переменной с эталоном манифеста (ровное побайтовое сравнение).
KeyState KeyStateOf(const KeyBlob& expected, const KeyView& actual);

/// true: эталон пригоден для зачисления (размеры в пределах kMaxKeyBlob,
/// обязательные PK/KEK/db непусты — как требует ValidateManifest).
bool ManifestKeysUsable(const SecureBootKeys& keys);

} // namespace hb::m11

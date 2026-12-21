/** @file
  Диагностический self-test M10 SecureStore (U4).

  Живая проверка в ВМ: запись и перечитывание диагностического NV-индекса.
  Маркеры M10-WRITE-BEGIN/END позволяют стенду оборвать питание посреди записи
  и на следующем старте проверить, что принято только старое либо только новое
  поколение. В выпускной сборке код не компилируется.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <HbSecureStore.hpp>

namespace hb {

/// Исполняет self-test хранилища; в выпуске недоступен.
void RunM10SelfTest(ISecureStore& store);

/// Обрыв питания посреди NV-записи (только диагностическая сборка).
/// Перед записью вызывается с committed=false, после команды TPM - с true.
/// При включённом fw_cfg-флаге opt/hb/cut-before|cut-after печатает
/// M10-CUT committed=N и останавливает машину, не завершая запись:
/// стенд убивает QEMU и на следующем старте проверяет принятое поколение.
void M10PowerCut(std::uint32_t nvIndex, bool committed);

} // namespace hb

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

} // namespace hb

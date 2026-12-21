/** @file
  Диагностическая консоль M3 (U7). В выпускной сборке не компилируется.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <HbAuthProvider.hpp>

namespace hb {

/// Исполняет сценарий из fw_cfg `opt/hb/auth-script`; в выпуске недоступен.
void RunAuthConsole(IAuthService& service);

} // namespace hb

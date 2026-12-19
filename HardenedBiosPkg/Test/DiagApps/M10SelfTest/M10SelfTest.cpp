/** @file
  Диагностический self-test M10 SecureStore (U4). Собирается в модуль M10
  только при HB_DIAG_BUILD; в выпуске тела нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "M10SelfTest.hpp"

#ifdef HB_DIAG_BUILD

extern "C" {
#include <Uefi.h>
#include <Library/DebugLib.h>
}

namespace hb {

void RunM10SelfTest(ISecureStore& store)
{
  const VaultId id = VaultId::Diagnostic;
  HbResult<void> defined = store.Define(id);
  if (!defined) {
    DEBUG((DEBUG_ERROR, "M10-SELFTEST FAIL define code=%u\n", (UINT32)defined.Error()));
    return;
  }
  HbResult<VaultValue> before = store.Read(id);
  const std::uint32_t current = before && before.Value().defined ? before.Value().generation : 0;
  DEBUG((DEBUG_INFO, "M10-SELFTEST BEGIN index=0x%x generation=%u\n", VaultNvIndex(id), current));

  std::uint8_t payload[VaultPayloadSize(id)];
  for (std::size_t i = 0; i < sizeof(payload); ++i) {
    payload[i] = static_cast<std::uint8_t>(0x30 + i + current);
  }
  DEBUG((DEBUG_INFO, "M10-WRITE-BEGIN generation=%u\n", current + 1));
  HbResult<void> written = store.Write(id, payload, sizeof(payload));
  if (!written) {
    DEBUG((DEBUG_ERROR, "M10-SELFTEST FAIL write code=%u\n", (UINT32)written.Error()));
    return;
  }
  DEBUG((DEBUG_INFO, "M10-WRITE-END generation=%u\n", current + 1));

  HbResult<VaultValue> after = store.Read(id);
  if (!after || !after.Value().defined || after.Value().generation != current + 1 ||
      after.Value().size != sizeof(payload)) {
    DEBUG((DEBUG_ERROR, "M10-SELFTEST FAIL readback\n"));
    return;
  }
  for (std::size_t i = 0; i < sizeof(payload); ++i) {
    if (after.Value().data[i] != payload[i]) {
      DEBUG((DEBUG_ERROR, "M10-SELFTEST FAIL payload\n"));
      return;
    }
  }
  DEBUG((DEBUG_INFO, "M10-SELFTEST OK index=0x%x size=%u generation=%u\n", VaultNvIndex(id),
         (UINT32)sizeof(payload), after.Value().generation));

  // Живая проверка закрытия: следующая загрузка обязана снова открыть хранилище
  // (TPM2_Startup(CLEAR) сбрасывает platformAuth), а текущий сеанс закрыт.
  HbResult<void> locked = store.Lock();
  if (!locked) {
    DEBUG((DEBUG_ERROR, "M10-LOCK FAIL code=%u\n", (UINT32)locked.Error()));
    return;
  }
  DEBUG((DEBUG_INFO, "M10-LOCK OK\n"));
}

} // namespace hb

#endif // HB_DIAG_BUILD

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Library/BaseLib.h>
}
#include <HbJournalFormat.hpp>
#include "../Library/HbSecManifestCheck/PlatformManifest.hpp"

namespace hb {

// Таблица 110. Действие — младший байт кода 0x04xx, версия из SECFV.
inline HbResult<void> AddManagementFields(JournalEvent& event, const char* component, UINT8 result)
{
  ManifestReader manifest;
  if (!component || (event.code >> 8) != 4 || !OpenPlatformManifest(manifest)) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  const auto header = manifest.Header();
  char product[kMaxProductName + kMaxProductVersion] {};
  UINT8 size = 0;
  for (char c : header.productName) {
    if (!c) break;
    product[size++] = c;
  }
  if (size == kMaxProductName) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  product[size++] = ' ';
  for (char c : header.productVersion) {
    if (!c) break;
    product[size++] = c;
  }
  const UINT8 action = static_cast<UINT8>(event.code);
  const auto length = AsciiStrLen(component);
  if (!length || length > UINT8_MAX ||
      !AddJournalField(event, JournalFieldTag::Component, component, static_cast<UINT8>(length)) ||
      !AddJournalField(event, JournalFieldTag::ProductNameVersion, product, size) ||
      !AddJournalField(event, JournalFieldTag::ActionType, &action, 1) ||
      !AddJournalField(event, JournalFieldTag::Result, &result, 1)) {
    return HbResult<void>::Fail(HbError::JournalCorrupt);
  }
  return HbResult<void>::Ok();
}

} // namespace hb

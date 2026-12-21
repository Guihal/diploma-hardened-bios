// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "JournalEncoding.hpp"

namespace hb {
HbResult<void> AddJournalField(JournalEvent& event, JournalFieldTag tag, const void* data, std::uint8_t size)
{
  if (size != 0 && data == nullptr) {
    return HbResult<void>::Fail(HbError::InvalidArgument);
  }
  if (static_cast<std::size_t>(event.payloadSize) + 2 + size > kJournalPayloadMax) {
    return HbResult<void>::Fail(HbError::BufferTooSmall);
  }
  const std::uint8_t* bytes = static_cast<const std::uint8_t*>(data);
  event.payload[event.payloadSize++] = static_cast<std::uint8_t>(tag);
  event.payload[event.payloadSize++] = size;
  for (std::uint8_t i = 0; i < size; ++i) {
    event.payload[event.payloadSize++] = bytes[i];
  }
  return HbResult<void>::Ok();
}

HbResult<bool> NextJournalField(const std::uint8_t* payload, std::uint16_t payloadSize,
                                std::uint16_t& offset, JournalFieldView& field)
{
  if (offset > payloadSize || (offset != payloadSize && payload == nullptr)) {
    return HbResult<bool>::Fail(HbError::InvalidArgument);
  }
  if (offset == payloadSize) {
    return HbResult<bool>::Ok(false);
  }
  if (payloadSize - offset < 2) {
    return HbResult<bool>::Fail(HbError::JournalCorrupt);
  }
  const std::uint8_t tag = payload[offset];
  const std::uint8_t size = payload[offset + 1];
  if (payloadSize - offset - 2 < size) {
    return HbResult<bool>::Fail(HbError::JournalCorrupt);
  }
  field.tag = static_cast<JournalFieldTag>(tag);
  field.data = payload + offset + 2;
  field.size = size;
  offset = static_cast<std::uint16_t>(offset + 2 + size);
  return HbResult<bool>::Ok(true);
}

} // namespace hb

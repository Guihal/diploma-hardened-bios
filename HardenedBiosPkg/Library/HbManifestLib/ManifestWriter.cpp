// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "ManifestView.hpp"
#include "ManifestValidation.hpp"

namespace hb {
using namespace manifest;
// --- Операции полного образа ------------------------------------------------

HbError ValidateManifest(const Manifest& manifest)
{
  const HbError error = ValidateHeader(manifest.header, sizeof(Manifest));
  if (error != HbError::None) {
    return error;
  }
  return ValidateBody(StructView(manifest));
}

HbResult<Manifest> ReadManifest(const void* data, std::size_t size)
{
  const HbResult<ManifestReader> opened = ManifestReader::Open(data, size);
  if (!opened) {
    return HbResult<Manifest>::Fail(opened.Error());
  }
  Manifest manifest {};
  std::memcpy(&manifest, data, sizeof(Manifest));
  return HbResult<Manifest>::Ok(manifest);
}

HbResult<std::size_t> WriteManifest(const Manifest& manifest, void* buffer, std::size_t capacity)
{
  if (buffer == nullptr) {
    return HbResult<std::size_t>::Fail(HbError::InvalidArgument);
  }
  const HbError error = ValidateManifest(manifest);
  if (error != HbError::None) {
    return HbResult<std::size_t>::Fail(error);
  }
  if (capacity < sizeof(Manifest)) {
    return HbResult<std::size_t>::Fail(HbError::BufferTooSmall);
  }
  std::memcpy(buffer, &manifest, sizeof(Manifest));
  return HbResult<std::size_t>::Ok(sizeof(Manifest));
}

} // namespace hb

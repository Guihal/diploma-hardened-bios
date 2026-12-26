/** @file
  Разбор, проверка и сериализация манифеста выпуска (ABI v3).

  Один набор правил проверки используется и для байтового образа
  (ManifestReader), и для структуры в памяти (StructView): шаблон ValidateBody
  работает поверх обоих представлений, поэтому прошивка и инструменты не могут
  разойтись в трактовке формата.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "ManifestValidation.hpp"

namespace hb {
using namespace manifest;
namespace {
constexpr std::size_t MemberOffset(std::size_t bodyMember)
{
  return offsetof(Manifest, body) + bodyMember;
}

} // namespace

// --- ManifestReader ---------------------------------------------------------

HbResult<ManifestReader> ManifestReader::Open(const void* data, std::size_t size)
{
  if (data == nullptr) {
    return HbResult<ManifestReader>::Fail(HbError::InvalidArgument);
  }
  if (size < sizeof(ManifestHeader)) {
    return HbResult<ManifestReader>::Fail(HbError::ManifestTruncated);
  }
  const ManifestReader reader(static_cast<const std::uint8_t*>(data), size);
  const ManifestHeader header = reader.Header();
  HbError error = ValidateHeader(header, size);
  if (error != HbError::None) {
    return HbResult<ManifestReader>::Fail(error);
  }
  error = ValidateBody(reader);
  if (error != HbError::None) {
    return HbResult<ManifestReader>::Fail(error);
  }
  return HbResult<ManifestReader>::Ok(reader);
}

ManifestHeader ManifestReader::Header() const
{
  return ReadAt<ManifestHeader>(offsetof(Manifest, header));
}

DigestTriple ManifestReader::SecFvMainCompact() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, secFvMainCompact)));
}

std::size_t ManifestReader::DxeRangeCount() const
{
  return ReadAt<std::uint32_t>(MemberOffset(offsetof(ManifestBody, dxeRangeCount)));
}

RangeDigest ManifestReader::DxeRange(std::size_t index) const
{
  if (index >= DxeRangeCount()) {
    return RangeDigest {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, dxeRanges));
  return ReadAt<RangeDigest>(base + index * sizeof(RangeDigest));
}

DigestTriple ManifestReader::UkiDigest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, uki)));
}

const char* ManifestReader::UkiPath() const
{
  if (data_ == nullptr) {
    return nullptr;
  }
  return reinterpret_cast<const char*>(data_ + MemberOffset(offsetof(ManifestBody, ukiPath)));
}

DigestTriple ManifestReader::DiskSector0Digest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, diskSector0)));
}

DigestTriple ManifestReader::DiskGptDigest() const
{
  return ReadAt<DigestTriple>(MemberOffset(offsetof(ManifestBody, diskGpt)));
}

std::size_t ManifestReader::EspEntryCount() const
{
  return ReadAt<std::uint32_t>(MemberOffset(offsetof(ManifestBody, espEntryCount)));
}

EspEntry ManifestReader::EspEntryAt(std::size_t index) const
{
  if (index >= EspEntryCount()) {
    return EspEntry {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, espEntries));
  return ReadAt<EspEntry>(base + index * sizeof(EspEntry));
}

HardwareInventory ManifestReader::Inventory() const
{
  return ReadAt<HardwareInventory>(MemberOffset(offsetof(ManifestBody, inventory)));
}

KeyBlob ManifestReader::Key(SecureBootKey key) const
{
  const std::size_t index = static_cast<std::size_t>(key);
  if (index >= kSecureBootKeyCount) {
    return KeyBlob {};
  }
  const std::size_t base = MemberOffset(offsetof(ManifestBody, keys));
  return ReadAt<KeyBlob>(base + index * sizeof(KeyBlob));
}

ReleaseSecretVerifier ManifestReader::ReleaseSecret() const
{
  return ReadAt<ReleaseSecretVerifier>(MemberOffset(offsetof(ManifestBody, releaseSecret)));
}

PolicyConstants ManifestReader::Policy() const
{
  return ReadAt<PolicyConstants>(MemberOffset(offsetof(ManifestBody, policy)));
}

} // namespace hb

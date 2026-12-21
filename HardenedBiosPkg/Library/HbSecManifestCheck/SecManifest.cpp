// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "FvCursor.hpp"

namespace hb {
namespace {
// --- Манифест -------------------------------------------------------------

bool LooksLikeManifest (const std::uint8_t* data, std::size_t size)
{
  return (size >= sizeof (std::uint32_t)) && (ReadU32 (data) == kManifestMagic);
}

void RecordManifest (
  const std::uint8_t* data,
  std::size_t         size,
  std::size_t         offset,
  bool&               found,
  SecManifestLocation& location,
  bool&               ambiguous
  )
{
  if (found) {
    ambiguous = true;
    return;
  }
  found = true;
  location.data = data;
  location.size = size;
  location.offset = offset;
}

} // namespace

// --- Поиск манифеста в SEC FV ----------------------------------------------

HbResult<SecManifestLocation>
LocateSecManifest (
  const std::uint8_t* secFv,
  std::size_t         secFvSize
  )
{
  FvHeaderInfo fv;
  if (!ParseFvHeader (secFv, secFvSize, fv)) {
    return HbResult<SecManifestLocation>::Fail (HbError::SecManifestInvalid);
  }

  bool found = false;
  bool ambiguous = false;
  SecManifestLocation location {};

  std::size_t offset = fv.headerLength;
  for (;;) {
    FfsFileInfo file;
    const Step fileStep = NextFile (secFv, fv, offset, file);
    if (fileStep == Step::End) {
      break;
    }
    if (fileStep == Step::Error) {
      return HbResult<SecManifestLocation>::Fail (HbError::SecManifestInvalid);
    }
    if (file.type != kFileTypeFreeform) {
      continue;
    }

    const std::uint8_t* payload = file.header + file.headerSize;
    const std::size_t payloadSize = file.dataSize;

    // Допустимая раскладка 1: данные FREEFORM-файла целиком являются манифестом.
    if (LooksLikeManifest (payload, payloadSize)) {
      RecordManifest (payload, payloadSize, file.offset + file.headerSize, found, location, ambiguous);
      continue;
    }

    // Допустимая раскладка 2: манифест лежит в RAW-секции файла.
    std::size_t sectionOffset = 0;
    for (;;) {
      SectionInfo section;
      const Step sectionStep = NextSection (payload, payloadSize, sectionOffset, section);
      if (sectionStep == Step::End) {
        break;
      }
      if (sectionStep == Step::Error) {
        return HbResult<SecManifestLocation>::Fail (HbError::SecManifestInvalid);
      }
      if (section.type != kSectionRaw) {
        continue;
      }
      const std::uint8_t* body = section.header + section.headerSize;
      const std::size_t bodySize = section.size - section.headerSize;
      if (!LooksLikeManifest (body, bodySize)) {
        continue;
      }
      RecordManifest (
        body,
        bodySize,
        file.offset + file.headerSize + section.offset + section.headerSize,
        found,
        location,
        ambiguous
        );
    }
  }

  if (!found || ambiguous) {
    return HbResult<SecManifestLocation>::Fail (HbError::SecManifestInvalid);
  }
  // Проверка полного образа: границы, версия, счётчики, политика.
  const HbResult<ManifestReader> opened = ManifestReader::Open (location.data, location.size);
  if (!opened) {
    return HbResult<SecManifestLocation>::Fail (HbError::SecManifestInvalid);
  }
  return HbResult<SecManifestLocation>::Ok (location);
}

} // namespace hb

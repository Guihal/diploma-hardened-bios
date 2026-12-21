// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "FvCursor.hpp"

namespace hb {
// --- Поиск GUIDED-секции FVMAIN_COMPACT --------------------------------------

HbResult<SecGuidedSectionLocation>
LocateFvMainSection (
  const std::uint8_t* fvMain,
  std::size_t         fvMainSize
  )
{
  FvHeaderInfo fv;
  if (!ParseFvHeader (fvMain, fvMainSize, fv)) {
    return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
  }

  bool fileFound = false;
  SecGuidedSectionLocation location {};

  std::size_t offset = fv.headerLength;
  for (;;) {
    FfsFileInfo file;
    const Step fileStep = NextFile (fvMain, fv, offset, file);
    if (fileStep == Step::End) {
      break;
    }
    if (fileStep == Step::Error) {
      return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
    }
    if (file.type != kFileTypeFvImage) {
      continue;
    }
    if (!GuidEquals (file.header, kFvMainFileGuid)) {
      // Единственный FV_IMAGE-файл: иначе DecompressMemFvs выберет не тот том.
      return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
    }
    if (file.headerSize != kFfsHeaderSize) {
      // Верхний разбор FVMAIN в OvmfPkg не понимает расширенный FFS-заголовок.
      return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
    }
    if (fileFound) {
      // Два экземпляра FV_IMAGE-файла неоднозначны.
      return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
    }
    fileFound = true;

    const std::uint8_t* payload = file.header + file.headerSize;
    const std::size_t payloadSize = file.dataSize;
    bool sectionFound = false;

    std::size_t sectionOffset = 0;
    for (;;) {
      SectionInfo section;
      const Step sectionStep = NextSection (payload, payloadSize, sectionOffset, section);
      if (sectionStep == Step::End) {
        break;
      }
      if (sectionStep == Step::Error) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }
      if (section.type != kSectionGuided) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }
      // EFI_GUID_DEFINED_SECTION(2): GUID, DataOffset, Attributes.
      if (section.size < section.headerSize + 16 + 2 + 2) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }
      const std::uint8_t* guid = section.header + section.headerSize;
      const std::uint16_t dataOffset = ReadU16 (guid + 16);
      if ((dataOffset < section.headerSize + 16 + 2 + 2) || (dataOffset > section.size)) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }

      if (!GuidEquals (guid, kGuidedSectionGuid)) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }
      if (sectionFound) {
        return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
      }
      sectionFound = true;
      location.data = section.header;
      location.size = section.size;
      location.offset = file.offset + file.headerSize + section.offset;
    }

    if (!sectionFound) {
      return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
    }
  }

  if (!fileFound) {
    return HbResult<SecGuidedSectionLocation>::Fail (HbError::SecDigestMismatch);
  }
  return HbResult<SecGuidedSectionLocation>::Ok (location);
}

} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "FvBytes.hpp"

namespace hb {
namespace {
// --- Заголовок FV ----------------------------------------------------------

struct FvHeaderInfo {
  std::size_t headerLength;
  std::size_t fvLength;
};

inline bool ParseFvHeader (const std::uint8_t* fv, std::size_t size, FvHeaderInfo& info)
{
  if ((fv == nullptr) || (size < kFvHeaderSize) || (size > kMaxFvSize)) {
    return false;
  }
  if (ReadU32 (fv + 40) != kFvSignature) {
    return false;
  }
  const std::uint64_t fvLength = ReadU64 (fv + 32);
  const std::uint16_t headerLength = ReadU16 (fv + 48);
  if ((fvLength != size) || (headerLength < kFvHeaderSize) || (headerLength > fvLength)) {
    return false;
  }
  info.headerLength = headerLength;
  info.fvLength = static_cast<std::size_t> (fvLength);
  return true;
}

// --- Обход FFS-файлов ------------------------------------------------------

enum class Step {
  Found,
  End,
  Error,
};

struct FfsFileInfo {
  const std::uint8_t* header;
  std::size_t         headerSize;
  std::size_t         dataSize;
  std::size_t         offset;
  std::uint8_t        type;
};

inline Step NextFile (const std::uint8_t* fv, const FvHeaderInfo& fvInfo, std::size_t& offset, FfsFileInfo& file)
{
  const std::size_t fvLength = fvInfo.fvLength;
  if (offset > fvLength) {
    return Step::Error;
  }
  if ((fvLength - offset) < kFfsHeaderSize) {
    return IsPadding (fv + offset, fvLength - offset) ? Step::End : Step::Error;
  }

  const std::uint8_t* header = fv + offset;
  if (IsErased (header, kFfsHeaderSize)) {
    return Step::End;
  }

  std::size_t headerSize;
  std::uint64_t fileSize;
  if ((header[19] & kFfsAttributeLargeFile) != 0) {
    if ((fvLength - offset) < kFfsHeader2Size) {
      return Step::Error;
    }
    fileSize = ReadU64 (header + 24);
    headerSize = kFfsHeader2Size;
  } else {
    fileSize = ReadU24 (header + 20);
    headerSize = kFfsHeaderSize;
  }

  if ((fileSize < headerSize) || (fileSize > (fvLength - offset))) {
    return Step::Error;
  }

  file.header = header;
  file.headerSize = headerSize;
  file.dataSize = static_cast<std::size_t> (fileSize) - headerSize;
  file.offset = offset;
  file.type = header[18];

  offset = AlignUp (offset + static_cast<std::size_t> (fileSize), 8);
  return Step::Found;
}

// --- Обход секций ---------------------------------------------------------

struct SectionInfo {
  const std::uint8_t* header;
  std::size_t         headerSize;
  std::size_t         size;
  std::size_t         offset;
  std::uint8_t        type;
};

inline Step NextSection (
  const std::uint8_t* data,
  std::size_t         size,
  std::size_t&        offset,
  SectionInfo&        section
  )
{
  if (offset >= size) {
    return Step::End;
  }
  if ((size - offset) < kSectionHeaderSize) {
    return IsPadding (data + offset, size - offset) ? Step::End : Step::Error;
  }

  const std::uint8_t* header = data + offset;
  if (IsErased (header, kSectionHeaderSize)) {
    return Step::End;
  }

  std::size_t sectionSize = ReadU24 (header);
  const std::uint8_t type = header[3];
  std::size_t headerSize = kSectionHeaderSize;
  if (sectionSize == kSection2Marker) {
    if ((size - offset) < kSection2HeaderSize) {
      return Step::Error;
    }
    sectionSize = ReadU32 (header + 4);
    headerSize = kSection2HeaderSize;
  }
  if ((sectionSize < headerSize) || (sectionSize > (size - offset))) {
    return Step::Error;
  }

  section.header = header;
  section.headerSize = headerSize;
  section.size = sectionSize;
  section.offset = offset;
  section.type = type;

  offset = AlignUp (offset + sectionSize, 4);
  return Step::Found;
}
} // namespace

} // namespace hb

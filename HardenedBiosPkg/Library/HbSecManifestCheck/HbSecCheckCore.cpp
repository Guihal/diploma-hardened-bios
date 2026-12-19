/** @file
  Ядро M1 PlatformSec: структурный разбор SEC FV и FVMAIN_COMPACT.

  Разбор идёт по байтам с проверкой каждого перехода:
  FV -> FFS-файлы -> секции -> GUIDED-заголовок. Любая длина проверяется против
  оставшегося места до сложения, поэтому переполнение UINTN невозможно.
  Дайджест секции считается от первого байта её заголовка на длину
  SECTION_SIZE либо SECTION2_SIZE (docs/architecture.md#modules, M1).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HbSecCheckCore.hpp"

namespace hb {
namespace {

// --- Пределы и константы формата --------------------------------------------

constexpr std::uint32_t kFvSignature = 0x4856465Fu; // '_FVH'
constexpr std::size_t   kFvHeaderSize = 56;
constexpr std::size_t   kFfsHeaderSize = 24;
constexpr std::size_t   kFfsHeader2Size = 32;
constexpr std::size_t   kSectionHeaderSize = 4;
constexpr std::size_t   kSection2HeaderSize = 8;
constexpr std::uint32_t kSection2Marker = 0xFFFFFFu;
constexpr std::uint8_t  kFfsAttributeLargeFile = 0x01;
constexpr std::size_t   kMaxFvSize = 32u * 1024u * 1024u;

constexpr std::uint8_t kFileTypeFreeform = 0x02;
constexpr std::uint8_t kFileTypeFvImage = 0x0B;
constexpr std::uint8_t kSectionGuided = 0x02;
constexpr std::uint8_t kSectionRaw = 0x19;

// GUID в байтовом порядке EFI_GUID (Data1/Data2/Data3 little-endian).
constexpr std::uint8_t kFvMainFileGuid[16] = {
  0x93, 0xFD, 0x21, 0x9E, 0x72, 0x9C, 0x15, 0x4C,
  0x8C, 0x4B, 0xE7, 0x7F, 0x1D, 0xB2, 0xD7, 0x92,
};
constexpr std::uint8_t kGuidedSectionGuid[16] = {
  0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42,
  0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF,
};

// --- Чтение little-endian с уже проверенными границами ---------------------

std::uint16_t ReadU16 (const std::uint8_t* data)
{
  return static_cast<std::uint16_t> (data[0] | (static_cast<std::uint16_t> (data[1]) << 8));
}

std::uint32_t ReadU24 (const std::uint8_t* data)
{
  return static_cast<std::uint32_t> (data[0]) |
         (static_cast<std::uint32_t> (data[1]) << 8) |
         (static_cast<std::uint32_t> (data[2]) << 16);
}

std::uint32_t ReadU32 (const std::uint8_t* data)
{
  return static_cast<std::uint32_t> (data[0]) |
         (static_cast<std::uint32_t> (data[1]) << 8) |
         (static_cast<std::uint32_t> (data[2]) << 16) |
         (static_cast<std::uint32_t> (data[3]) << 24);
}

std::uint64_t ReadU64 (const std::uint8_t* data)
{
  return static_cast<std::uint64_t> (ReadU32 (data)) |
         (static_cast<std::uint64_t> (ReadU32 (data + 4)) << 32);
}

std::size_t AlignUp (std::size_t value, std::size_t alignment)
{
  return (value + alignment - 1) & ~(alignment - 1);
}

bool IsErased (const std::uint8_t* data, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    if (data[i] != 0xFF) {
      return false;
    }
  }
  return true;
}

bool IsPadding (const std::uint8_t* data, std::size_t size)
{
  bool allZero = true;
  bool allErased = true;
  for (std::size_t i = 0; i < size; ++i) {
    allZero = allZero && (data[i] == 0x00);
    allErased = allErased && (data[i] == 0xFF);
  }
  return allZero || allErased;
}

bool GuidEquals (const std::uint8_t* left, const std::uint8_t* right)
{
  for (std::size_t i = 0; i < 16; ++i) {
    if (left[i] != right[i]) {
      return false;
    }
  }
  return true;
}

// --- Заголовок FV ----------------------------------------------------------

struct FvHeaderInfo {
  std::size_t headerLength;
  std::size_t fvLength;
};

bool ParseFvHeader (const std::uint8_t* fv, std::size_t size, FvHeaderInfo& info)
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

Step NextFile (const std::uint8_t* fv, const FvHeaderInfo& fvInfo, std::size_t& offset, FfsFileInfo& file)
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

Step NextSection (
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

// --- Полная проверка -------------------------------------------------------

HbResult<SecFvMainReport>
VerifyFvMainCompact (
  const SecFvMainCheck& input
  )
{
  const HbResult<SecGuidedSectionLocation> section =
    LocateFvMainSection (input.fvMain, input.fvMainSize);
  if (!section) {
    return HbResult<SecFvMainReport>::Fail (section.Error ());
  }

  const HbResult<SecManifestLocation> manifest = LocateSecManifest (input.secFv, input.secFvSize);
  if (!manifest) {
    return HbResult<SecFvMainReport>::Fail (manifest.Error ());
  }

  const HbResult<ManifestReader> reader = ManifestReader::Open (manifest.Value ().data, manifest.Value ().size);
  if (!reader) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecManifestInvalid);
  }

  const DigestTriple expected = reader.Value ().SecFvMainCompact ();

  DigestTriple actual {};
  const HbResult<void> sha256 = Hash (
                                   HashAlgorithm::Sha256,
                                   section.Value ().data,
                                   section.Value ().size,
                                   actual.sha256.bytes,
                                   sizeof (actual.sha256.bytes)
                                   );
  const HbResult<void> sha512 = Hash (
                                   HashAlgorithm::Sha512,
                                   section.Value ().data,
                                   section.Value ().size,
                                   actual.sha512.bytes,
                                   sizeof (actual.sha512.bytes)
                                   );
  const HbResult<void> streebog = Hash (
                                    HashAlgorithm::Streebog256,
                                    section.Value ().data,
                                    section.Value ().size,
                                    actual.streebog256.bytes,
                                    sizeof (actual.streebog256.bytes)
                                    );
  if (!sha256 || !sha512 || !streebog) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecDigestMismatch);
  }

  // Все три сравнения выполняются всегда: без короткого замыкания.
  const bool sha256Ok = ConstTimeEqual (
                          expected.sha256.bytes,
                          actual.sha256.bytes,
                          sizeof (actual.sha256.bytes)
                          );
  const bool sha512Ok = ConstTimeEqual (
                          expected.sha512.bytes,
                          actual.sha512.bytes,
                          sizeof (actual.sha512.bytes)
                          );
  const bool streebogOk = ConstTimeEqual (
                            expected.streebog256.bytes,
                            actual.streebog256.bytes,
                            sizeof (actual.streebog256.bytes)
                            );
  if (!(sha256Ok & sha512Ok & streebogOk)) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecDigestMismatch);
  }

  SecFvMainReport report {};
  report.manifest = manifest.Value ();
  report.section = section.Value ();
  report.actual = actual;
  return HbResult<SecFvMainReport>::Ok (report);
}

} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
constexpr std::uint32_t kFvSignature = 0x4856465Fu;
constexpr std::size_t   kFvHeaderSize = 56;
constexpr std::size_t   kFfsHeaderSize = 24;
constexpr std::size_t   kFfsHeader2Size = 32;
constexpr std::size_t   kImageSize = 0x10000;

constexpr std::uint8_t kFvMainFileGuid[16] = {
  0x93, 0xFD, 0x21, 0x9E, 0x72, 0x9C, 0x15, 0x4C,
  0x8C, 0x4B, 0xE7, 0x7F, 0x1D, 0xB2, 0xD7, 0x92,
};
constexpr std::uint8_t kGuidedSectionGuid[16] = {
  0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42,
  0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF,
};

void WriteU16(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint16_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

void WriteU24(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  buffer[offset] = static_cast<std::uint8_t>(value);
  buffer[offset + 1] = static_cast<std::uint8_t>(value >> 8);
  buffer[offset + 2] = static_cast<std::uint8_t>(value >> 16);
}

void WriteU32(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint32_t value)
{
  for (std::size_t i = 0; i < 4; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

void WriteU64(std::vector<std::uint8_t>& buffer, std::size_t offset, std::uint64_t value)
{
  for (std::size_t i = 0; i < 8; ++i) {
    buffer[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

std::size_t Align8(std::size_t value)
{
  return (value + 7) & ~static_cast<std::size_t>(7);
}

std::vector<std::uint8_t> MakeFv(std::size_t size = kImageSize)
{
  std::vector<std::uint8_t> fv(size, 0xFF);
  WriteU64(fv, 32, size);
  WriteU32(fv, 40, kFvSignature);
  WriteU16(fv, 48, static_cast<std::uint16_t>(kFvHeaderSize));
  return fv;
}

std::size_t AppendFile(
  std::vector<std::uint8_t>& fv,
  std::size_t offset,
  const std::uint8_t guid[16],
  std::uint8_t type,
  const std::vector<std::uint8_t>& data,
  bool large = false
)
{
  offset = Align8(offset);
  const std::size_t headerSize = large ? kFfsHeader2Size : kFfsHeaderSize;
  const std::size_t fileSize = headerSize + data.size();
  for (std::size_t i = 0; i < 16; ++i) {
    fv[offset + i] = guid[i];
  }
  fv[offset + 18] = type;
  fv[offset + 19] = large ? 0x01 : 0x00;
  if (large) {
    WriteU24(fv, offset + 20, 0);
    WriteU64(fv, offset + 24, fileSize);
  } else {
    WriteU24(fv, offset + 20, static_cast<std::uint32_t>(fileSize));
  }
  std::memcpy(fv.data() + offset + headerSize, data.data(), data.size());
  return Align8(offset + fileSize);
}

std::vector<std::uint8_t> MakeRawSection(const std::vector<std::uint8_t>& body)
{
  std::vector<std::uint8_t> section(4 + body.size(), 0);
  WriteU24(section, 0, static_cast<std::uint32_t>(section.size()));
  section[3] = 0x19;
  std::memcpy(section.data() + 4, body.data(), body.size());
  return section;
}

std::vector<std::uint8_t> MakeGuidedSection(
  const std::uint8_t guid[16],
  const std::vector<std::uint8_t>& body,
  bool extended = false
)
{
  const std::size_t common = extended ? 8 : 4;
  const std::size_t guidedHeader = common + 16 + 2 + 2;
  const std::size_t total = guidedHeader + body.size();
  std::vector<std::uint8_t> section(total, 0);
  if (extended) {
    WriteU24(section, 0, 0xFFFFFF);
    section[3] = 0x02;
    WriteU32(section, 4, static_cast<std::uint32_t>(total));
  } else {
    WriteU24(section, 0, static_cast<std::uint32_t>(total));
    section[3] = 0x02;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    section[common + i] = guid[i];
  }
  WriteU16(section, common + 16, static_cast<std::uint16_t>(guidedHeader));
  WriteU16(section, common + 18, 0x0001);
  std::memcpy(section.data() + guidedHeader, body.data(), body.size());
  return section;
}
} // namespace

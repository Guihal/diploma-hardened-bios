// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
std::string Hex(const std::uint8_t* bytes, std::size_t size, std::size_t limit = 8)
{
  static const char kDigits[] = "0123456789abcdef";
  std::string text;
  for (std::size_t i = 0; i < size && i < limit; ++i) {
    text.push_back(kDigits[bytes[i] >> 4]);
    text.push_back(kDigits[bytes[i] & 0x0F]);
  }
  if (size > limit) {
    text += "...";
  }
  return text;
}

// Для сверки DXEFV при упаковке нужен полный дайджест каждой записи.
// Формат JSON совпадает с dxeRanges спецификации выпуска.
int DxeMap(const char* path)
{
  std::vector<std::uint8_t> data;
  if (!ReadFile(path, data)) {
    return 1;
  }
  const auto opened = ManifestReader::Open(data.data(), data.size());
  if (!opened) {
    return Fail(opened.Error(), "карта DXE");
  }
  const auto& reader = opened.Value();
  std::printf("[");
  for (std::size_t i = 0; i < reader.DxeRangeCount(); ++i) {
    const auto range = reader.DxeRange(i);
    const auto& digest = range.digest;
    std::printf(R"(%s{"offset":%llu,"length":%llu,"digest":{"sha256":"%s","sha512":"%s","streebog256":"%s"}})",
                i == 0 ? "" : ",", static_cast<unsigned long long>(range.offset),
                static_cast<unsigned long long>(range.length),
                Hex(digest.sha256.bytes, sizeof(digest.sha256.bytes), 32).c_str(),
                Hex(digest.sha512.bytes, sizeof(digest.sha512.bytes), 64).c_str(),
                Hex(digest.streebog256.bytes, sizeof(digest.streebog256.bytes), 32).c_str());
  }
  std::puts("]");
  return 0;
}

int Dump(const char* path)
{
  std::vector<std::uint8_t> data;
  if (!ReadFile(path, data)) {
    return 1;
  }
  const HbResult<ManifestReader> opened = ManifestReader::Open(data.data(), data.size());
  if (!opened) {
    return Fail(opened.Error(), "разбор");
  }
  const ManifestReader& reader = opened.Value();
  const ManifestHeader header = reader.Header();
  std::printf("source=file size=%zu\n", reader.Size());
  std::printf("product=%s version=%s abi=%u\n", header.productName, header.productVersion,
              static_cast<unsigned>(header.abiVersion));
  std::printf("sec-fvmain-compact sha256=%s\n", Hex(reader.SecFvMainCompact().sha256.bytes, 32).c_str());
  std::printf("dxe ranges=%zu\n", reader.DxeRangeCount());
  for (std::size_t i = 0; i < reader.DxeRangeCount(); ++i) {
    const RangeDigest range = reader.DxeRange(i);
    std::printf("  [%zu] offset=0x%llx length=0x%llx\n", i,
                static_cast<unsigned long long>(range.offset),
                static_cast<unsigned long long>(range.length));
  }
  std::printf("uki path=%s sha256=%s\n", reader.UkiPath(), Hex(reader.UkiDigest().sha256.bytes, 32).c_str());
  std::printf("disk sector0=%s gpt=%s\n",
              Hex(reader.DiskSector0Digest().sha256.bytes, 32).c_str(),
              Hex(reader.DiskGptDigest().sha256.bytes, 32).c_str());
  std::printf("esp entries=%zu\n", reader.EspEntryCount());
  for (std::size_t i = 0; i < reader.EspEntryCount(); ++i) {
    const EspEntry entry = reader.EspEntryAt(i);
    std::printf("  [%zu] %s attr=0x%llx %s\n", i,
                entry.kind == EspEntryKind::Directory ? "dir " : "file",
                static_cast<unsigned long long>(entry.attributes), entry.path);
  }
  const HardwareInventory inventory = reader.Inventory();
  std::printf("inventory pci=%u disk=%u\n", inventory.pciCount, inventory.diskCount);
  for (std::uint32_t i = 0; i < inventory.diskCount; ++i) {
    std::printf("  disk[%u] bus=%u guid=%s\n", i,
                static_cast<unsigned>(inventory.disks[i].busKind),
                Hex(inventory.disks[i].diskGuid.bytes, sizeof(inventory.disks[i].diskGuid.bytes)).c_str());
  }
  std::printf("keys pk=%u kek=%u db=%u dbt=%u dbx=%u\n",
              reader.Key(SecureBootKey::Pk).size, reader.Key(SecureBootKey::Kek).size,
              reader.Key(SecureBootKey::Db).size, reader.Key(SecureBootKey::Dbt).size,
              reader.Key(SecureBootKey::Dbx).size);
  const ReleaseSecretVerifier release = reader.ReleaseSecret();
  std::printf("release-secret salt=%s verifier=%s\n",
              Hex(release.salt, kReleaseSaltSize).c_str(),
              Hex(release.verifier, kReleaseVerifierSize).c_str());
  const PolicyConstants policy = reader.Policy();
  std::printf("policy password=%u..%u pbkdf2=%u lockout=%u/%u block=%u journal=%u x %u\n",
              policy.passwordMinLength, policy.passwordMaxLength, policy.pbkdf2Iterations,
              policy.lockoutBaseDelaySeconds, policy.lockoutDelayCapSeconds,
              policy.lockoutUserBlockCount, policy.journalSlotCount, policy.journalSlotSize);
  return 0;
}

int Events()
{
  std::size_t count = 0;
  const EventInfo* catalog = EventCatalog(count);
  for (std::size_t i = 0; i < count; ++i) {
    std::printf("0x%04x  %-24s  %-55s  %s\n", static_cast<unsigned>(catalog[i].code),
                SeverityName(catalog[i].severity), GostTableName(catalog[i].table), catalog[i].name);
  }
  std::printf("events=%zu\n", count);
  return 0;
}


} // namespace

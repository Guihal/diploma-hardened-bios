/** @file
  hb-manifest: сборка, разбор и просмотр манифеста выпуска.

  usage:
    hb-manifest selftest            собрать фикстуру, сериализовать, разобрать и проверить отказы
    hb-manifest create <file>       записать фикстурный манифест в файл
    hb-manifest dump <file>         разобрать манифест и напечатать разделы
    hb-manifest events             напечатать каталог событий

  Инструмент использует тот же HbManifestLib, что и прошивка: второго парсера нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <HbErrors.hpp>
#include <HbEventCatalog.hpp>
#include <HbManifest.hpp>
#include <HbResult.hpp>

using namespace hb;

namespace {

void FillDigest(std::uint8_t* bytes, std::size_t size, std::uint8_t seed)
{
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = static_cast<std::uint8_t>(seed + i);
  }
}

void FillTriple(DigestTriple& digest, std::uint8_t seed)
{
  FillDigest(digest.sha256.bytes, sizeof(digest.sha256.bytes), seed);
  FillDigest(digest.sha512.bytes, sizeof(digest.sha512.bytes), static_cast<std::uint8_t>(seed + 1));
  FillDigest(digest.streebog256.bytes, sizeof(digest.streebog256.bytes), static_cast<std::uint8_t>(seed + 2));
}

void SetPath(char (&target)[kMaxManifestPath], const char* value)
{
  std::memset(target, 0, sizeof(target));
  std::strncpy(target, value, sizeof(target) - 1);
}

void SetKey(KeyBlob& key, std::uint32_t size, std::uint8_t seed)
{
  key.size = size;
  key.reserved = 0;
  std::memset(key.data, 0, sizeof(key.data));
  for (std::uint32_t i = 0; i < size; ++i) {
    key.data[i] = static_cast<std::uint8_t>(seed + i);
  }
}

EspEntry MakeEspEntry(EspEntryKind kind, const char* path, std::uint64_t attributes, std::uint8_t seed)
{
  EspEntry entry {};
  entry.kind = kind;
  entry.attributes = attributes;
  SetPath(entry.path, path);
  if (kind == EspEntryKind::File) {
    FillTriple(entry.digest, seed);
  }
  return entry;
}

Manifest ReferenceFixture()
{
  Manifest manifest {};
  manifest.header.magic = kManifestMagic;
  manifest.header.abiVersion = kManifestAbiVersion;
  manifest.header.headerSize = sizeof(ManifestHeader);
  manifest.header.totalSize = sizeof(Manifest);
  std::strncpy(manifest.header.productName, "Hardened BIOS", kMaxProductName - 1);
  std::strncpy(manifest.header.productVersion, "1.0.0", kMaxProductVersion - 1);

  FillTriple(manifest.body.secFvMainCompact, 0x10);
  manifest.body.dxeRangeCount = 2;
  manifest.body.dxeRanges[0].offset = 0;
  manifest.body.dxeRanges[0].length = 0x1000;
  FillTriple(manifest.body.dxeRanges[0].digest, 0x20);
  manifest.body.dxeRanges[1].offset = 0x1000;
  manifest.body.dxeRanges[1].length = 0x2000;
  FillTriple(manifest.body.dxeRanges[1].digest, 0x30);

  FillTriple(manifest.body.uki, 0x40);
  SetPath(manifest.body.ukiPath, "/EFI/Linux/hb-linux.efi");
  FillTriple(manifest.body.diskSector0, 0x50);
  FillTriple(manifest.body.diskGpt, 0x60);

  manifest.body.espEntryCount = 4;
  manifest.body.espEntries[0] = MakeEspEntry(EspEntryKind::Directory, "/EFI", kEfiFileDirectory, 0);
  manifest.body.espEntries[1] = MakeEspEntry(EspEntryKind::Directory, "/EFI/Linux", kEfiFileDirectory, 0);
  manifest.body.espEntries[2] = MakeEspEntry(EspEntryKind::File, "/EFI/Linux/hb-linux.efi", 0, 0x70);
  manifest.body.espEntries[3] = MakeEspEntry(EspEntryKind::File, "/loader/random-seed", kEfiFileReadOnly, 0x80);

  manifest.body.inventory.pciCount = 2;
  manifest.body.inventory.pciDevices[0] = { 0x8086, 0x29C0, 0x1AF4, 0x1100, { 0x06, 0x00, 0x00 }, 0x00 };
  manifest.body.inventory.pciDevices[1] = { 0x1AF4, 0x1001, 0x1AF4, 0x0001, { 0x01, 0x00, 0x00 }, 0x00 };
  manifest.body.inventory.diskCount = 1;
  manifest.body.inventory.disks[0].busKind = DiskBusKind::Virtio;
  manifest.body.inventory.disks[0].vendorId = 0x1AF4;
  manifest.body.inventory.disks[0].deviceId = 0x1001;
  manifest.body.inventory.disks[0].subsystemVendorId = 0x1AF4;
  manifest.body.inventory.disks[0].subsystemDeviceId = 0x0001;
  FillDigest(manifest.body.inventory.disks[0].diskGuid.bytes,
             sizeof(manifest.body.inventory.disks[0].diskGuid.bytes), 0x90);

  SetKey(manifest.body.keys.pk, 32, 0xA0);
  SetKey(manifest.body.keys.kek, 32, 0xB0);
  SetKey(manifest.body.keys.db, 64, 0xC0);
  SetKey(manifest.body.keys.dbt, 32, 0xD0);
  SetKey(manifest.body.keys.dbx, 16, 0xE0);

  FillDigest(manifest.body.releaseSecret.salt, kReleaseSaltSize, 0x01);
  FillDigest(manifest.body.releaseSecret.verifier, kReleaseVerifierSize, 0x40);

  manifest.body.policy = {
    15, 64, 600000, 16, 32, 30, 3600, 12, 128, 256,
    static_cast<std::uint32_t>(kMaxEspEntries), static_cast<std::uint32_t>(kMaxDxeRanges),
  };
  return manifest;
}

std::string Hex(const std::uint8_t* bytes, std::size_t size)
{
  static const char kDigits[] = "0123456789abcdef";
  std::string text;
  for (std::size_t i = 0; i < size && i < 8; ++i) {
    text.push_back(kDigits[bytes[i] >> 4]);
    text.push_back(kDigits[bytes[i] & 0x0F]);
  }
  if (size > 8) {
    text += "...";
  }
  return text;
}

bool ReadFile(const char* path, std::vector<std::uint8_t>& data)
{
  std::FILE* file = std::fopen(path, "rb");
  if (file == nullptr) {
    std::printf("hb-manifest: не открыт файл %s\n", path);
    return false;
  }
  std::fseek(file, 0, SEEK_END);
  const long length = std::ftell(file);
  std::fseek(file, 0, SEEK_SET);
  if (length < 0) {
    std::fclose(file);
    return false;
  }
  data.resize(static_cast<std::size_t>(length));
  const std::size_t read = data.empty() ? 0 : std::fread(data.data(), 1, data.size(), file);
  std::fclose(file);
  if (read != data.size()) {
    std::printf("hb-manifest: файл %s прочитан не полностью\n", path);
    return false;
  }
  return true;
}

bool WriteFile(const char* path, const void* data, std::size_t size)
{
  std::FILE* file = std::fopen(path, "wb");
  if (file == nullptr) {
    std::printf("hb-manifest: не создан файл %s\n", path);
    return false;
  }
  const std::size_t written = std::fwrite(data, 1, size, file);
  const bool closed = std::fclose(file) == 0;
  return written == size && closed;
}

int Fail(HbError error, const char* where)
{
  std::printf("hb-manifest: %s: %s (%s)\n", where, HbErrorCode(error), HbErrorText(error));
  return 1;
}

int Selftest()
{
  const Manifest fixture = ReferenceFixture();
  std::vector<std::uint8_t> image(sizeof(Manifest));
  const HbResult<std::size_t> written = WriteManifest(fixture, image.data(), image.size());
  if (!written) {
    return Fail(written.Error(), "сериализация фикстуры");
  }
  if (written.Value() != sizeof(Manifest)) {
    return Fail(HbError::ManifestSizeMismatch, "длина образа");
  }

  const HbResult<Manifest> parsed = ReadManifest(image.data(), image.size());
  if (!parsed) {
    return Fail(parsed.Error(), "разбор фикстуры");
  }
  if (std::memcmp(&parsed.Value(), &fixture, sizeof(Manifest)) != 0) {
    return Fail(HbError::ManifestBadMagic, "round-trip фикстуры");
  }

  const HbResult<ManifestReader> reader = ManifestReader::Open(image.data(), image.size());
  if (!reader) {
    return Fail(reader.Error(), "открытие читателя");
  }
  if (reader.Value().DxeRangeCount() != 2 || reader.Value().EspEntryCount() != 4) {
    return Fail(HbError::ManifestCountOutOfRange, "счётчики читателя");
  }

  // Обязательные отказы: повреждённая сигнатура и усечение.
  std::vector<std::uint8_t> corrupted = image;
  corrupted[0] ^= 0xFF;
  const HbResult<ManifestReader> badMagic = ManifestReader::Open(corrupted.data(), corrupted.size());
  if (badMagic.IsOk() || badMagic.Error() != HbError::ManifestBadMagic) {
    return Fail(HbError::ManifestBadMagic, "отказ на неверной сигнатуре");
  }
  const HbResult<ManifestReader> truncated = ManifestReader::Open(image.data(), image.size() - 1);
  if (truncated.IsOk() || truncated.Error() != HbError::ManifestSizeMismatch) {
    return Fail(HbError::ManifestSizeMismatch, "отказ на усечении");
  }

  std::size_t eventCount = 0;
  EventCatalog(eventCount);
  std::printf("HB-MANIFEST-SELFTEST OK size=%zu dxe=%zu esp=%zu events=%zu\n",
              sizeof(Manifest), reader.Value().DxeRangeCount(), reader.Value().EspEntryCount(), eventCount);
  return 0;
}

int Create(const char* path)
{
  const Manifest fixture = ReferenceFixture();
  std::vector<std::uint8_t> image(sizeof(Manifest));
  const HbResult<std::size_t> written = WriteManifest(fixture, image.data(), image.size());
  if (!written) {
    return Fail(written.Error(), "сериализация");
  }
  if (!WriteFile(path, image.data(), written.Value())) {
    return 1;
  }
  std::printf("HB-MANIFEST-CREATED %s size=%zu\n", path, written.Value());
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

void Usage()
{
  std::printf("usage: hb-manifest {selftest | create <file> | dump <file> | events}\n");
}

} // namespace

int main(int argc, char** argv)
{
  if (argc < 2) {
    Usage();
    return 2;
  }
  const std::string command = argv[1];
  if (command == "selftest") {
    return Selftest();
  }
  if (command == "events") {
    return Events();
  }
  if (command == "create" && argc == 3) {
    return Create(argv[2]);
  }
  if (command == "dump" && argc == 3) {
    return Dump(argv[2]);
  }
  Usage();
  return 2;
}

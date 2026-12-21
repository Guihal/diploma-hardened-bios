// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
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

int Create(const char* path, const char* diagnosticInputs = nullptr)
{
  Manifest fixture = ReferenceFixture();
  if (diagnosticInputs != nullptr) {
    // Только лабораторный образ. Разметка манифеста остаётся в HbManifest.hpp.
    std::FILE* file = std::fopen(diagnosticInputs, "rb");
    if (file == nullptr) return 1;
    auto& digest = fixture.body.secFvMainCompact;
    auto& verifier = fixture.body.releaseSecret;
    const bool valid = std::fread(&digest, sizeof(digest), 1, file) == 1 &&
                       std::fread(&verifier, sizeof(verifier), 1, file) == 1 &&
                       std::fgetc(file) == EOF && !std::ferror(file);
    std::fclose(file);
    if (!valid) return 1;
  }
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

// Формат проверяется до записи в рабочий каталог. Происхождение данных
// подтверждает инструментарий выпуска. Публичные данные стенда запрещены.
int Stage(const char* initial, const char* forbidden, const char* target)
{
  std::vector<std::uint8_t> image;
  std::vector<std::uint8_t> diagnostic;
  if (!ReadFile(initial, image) || !ReadFile(forbidden, diagnostic) ||
      diagnostic.size() != sizeof(ReleaseSecretVerifier)) {
    return 1;
  }
  auto result = ReadManifest(image.data(), image.size());
  if (!result) {
    return Fail(result.Error(), "манифест первого прохода");
  }
  if (!IsCompleteReleaseManifest(result.Value())) {
    return Fail(HbError::ManifestIncomplete, "манифест первого прохода");
  }
  const auto& body = result.Value().body;
  const auto& secret = body.releaseSecret;
  const auto fixture = ReferenceFixture().body.releaseSecret;
  const ReleaseSecretVerifier zero{};
  const DigestTriple empty{};
  if (std::memcmp(&secret, diagnostic.data(), sizeof(secret)) == 0 ||
      std::memcmp(&secret, &fixture, sizeof(secret)) == 0 ||
      std::memcmp(secret.verifier, zero.verifier, sizeof(secret.verifier)) == 0 ||
      std::memcmp(&body.secFvMainCompact, &empty, sizeof(empty)) != 0) {
    std::fprintf(stderr, "hb-manifest: тестовый или неверный манифест первого прохода\n");
    return 1;
  }
  return WriteFile(target, image.data(), image.size()) ? 0 : 1;
}

// Спецификация выпуска (spec.json) разбирается HbReleaseSpecLib; запись образа
// остаётся за единственным писателем WriteManifest. По умолчанию неполный
// манифест (нулевые дайджесты UKI/диска) отвергается: --allow-incomplete нужен
// только для внутренней точки A.
int Release(const char* spec, const char* target, bool allowIncomplete)
{
  std::vector<std::uint8_t> text;
  if (!ReadFile(spec, text, 1u << 20)) {
    return 1;
  }
  const HbResult<Manifest> manifest =
      BuildReleaseManifest(reinterpret_cast<const char*>(text.data()), text.size(), allowIncomplete);
  if (!manifest) {
    return Fail(manifest.Error(), "спецификация выпуска");
  }
  std::vector<std::uint8_t> image(sizeof(Manifest));
  const HbResult<std::size_t> written = WriteManifest(manifest.Value(), image.data(), image.size());
  if (!written) {
    return Fail(written.Error(), "сериализация выпуска");
  }
  if (!WriteFile(target, image.data(), written.Value())) {
    return 1;
  }
  std::printf("HB-MANIFEST-CREATED %s size=%zu\n", target, written.Value());
  return 0;
}

// Второй проход меняет только дайджесты сжатого тома. Содержимое
// списков и верификатор остаются у поставщика исходного манифеста.
int Bind(const char* initial, const char* digests, const char* target)
{
  std::vector<std::uint8_t> image;
  std::vector<std::uint8_t> values;
  if (!ReadFile(initial, image) || !ReadFile(digests, values) || values.size() != sizeof(DigestTriple)) {
    return 1;
  }
  auto result = ReadManifest(image.data(), image.size());
  if (!result) {
    return Fail(result.Error(), "манифест первого прохода");
  }
  auto& slot = result.Value().body.secFvMainCompact;
  const DigestTriple empty{};
  if (std::memcmp(&slot, &empty, sizeof(slot)) != 0) {
    std::fprintf(stderr, "hb-manifest: дайджесты уже заданы\n");
    return 1;
  }
  std::memcpy(&slot, values.data(), sizeof(slot));
  auto written = WriteManifest(result.Value(), image.data(), image.size());
  return written && WriteFile(target, image.data(), written.Value()) ? 0 : 1;
}

} // namespace

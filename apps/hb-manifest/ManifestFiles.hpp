// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
namespace {
bool ReadFile(const char* path, std::vector<std::uint8_t>& data, std::size_t limit = sizeof(Manifest))
{
  std::FILE* file = std::fopen(path, "rb");
  if (file == nullptr) {
    std::printf("hb-manifest: не открыт файл %s\n", path);
    return false;
  }
  std::fseek(file, 0, SEEK_END);
  const long length = std::ftell(file);
  std::fseek(file, 0, SEEK_SET);
  if (length < 0 || static_cast<unsigned long>(length) > limit) {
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


} // namespace

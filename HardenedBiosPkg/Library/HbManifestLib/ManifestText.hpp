// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifest.hpp"
#include <limits>

namespace hb::manifest {
constexpr std::uint64_t kEfiFileValidAttributes = 0x37; // EFI_FILE_VALID_ATTR

inline char ToLower(char value)
{
  if (value >= 'A' && value <= 'Z') {
    return static_cast<char>(value - 'A' + 'a');
  }
  return value;
}

inline bool EqualsNoCase(const char* left, const char* right)
{
  while (*left != '\0' && *right != '\0') {
    if (ToLower(*left) != ToLower(*right)) {
      return false;
    }
    ++left;
    ++right;
  }
  return *left == '\0' && *right == '\0';
}

/// Строка фиксированной ёмкости: непустая и завершённая нулём, без управляющих символов.
inline HbError ValidateText(const char* text, std::size_t capacity)
{
  for (std::size_t i = 0; i < capacity; ++i) {
    if (text[i] == '\0') {
      return i == 0 ? HbError::ManifestInvalidText : HbError::None;
    }
    const auto byte = static_cast<unsigned char>(text[i]);
    if (byte < 0x20 || byte == 0x7F) {
      return HbError::ManifestInvalidText;
    }
  }
  return HbError::ManifestInvalidText;
}

/// Канонический путь ESP: "/сегмент[/сегмент...]", без '\\', '//', '.', '..' и хвостового '/'.
inline HbError ValidatePath(const char* path)
{
  std::size_t length = 0;
  while (length < kMaxManifestPath && path[length] != '\0') {
    ++length;
  }
  if (length == 0 || length >= kMaxManifestPath || path[0] != '/') {
    return HbError::ManifestInvalidPath;
  }
  if (path[length - 1] == '/') {
    return HbError::ManifestInvalidPath;
  }
  std::size_t segment = 1;
  for (std::size_t i = 1; i <= length; ++i) {
    if (i == length || path[i] == '/') {
      const std::size_t segmentLength = i - segment;
      if (segmentLength == 0) {
        return HbError::ManifestInvalidPath;
      }
      if (segmentLength == 1 && path[segment] == '.') {
        return HbError::ManifestInvalidPath;
      }
      if (segmentLength == 2 && path[segment] == '.' && path[segment + 1] == '.') {
        return HbError::ManifestInvalidPath;
      }
      segment = i + 1;
    } else {
      const auto byte = static_cast<unsigned char>(path[i]);
      if (byte < 0x20 || byte == 0x7F || byte == '\\') {
        return HbError::ManifestInvalidPath;
      }
    }
  }
  return HbError::None;
}
} // namespace hb::manifest

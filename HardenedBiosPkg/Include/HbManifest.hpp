/** @file
  Бинарный манифест выпуска: единый версионированный формат ABI v3.

  Манифест встроен в SEC FV (FREEFORM-файл) и описывает выпуск изделия:
  тройные дайджесты (Стрибог-256, SHA-256, SHA-512), карту DXE FV, UKI,
  загрузочные записи, разрешающий перечень ESP, эталонный инвентарь, точные
  значения ключей Secure Boot, верификатор секрета выпуска и константы политики.

  Формат: little-endian, стандартная раскладка (std::is_standard_layout),
  фиксированный размер с явной версией и полной длиной в заголовке. Все поля
  фиксированной ширины, без bool и битовых полей, поэтому двоичный образ
  одинаков для прошивки (MS x64 ABI) и host-инструментов (SysV x64 ABI).
  Размеры закреплены static_assert: любое изменение layout'а требует версии 2.

  Чтение на прошивке идёт без копирования всего манифеста (ManifestReader
  читает поля из буфера с проверкой границ); полная структура Manifest
  используется писателем и инструментами.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include "HbManifestFormat.hpp"

namespace hb {
// --- Чтение без копирования -------------------------------------------------

class ManifestReader final {
 public:
  /// Пустой читатель: состояние до успешного Open, обращение к полям недопустимо.
  ManifestReader() = default;

  /// Проверяет заголовок, версию, длину и все записи; буфер должен жить, пока жив reader.
  static HbResult<ManifestReader> Open(const void* data, std::size_t size);

  ManifestHeader Header() const;
  DigestTriple SecFvMainCompact() const;

  std::size_t DxeRangeCount() const;
  RangeDigest DxeRange(std::size_t index) const;

  DigestTriple UkiDigest() const;
  const char* UkiPath() const;
  DigestTriple DiskSector0Digest() const;
  DigestTriple DiskGptDigest() const;

  std::size_t EspEntryCount() const;
  EspEntry EspEntryAt(std::size_t index) const;

  HardwareInventory Inventory() const;
  KeyBlob Key(SecureBootKey key) const;
  ReleaseSecretVerifier ReleaseSecret() const;
  PolicyConstants Policy() const;

  const std::uint8_t* Data() const { return data_; }
  std::size_t Size() const { return size_; }

 private:
  ManifestReader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

  template <typename T>
  T ReadAt(std::size_t offset) const
  {
    T value {};
    if (data_ == nullptr || offset > size_ || sizeof(T) > size_ - offset) {
      return value;
    }
    std::memcpy(&value, data_ + offset, sizeof(T));
    return value;
  }

  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

/// Полная семантическая проверка структуры (границы, счётчики, пути, политика).
HbError ValidateManifest(const Manifest& manifest);

/// Открыть и скопировать манифест целиком (для инструментов и тестов).
HbResult<Manifest> ReadManifest(const void* data, std::size_t size);

/// Проверить и сериализовать манифест. Возвращает длину записанного образа.
HbResult<std::size_t> WriteManifest(const Manifest& manifest, void* buffer, std::size_t capacity);

} // namespace hb

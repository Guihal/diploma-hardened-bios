// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifest.hpp"
#include "ReleaseSpecReader.hpp"

namespace hb {
namespace release_detail {

// Разделы спецификации выпуска. Каждый разборщик заполняет одну часть
// ManifestBody и отвергает неизвестные, повторные и недостающие поля.

// Дайджест: null (нули, точка A) или {sha256, sha512, streebog256} ровно нужной длины.
bool ParseDigest(Reader& reader, DigestTriple& digest);

// Политика: все поля PolicyConstants, каждое ровно один раз.
bool ParsePolicy(Reader& reader, PolicyConstants& policy);

// Ключи Secure Boot: pk/kek/db/dbt/dbx как hex-блоки.
bool ParseKeys(Reader& reader, SecureBootKeys& keys);

// Инвентарь: pci и disks.
bool ParseInventory(Reader& reader, HardwareInventory& inventory);

// Разрешающий перечень ESP.
bool ParseEsp(Reader& reader, ManifestBody& body);

// Карта DXE FV: offset/length/digest по возрастанию.
bool ParseDxeRanges(Reader& reader, ManifestBody& body);

} // namespace release_detail
} // namespace hb

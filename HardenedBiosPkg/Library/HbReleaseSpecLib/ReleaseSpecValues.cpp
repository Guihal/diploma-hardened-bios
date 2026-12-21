// SPDX-License-Identifier: BSD-2-Clause-Patent
// Разделы спецификации выпуска: дайджест, политика, ключи Secure Boot.
#include "ReleaseSpecInternal.hpp"

#include <cstring>

namespace hb {
namespace release_detail {

bool ParseDigest(Reader& reader, DigestTriple& digest)
{
  char value = '\0';
  if (!reader.Peek(value)) {
    return false;
  }
  if (value == 'n') {
    // null: нулевые дайджесты (точка A до изготовления UKI/диска).
    if (!reader.Consume('n') || !reader.Consume('u') || !reader.Consume('l') || !reader.Consume('l')) {
      return false;
    }
    digest = DigestTriple {};
    return true;
  }
  if (!reader.Consume('{')) {
    return false;
  }
  bool seen[3] = { false, false, false };
  for (;;) {
    char key[16];
    if (!reader.String(key, sizeof(key))) {
      return false;
    }
    if (!reader.Consume(':')) {
      return false;
    }
    bool parsed = false;
    if (std::strcmp(key, "sha256") == 0 && !seen[0]) {
      seen[0] = true;
      parsed = reader.HexFixed(digest.sha256.bytes, sizeof(digest.sha256.bytes));
    } else if (std::strcmp(key, "sha512") == 0 && !seen[1]) {
      seen[1] = true;
      parsed = reader.HexFixed(digest.sha512.bytes, sizeof(digest.sha512.bytes));
    } else if (std::strcmp(key, "streebog256") == 0 && !seen[2]) {
      seen[2] = true;
      parsed = reader.HexFixed(digest.streebog256.bytes, sizeof(digest.streebog256.bytes));
    }
    if (!parsed) {
      return false;
    }
    char next = '\0';
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      if (!reader.Consume(',')) {
        return false;
      }
      continue;
    }
    return seen[0] && seen[1] && seen[2] && reader.Consume('}');
  }
}

bool ParsePolicy(Reader& reader, PolicyConstants& policy)
{
  if (!reader.Consume('{')) {
    return false;
  }
  struct Field {
    const char* name;
    std::uint32_t* target;
  };
  const Field fields[] = {
    { "passwordMinLength", &policy.passwordMinLength },
    { "passwordMaxLength", &policy.passwordMaxLength },
    { "pbkdf2Iterations", &policy.pbkdf2Iterations },
    { "saltSize", &policy.saltSize },
    { "verifierSize", &policy.verifierSize },
    { "lockoutBaseDelaySeconds", &policy.lockoutBaseDelaySeconds },
    { "lockoutDelayCapSeconds", &policy.lockoutDelayCapSeconds },
    { "lockoutUserBlockCount", &policy.lockoutUserBlockCount },
    { "journalSlotCount", &policy.journalSlotCount },
    { "journalSlotSize", &policy.journalSlotSize },
    { "espMaxEntries", &policy.espMaxEntries },
    { "dxeMaxRanges", &policy.dxeMaxRanges },
  };
  bool seen[sizeof(fields) / sizeof(fields[0])] = {};
  for (;;) {
    char key[64];
    if (!reader.String(key, sizeof(key)) || !reader.Consume(':')) {
      return false;
    }
    bool parsed = false;
    for (std::size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
      if (!seen[i] && std::strcmp(key, fields[i].name) == 0) {
        seen[i] = true;
        parsed = reader.U32(*fields[i].target);
        break;
      }
    }
    if (!parsed) {
      return false;
    }
    char next = '\0';
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    if (!reader.Consume('}')) {
      return false;
    }
    for (bool value : seen) {
      if (!value) {
        return false;
      }
    }
    return true;
  }
}

bool ParseKey(Reader& reader, KeyBlob& key)
{
  std::size_t length = 0;
  if (!reader.Hex(key.data, sizeof(key.data), length)) {
    return false;
  }
  key.size = static_cast<std::uint32_t>(length);
  key.reserved = 0;
  return true;
}

bool ParseKeys(Reader& reader, SecureBootKeys& keys)
{
  if (!reader.Consume('{')) {
    return false;
  }
  struct Field {
    const char* name;
    KeyBlob* target;
  };
  const Field fields[] = {
    { "pk", &keys.pk }, { "kek", &keys.kek }, { "db", &keys.db },
    { "dbt", &keys.dbt }, { "dbx", &keys.dbx },
  };
  bool seen[sizeof(fields) / sizeof(fields[0])] = {};
  for (;;) {
    char key[16];
    if (!reader.String(key, sizeof(key)) || !reader.Consume(':')) {
      return false;
    }
    bool parsed = false;
    for (std::size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
      if (!seen[i] && std::strcmp(key, fields[i].name) == 0) {
        seen[i] = true;
        parsed = ParseKey(reader, *fields[i].target);
        break;
      }
    }
    if (!parsed) {
      return false;
    }
    char next = '\0';
    if (!reader.Peek(next)) {
      return false;
    }
    if (next == ',') {
      reader.Consume(',');
      continue;
    }
    if (!reader.Consume('}')) {
      return false;
    }
    for (bool value : seen) {
      if (!value) {
        return false;
      }
    }
    return true;
  }
}

} // namespace release_detail
} // namespace hb

// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <cstddef>
#include <cstdint>

#include "HbResult.hpp"

namespace hb {

// --- Размеры секретов ролей -------------------------------------------------
inline constexpr std::size_t kSaltSize = 16;
inline constexpr std::size_t kVerifierSize = 32;
inline constexpr std::size_t kRoleVerifierSize = kSaltSize + kVerifierSize;

// --- Идентификаторы хранилища ----------------------------------------------
//
// Числа стабильны: они входят в формат NV-записи. Новый идентификатор
// имеет собственный размер и не меняет формат старых записей.
enum class VaultId : std::uint16_t {
  UserVerifier = 1,
  AdminVerifier = 2,
  UserFailCount = 3,
  AdminFailCount = 4,
  JournalSnapshot = 5,
  KeyEnrollPhase = 6,
  PlatformState = 7,
  // Случайный lockoutAuth, заданный при первичной настройке. Хранится в TPM NV
  // (PPREAD/PPWRITE под platformAuth), чтобы обрыв питания между сменой
  // авторизации и маркером не оставил иерархию без единственного секрета.
  LockoutKey = 8,
  AuthRoles = 9,
#ifdef HB_DIAG_BUILD
  // Только в диагностической сборке: живой self-test стенда не трогает
  // рабочее состояние изделия. В выпуске идентификатора нет.
  Diagnostic = 0x7F01,
#endif
};

/// Полный набор идентификаторов выпуска (без диагностического).
inline constexpr std::size_t kVaultIdCount = 9;

/// Идентификатор по порядковому номеру набора выпуска; порядок стабилен.
constexpr VaultId VaultIdAt(std::size_t index)
{
  switch (index) {
    case 0: return VaultId::UserVerifier;
    case 1: return VaultId::AdminVerifier;
    case 2: return VaultId::UserFailCount;
    case 3: return VaultId::AdminFailCount;
    case 4: return VaultId::JournalSnapshot;
    case 5: return VaultId::KeyEnrollPhase;
    case 6: return VaultId::PlatformState;
    case 7: return VaultId::LockoutKey;
    case 8: return VaultId::AuthRoles;
    default: return VaultId::PlatformState;
  }
}

// --- Размеры payload --------------------------------------------------------
inline constexpr std::size_t kFailCountSize = 4;
// Одна команда WRITEALL для двух пар salt+verifier, счётчиков и ready.
inline constexpr std::uint8_t kRolesOperating = 1;
inline constexpr std::uint8_t kRolesIncomplete = 2; // только перенос незавершённой старой настройки
inline constexpr std::size_t kRolesReady = 2 * (kRoleVerifierSize + kFailCountSize);
inline constexpr std::size_t kRolesSize = kRolesReady + 1;
constexpr std::size_t RoleOffset(VaultId id)
{
  switch (id) {
    case VaultId::UserVerifier: return 0;
    case VaultId::AdminVerifier: return kRoleVerifierSize;
    case VaultId::UserFailCount: return 2 * kRoleVerifierSize;
    case VaultId::AdminFailCount: return 2 * kRoleVerifierSize + kFailCountSize;
    default: return kRolesSize;
  }
}
inline constexpr std::size_t kKeyEnrollPhaseSize = 4;
inline constexpr std::size_t kPlatformStateSize = 8;
inline constexpr std::size_t kLockoutKeySize = 32;

/// epoch[16] || seq u64 || wb u64 || head[32] || lastSlot[256] || flags u32
inline constexpr std::size_t kJournalSnapshotSize = 16 + 8 + 8 + 32 + 256 + 4;

inline constexpr std::size_t kMaxVaultPayload = kJournalSnapshotSize;

/// Размер payload для идентификатора; 0 для неизвестного.
constexpr std::size_t VaultPayloadSize(VaultId id)
{
  switch (id) {
    case VaultId::UserVerifier:
    case VaultId::AdminVerifier:
      return kRoleVerifierSize;
    case VaultId::UserFailCount:
    case VaultId::AdminFailCount:
      return kFailCountSize;
    case VaultId::AuthRoles:
      return kRolesSize;
    case VaultId::JournalSnapshot:
      return kJournalSnapshotSize;
    case VaultId::KeyEnrollPhase:
      return kKeyEnrollPhaseSize;
    case VaultId::PlatformState:
      return kPlatformStateSize;
    case VaultId::LockoutKey:
      return kLockoutKeySize;
#ifdef HB_DIAG_BUILD
    case VaultId::Diagnostic:
      return 64;
#endif
  }
  return 0;
}

// --- Формат NV-записи ------------------------------------------------------
inline constexpr std::uint32_t kVaultRecordMagic = 0x31425648; // "HVB1"
inline constexpr std::uint16_t kVaultRecordVersion = 1;
inline constexpr std::size_t kVaultHeaderSize = 20;
inline constexpr std::size_t kVaultTrailerSize = 4;

constexpr std::size_t VaultRecordSize(VaultId id)
{
  return kVaultHeaderSize + VaultPayloadSize(id) + kVaultTrailerSize;
}

/// CRC32 (IEEE 802.3, отражённый полином 0xEDB88320). Не криптографическая
/// проверка: целостность хранилища обеспечивает TPM, CRC ловит порчу формата.
std::uint32_t Crc32(const void* data, std::size_t size);

/// Индекс TPM NV для идентификатора: платформенный диапазон NV.
inline constexpr std::uint32_t kVaultNvBase = 0x01500000;

constexpr std::uint32_t VaultNvIndex(VaultId id)
{
  return kVaultNvBase + static_cast<std::uint16_t>(id);
}

} // namespace hb

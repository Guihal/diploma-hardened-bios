// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbManifestFields.hpp"

namespace hb {
// --- Ключи Secure Boot ------------------------------------------------------

enum class SecureBootKey : std::uint8_t {
  Pk = 0,
  Kek = 1,
  Db = 2,
  Dbt = 3,
  Dbx = 4,
};

inline constexpr std::size_t kSecureBootKeyCount = 5;

struct KeyBlob {
  std::uint32_t size;
  std::uint32_t reserved;
  std::uint8_t data[kMaxKeyBlob];
};

struct SecureBootKeys {
  KeyBlob pk;
  KeyBlob kek;
  KeyBlob db;
  KeyBlob dbt;
  KeyBlob dbx;
};

struct ReleaseSecretVerifier {
  std::uint8_t salt[kReleaseSaltSize];
  std::uint8_t verifier[kReleaseVerifierSize];
};

struct PolicyConstants {
  std::uint32_t passwordMinLength;
  std::uint32_t passwordMaxLength;
  std::uint32_t pbkdf2Iterations;
  std::uint32_t saltSize;
  std::uint32_t verifierSize;
  std::uint32_t lockoutBaseDelaySeconds;
  std::uint32_t lockoutDelayCapSeconds;
  std::uint32_t lockoutUserBlockCount;
  std::uint32_t journalSlotCount;
  std::uint32_t journalSlotSize;
  std::uint32_t espMaxEntries;
  std::uint32_t dxeMaxRanges;
};

// --- Заголовок и тело -------------------------------------------------------

struct ManifestHeader {
  std::uint32_t magic;
  std::uint16_t abiVersion;
  std::uint16_t headerSize;
  std::uint32_t totalSize;
  std::uint32_t reserved;
  char productName[kMaxProductName];
  char productVersion[kMaxProductVersion];
};

struct ManifestBody {
  DigestTriple secFvMainCompact; // дайджест GUIDED-секции сжатого FVMAIN_COMPACT
  std::uint32_t dxeRangeCount;
  std::uint32_t reservedDxe;
  RangeDigest dxeRanges[kMaxDxeRanges];
  DigestTriple uki;
  char ukiPath[kMaxManifestPath];
  DigestTriple diskSector0;
  DigestTriple diskGpt;
  std::uint32_t espEntryCount;
  std::uint32_t reservedEsp;
  EspEntry espEntries[kMaxEspEntries];
  HardwareInventory inventory;
  SecureBootKeys keys;
  ReleaseSecretVerifier releaseSecret;
  PolicyConstants policy;
};

struct Manifest {
  ManifestHeader header;
  ManifestBody body;
};

static_assert(std::is_standard_layout_v<Manifest>);
static_assert(std::is_trivially_copyable_v<Manifest>);
static_assert(sizeof(Sha256Digest) == 32);
static_assert(sizeof(Sha512Digest) == 64);
static_assert(sizeof(Streebog256Digest) == 32);
static_assert(sizeof(DigestTriple) == 128);
static_assert(sizeof(Guid) == 16);
static_assert(sizeof(RangeDigest) == 144);
static_assert(sizeof(EspEntry) == 400);
static_assert(sizeof(PciDeviceId) == 12);
static_assert(sizeof(DiskId) == 28);
static_assert(sizeof(HardwareInventory) == 616);
static_assert(sizeof(KeyBlob) == 2056);
static_assert(sizeof(SecureBootKeys) == kSecureBootKeyCount * sizeof(KeyBlob));
static_assert(sizeof(ReleaseSecretVerifier) == 48);
static_assert(sizeof(PolicyConstants) == 12 * 4);
static_assert(sizeof(ManifestHeader) == 112);
static_assert(sizeof(ManifestBody) == 61440);
static_assert(sizeof(Manifest) == sizeof(ManifestHeader) + sizeof(ManifestBody));
static_assert(sizeof(Manifest) == 61552);
static_assert(alignof(Manifest) == 8);

} // namespace hb

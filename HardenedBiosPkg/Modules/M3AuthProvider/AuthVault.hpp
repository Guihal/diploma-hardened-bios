// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "AuthDxeDependencies.hpp"

namespace hb {

std::uint32_t ReadLe32(const std::uint8_t* data)
{
  return static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8) |
         (static_cast<std::uint32_t>(data[2]) << 16) |
         (static_cast<std::uint32_t>(data[3]) << 24);
}

void WriteLe32(std::uint8_t* data, std::uint32_t value)
{
  data[0] = static_cast<std::uint8_t>(value);
  data[1] = static_cast<std::uint8_t>(value >> 8);
  data[2] = static_cast<std::uint8_t>(value >> 16);
  data[3] = static_cast<std::uint8_t>(value >> 24);
}

// --- M10: верификаторы и счётчики ------------------------------------------

VaultId VerifierId(AuthRole role)
{
  return role == AuthRole::SecurityAdmin ? VaultId::AdminVerifier : VaultId::UserVerifier;
}

VaultId FailCountId(AuthRole role)
{
  return role == AuthRole::SecurityAdmin ? VaultId::AdminFailCount : VaultId::UserFailCount;
}

class M10AuthVault final : public IAuthVault {
 public:
  explicit M10AuthVault(ISecureStore& store) : store_(store) {}

  HbResult<void> Prepare(AuthRole role) override
  {
    HbResult<void> verifier = store_.Define(VerifierId(role));
    if (!verifier) {
      return verifier;
    }
    return store_.Define(FailCountId(role));
  }

  HbResult<void> ReadVerifier(AuthRole role, bool& defined, std::uint8_t (&salt)[kAuthSaltSize],
                              std::uint8_t (&verifier)[kAuthVerifierSize]) override
  {
    HbResult<VaultValue> value = store_.Read(VerifierId(role));
    if (!value) {
      return HbResult<void>::Fail(value.Error());
    }
    defined = value.Value().defined;
    if (!defined) {
      return HbResult<void>::Ok();
    }
    if (value.Value().size != kAuthVerifierRecordSize) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    CopyMem(salt, value.Value().data, kAuthSaltSize);
    CopyMem(verifier, value.Value().data + kAuthSaltSize, kAuthVerifierSize);
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteVerifier(AuthRole role, const std::uint8_t (&salt)[kAuthSaltSize],
                               const std::uint8_t (&verifier)[kAuthVerifierSize]) override
  {
    std::uint8_t record[kAuthVerifierRecordSize] = {};
    CopyMem(record, salt, kAuthSaltSize);
    CopyMem(record + kAuthSaltSize, verifier, kAuthVerifierSize);
    HbResult<void> written = store_.Write(VerifierId(role), record, sizeof(record));
    SecureWipe(record, sizeof(record));
    return written;
  }

  HbResult<void> ResetCounters() override
  {
    auto roles = store_.Read(VaultId::AuthRoles);
    if (!roles) return HbResult<void>::Fail(roles.Error());
    if (!roles.Value().defined || roles.Value().size != kRolesSize ||
        roles.Value().data[kRolesReady] != kRolesOperating)
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    WriteLe32(roles.Value().data + RoleOffset(VaultId::UserFailCount), 0);
    WriteLe32(roles.Value().data + RoleOffset(VaultId::AdminFailCount), 0);
    auto result = store_.Write(VaultId::AuthRoles, roles.Value().data, kRolesSize);
    SecureWipe(roles.Value().data, kRolesSize);
    return result;
  }

  HbResult<bool> Ready() override
  {
    auto roles = store_.Read(VaultId::AuthRoles);
    if (!roles) return HbResult<bool>::Fail(roles.Error());
    if (!roles.Value().defined || roles.Value().size != kRolesSize)
      return HbResult<bool>::Fail(HbError::AuthStorageCorrupt);
    return HbResult<bool>::Ok(roles.Value().data[kRolesReady] == kRolesOperating);
  }

  HbResult<void> ReplaceRoles(const AuthVerifier (*pair)[2]) override
  {
    static_assert(sizeof(AuthVerifier) == kRoleVerifierSize);
    std::uint8_t record[kRolesSize] = {};
    if (pair) {
      CopyMem(record, *pair, sizeof(*pair));
      record[kRolesReady] = kRolesOperating;
    }
    auto result = store_.Write(VaultId::AuthRoles, record, sizeof(record));
    SecureWipe(record, sizeof(record));
    return result;
  }

  HbResult<void> ReadFailCount(AuthRole role, std::uint32_t& count) override
  {
    HbResult<VaultValue> value = store_.Read(FailCountId(role));
    if (!value) {
      return HbResult<void>::Fail(value.Error());
    }
    if (!value.Value().defined) {
      count = 0;
      return HbResult<void>::Ok();
    }
    if (value.Value().size != kFailCountSize) {
      return HbResult<void>::Fail(HbError::AuthStorageCorrupt);
    }
    count = ReadLe32(value.Value().data);
    return HbResult<void>::Ok();
  }

  HbResult<void> WriteFailCount(AuthRole role, std::uint32_t count) override
  {
    std::uint8_t raw[kFailCountSize] = {};
    WriteLe32(raw, count);
    return store_.Write(FailCountId(role), raw, sizeof(raw));
  }

 private:
  ISecureStore& store_;
};

// --- Новая соль от M10 на каждую запись верификатора ------------

class StoreEntropy final : public IAuthEntropy {
 public:
  explicit StoreEntropy(ISecureStore& store) : store_(store) {}

  HbResult<void> Fill(std::uint8_t* data, std::size_t size) override
  {
    return store_.GetRandom(data, size);
  }

 private:
  ISecureStore& store_;
};

} // namespace hb

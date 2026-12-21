// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

namespace {
struct Fixture {
  FakeVault vault;
  FakeManifest manifest;
  FakeJournal journal;
  FakeClock clock;
  FakeIo io;
  FakeEntropy entropy;
  AuthCore core;

  Fixture() : core(vault, manifest, journal, clock, io, entropy)
  {
    std::memset(manifest.release.salt, 0x5A, sizeof(manifest.release.salt));
    std::uint8_t verifier[kAuthVerifierSize] = {};
    Pbkdf2(kReleaseSecret, std::strlen(kReleaseSecret), manifest.release.salt,
           kReleaseSaltSize, kTestIterations, verifier, sizeof(verifier));
    std::memcpy(manifest.release.verifier, verifier, sizeof(verifier));
    core.Initialize();
  }

  AuthStatus Provision()
  {
    return core.Provision(reinterpret_cast<const std::uint8_t*>(kReleaseSecret),
                          std::strlen(kReleaseSecret),
                          reinterpret_cast<const std::uint8_t*>(kUserPassword),
                          std::strlen(kUserPassword),
                          reinterpret_cast<const std::uint8_t*>(kAdminPassword),
                          std::strlen(kAdminPassword));
  }

  AuthStatus Login(AuthRole role, const std::string& password)
  {
    io.inputs.push_back(FakeIo::Input { password, AuthStatus::Success });
    return core.Login(role);
  }
};

} // namespace

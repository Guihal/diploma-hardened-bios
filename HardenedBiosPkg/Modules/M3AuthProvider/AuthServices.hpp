// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "AuthVault.hpp"
#include "AuthPlatform.hpp"
#include "AuthConsoleIo.hpp"
#include <Protocol/HbAuthBoot.h>

namespace hb {

/// C-точка входа BDS-конвейера (реализация в M3AuthProviderDxe.cpp).
extern "C" BOOLEAN EFIAPI HbAuthBootLogin(VOID* service);
extern "C" BOOLEAN EFIAPI HbAuthorizeJournalRecovery(VOID* service);

template <typename GuidType>
GuidType GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  GuidType guid;
  for (std::size_t i = 0; i < sizeof(guid); ++i) {
    reinterpret_cast<std::uint8_t*>(&guid)[i] = bytes[i];
  }
  return guid;
}

// --- Сборка M3 -------------------------------------------------------------

struct M3Context {
  EFI_HANDLE ImageHandle;
  EFI_EVENT SecureStoreEvent;
  EFI_EVENT JournalEvent;
  VOID* SecureStoreRegistration;
  VOID* JournalRegistration;
  bool Started;
};

struct AuthServices {
  M10AuthVault vault;
  StoreEntropy entropy;
  FvManifestSource manifest;
  M7AuthJournal journal;
  TimerAuthClock clock;
  ConsoleCredentialIo console;
  AuthCore core;
  HB_AUTH_BOOT protocol{};

  AuthServices(ISecureStore& store, IJournal& log)
    : vault(store), entropy(store), journal(log), core(vault, manifest, journal, clock, console, entropy)
  {
    protocol.Signature = HB_AUTH_BOOT_SIGNATURE;
    protocol.Service = static_cast<VOID*>(this);
    protocol.BootLogin = HbAuthBootLogin;
    protocol.AuthorizeJournalRecovery = HbAuthorizeJournalRecovery;
  }
};


} // namespace hb

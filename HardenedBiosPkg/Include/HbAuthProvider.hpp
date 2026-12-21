/** @file
  Контракт M3 AuthProvider: предзагрузочная аутентификация, роли,
  провижининг и сервисные операции по секрету выпуска.

  Границы:
  - M3 владеет правилом длины пароля (15…64), проверкой секрета выпуска,
    сеансом администратора и событиями аутентификации;
  - M4 (HbLockoutCore) владеет автоматом задержек и блокировки;
  - M10 SecureStore владеет NV-хранилищем TPM: верификаторами ролей и
    счётчиками неудач; прямых обращений к TPM у M3 нет;
  - M7 Journal владеет записью и измерением событий;
  - M8 Crypto владеет PBKDF2/HMAC и сравнением за постоянное время.

  Ядро AuthCore не зависит от EDK II и компилируется в прошивку и host-тесты.
  Верификатор роли хранится как salt[16] || verifier[32]; полностью нулевая
  запись означает «роль не задана» (M10 не умеет удалять индекс).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include "HbAuthDependencies.hpp"

namespace hb {

/// Интерфейс главы 2: точка расширения для токена/смарт-карты.
class IHardenedAuthProvider {
 public:
  virtual ~IHardenedAuthProvider() = default;
  virtual AuthStatus Initialize() noexcept = 0;
  virtual AuthStatus ReadCredential(AuthRole role, std::uint8_t* out, std::size_t max,
                                    std::size_t& outLength) noexcept = 0;
  virtual AuthStatus Verify(AuthRole role, const std::uint8_t* credential,
                            std::size_t length) noexcept = 0;
};

/// Полный контракт M3 для BDS-конвейера (U12) и диагностической консоли.
class IAuthService : public IHardenedAuthProvider {
 public:
  virtual AuthStatus Login(AuthRole role) noexcept = 0;
  virtual AuthStatus Provision(const std::uint8_t* releaseSecret, std::size_t releaseLength,
                               const std::uint8_t* userPassword, std::size_t userLength,
                               const std::uint8_t* adminPassword, std::size_t adminLength) noexcept = 0;
  virtual AuthStatus ProvisionInteractive() noexcept = 0;
  virtual AuthStatus ResetByReleaseSecret(const std::uint8_t* releaseSecret,
                                          std::size_t releaseLength) noexcept = 0;
  virtual AuthStatus ResetInteractive() noexcept = 0;
  virtual AuthStatus ChangePassword(AuthRole target, const std::uint8_t* newPassword,
                                    std::size_t length) noexcept = 0;
  virtual AuthStatus ChangePasswordInteractive(AuthRole target) noexcept = 0;
  virtual AuthStatus UnlockUser() noexcept = 0;
  virtual AuthStatus EndSession() noexcept = 0;
  virtual bool HasAdminSession() const noexcept = 0;
};

/// Реализация объединённого контракта. Один исходник на прошивку и host-тесты.
class AuthCore final : public IAuthService {
 public:
  AuthCore(IAuthVault& vault, IAuthManifestSource& manifest, IAuthJournal& journal,
           IAuthClock& clock, IAuthCredentialIo& io, IAuthEntropy& entropy)
      : vault_(vault), manifest_(manifest), journal_(journal), clock_(clock), io_(io),
        entropy_(entropy)
  {
  }

  AuthStatus Initialize() noexcept override;
  AuthStatus ReadCredential(AuthRole role, std::uint8_t* out, std::size_t max,
                            std::size_t& outLength) noexcept override;
  AuthStatus Verify(AuthRole role, const std::uint8_t* credential,
                    std::size_t length) noexcept override;

  AuthStatus Login(AuthRole role) noexcept override;
  AuthStatus Provision(const std::uint8_t* releaseSecret, std::size_t releaseLength,
                       const std::uint8_t* userPassword, std::size_t userLength,
                       const std::uint8_t* adminPassword, std::size_t adminLength) noexcept override;
  AuthStatus ProvisionInteractive() noexcept override;
  AuthStatus ResetByReleaseSecret(const std::uint8_t* releaseSecret,
                                  std::size_t releaseLength) noexcept override;
  AuthStatus ResetInteractive() noexcept override;
  AuthStatus ChangePassword(AuthRole target, const std::uint8_t* newPassword,
                            std::size_t length) noexcept override;
  AuthStatus ChangePasswordInteractive(AuthRole target) noexcept override;
  AuthStatus UnlockUser() noexcept override;
  AuthStatus EndSession() noexcept override;
  bool HasAdminSession() const noexcept override { return adminSession_; }

 private:
  AuthStatus BeforeInput(AuthRole role, std::uint32_t& failures);
  AuthStatus VerifyPrepared(AuthRole role, const std::uint8_t* credential,
                            std::size_t length, std::uint32_t failures);
  HbResult<PolicyConstants> LoadPolicy();
  HbResult<void> ReadVerifier(AuthRole role, bool& defined,
                              std::uint8_t (&salt)[kAuthSaltSize],
                              std::uint8_t (&verifier)[kAuthVerifierSize]);
  HbResult<void> DeriveVerifier(const std::uint8_t* password, std::size_t length,
                                const std::uint8_t (&salt)[kAuthSaltSize],
                                std::uint8_t (&verifier)[kAuthVerifierSize],
                                std::uint32_t iterations);
  HbResult<void> CheckReleaseSecret(const std::uint8_t* secret, std::size_t length,
                                    const PolicyConstants& policy);
  AuthStatus WaitDelay(std::uint32_t seconds);
  HbResult<void> RecordEvent(HbEventCode code, AuthRole role, bool adminRights,
                             std::uint8_t result);

  IAuthVault& vault_;
  IAuthManifestSource& manifest_;
  IAuthJournal& journal_;
  IAuthClock& clock_;
  IAuthCredentialIo& io_;
  IAuthEntropy& entropy_;
  bool adminSession_ = false;
};

/// Протокол DXE: M3 отдаёт сервис BDS-конвейеру.
inline constexpr std::uint64_t kAuthProtocolSignature = 0x484241555448ULL; // "HBAUTH"

struct AuthProviderProtocol {
  std::uint64_t Signature;
  IAuthService* Service;
};

/// GUID протокола (каноническая раскладка EFI_GUID).
inline constexpr std::uint8_t kAuthProtocolGuidBytes[16] = {
  0x62, 0x3d, 0x8f, 0x14, 0x77, 0xa5, 0x4c, 0x0e,
  0x9b, 0x63, 0x51, 0xd8, 0x2e, 0x40, 0xab, 0x96,
};

} // namespace hb

/** @file
  Контракт M10 SecureStore: единственный владелец энергонезависимого хранилища
  TPM и авторизации его иерархий.

  Заголовок не зависит от EDK II и компилируется и в прошивку, и в host-тесты.
  Запись хранилища имеет однозначный формат:

    заголовок (20 байт): magic u32, version u16, id u16, generation u32,
                         payloadSize u32, headerCrc u32
    payload             (VaultPayloadSize(id) байт)
    trailer  (4 байта):  crc32(заголовок || payload)

  Числа little-endian. Одна запись фиксируется одной командой NV_Write
  (атрибут WRITEALL): принимается либо старое, либо новое поколение целиком.
  При неопределённом результате NV_Write модуль перечитывает индекс и
  различает состояния; до разрешения неопределённости запись запрещена.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include "HbVaultFormat.hpp"

namespace hb {
/// Прочитанное значение хранилища.
struct VaultValue {
  bool defined = false;
  std::uint32_t generation = 0;
  std::size_t size = 0;
  std::uint8_t data[kMaxVaultPayload] = {};
};

/// Исход одной команды NV_Write.
enum class NvWriteOutcome {
  Committed,    // запись принята
  NotCommitted, // запись заведомо не принята
  Unknown,      // результат неизвестен (обрыв питания/сбой связи): перечитать
};

/// Нижний слой TPM для SecureStore. Реализация в прошивке использует
/// Tpm2CommandLib/Tpm2DeviceLib; host-тесты подставляют модель с отказами.
class ITpmBackend {
 public:
  virtual ~ITpmBackend() = default;

  /// TPM присутствует и отвечает.
  virtual HbResult<void> CheckAvailable() = 0;
  /// Маска активных банков PCR (TPM_ALG_* bitmask).
  virtual HbResult<std::uint32_t> ActivePcrBanks() = 0;

  virtual HbResult<bool> NvDefined(std::uint32_t nvIndex) = 0;
  virtual HbResult<void> NvDefine(std::uint32_t nvIndex, std::size_t size) = 0;
  virtual HbResult<std::size_t> NvRead(std::uint32_t nvIndex, std::uint8_t* data, std::size_t size) = 0;
  virtual HbResult<NvWriteOutcome> NvWrite(std::uint32_t nvIndex, const std::uint8_t* data,
                                          std::size_t size) = 0;

  /// Случайные байты: единственный источник энтропии изделия (TPM2_GetRandom).
  virtual HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) = 0;

  virtual HbResult<void> ChangePlatformAuth(const std::uint8_t* auth, std::size_t size) = 0;
  /// Смена lockoutAuth: current авторизует команду, next становится новым секретом.
  virtual HbResult<void> ChangeLockoutAuth(const std::uint8_t* current, std::size_t currentSize,
                                           const std::uint8_t* next, std::size_t nextSize) = 0;
  virtual HbResult<void> SetLockoutPolicy(std::uint32_t maxTries, std::uint32_t recoveryTime,
                                          std::uint32_t lockoutRecovery) = 0;
};

/// Пользователь хранилища: модули изделия не вызывают NV-команды напрямую.
class ISecureStore {
 public:
  virtual ~ISecureStore() = default;
  virtual HbResult<void> Define(VaultId id) = 0;
  /// LockoutKey зарезервирован для M10 и недоступен клиентам Read и Write.
  virtual HbResult<VaultValue> Read(VaultId id) = 0;
  virtual HbResult<void> Write(VaultId id, const void* data, std::size_t size) = 0;
  /// Отдельный запрос к TPM для каждой соли, без выдачи ключей хранилища.
  virtual HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) = 0;
  virtual HbResult<void> Lock() = 0;
};

/// Протокол DXE, которым M10 отдаёт хранилище остальным модулям.
/// EFI_GUID имеет ту же раскладку байт, что и kSecureStoreProtocolGuid.
inline constexpr std::uint64_t kSecureStoreProtocolSignature = 0x48425353544F5245ULL; // "HBSSTORE"

struct SecureStoreProtocol {
  std::uint64_t Signature;
  ISecureStore* Store;
};

struct GuidBytes {
  std::uint8_t bytes[16];
};

/// GUID протокола хранилища (каноническая раскладка EFI_GUID).
inline constexpr GuidBytes kSecureStoreProtocolGuid = {{
  0x14, 0x7c, 0x9a, 0x3d, 0x28, 0x6b, 0x50, 0x4e,
  0x9f, 0x81, 0xc2, 0xa4, 0xd7, 0xe6, 0x03, 0x5b,
}};

// --- Реализация ------------------------------------------------------------
class SecureStore final : public ISecureStore {
 public:
  explicit SecureStore(ITpmBackend& tpm) : tpm_(tpm) {}

  /// Проверяет TPM и единственный банк SHA-256, при первичной настройке
  /// защищает lockoutAuth, сверяет все существующие записи.
  HbResult<void> Initialize();

  /// До публикации протокола перенести данные выпуска с раздельными индексами.
  HbResult<void> PrepareRoles();

  /// Создаёт NV-индекс идентификатора, если его нет. Идемпотентно.
  HbResult<void> Define(VaultId id) override;

  HbResult<VaultValue> Read(VaultId id) override;
  HbResult<void> Write(VaultId id, const void* data, std::size_t size) override;

  HbResult<void> GetRandom(std::uint8_t* data, std::size_t size) override;

  /// Первичная защита platformAuth случайным секретом (TPM2_GetRandom) и
  /// закрытие хранилища до сброса. После успеха операции с хранилищем
  /// запрещены. Ошибка запрещает запуск.
  HbResult<void> Lock() override;

  bool IsLocked() const { return locked_; }
  bool IsWriteBlocked() const { return writeBlocked_; }

  /// Размер одной NV-команды записи для проверки предела TPM.
  static constexpr std::size_t MaxRecordSize()
  {
    return kVaultHeaderSize + kMaxVaultPayload + kVaultTrailerSize;
  }

 private:
  HbResult<VaultValue> ReadRaw(VaultId id) const;
  HbResult<void> WriteRaw(VaultId id, const void* data, std::size_t size);
  HbResult<void> ProtectLockoutOnce();

  ITpmBackend& tpm_;
  bool rolesPrepared_ = false;
  bool initialized_ = false;
  bool locked_ = false;
  bool writeBlocked_ = false;
};

} // namespace hb

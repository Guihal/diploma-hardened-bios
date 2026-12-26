// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "VarStore.hpp"
#include <HbEventCatalog.hpp>
#include <HbManifestFields.hpp>
#include <array>
#include <string_view>

namespace reader {
using namespace hb;
using enum JournalFieldTag;
using enum HbEventCode;

struct EventFields {
  std::array<Bytes, unsigned(Method) + 1> values{};

  Bytes &operator[](JournalFieldTag tag) { return values[unsigned(tag)]; }

  unsigned byte(JournalFieldTag tag) {
    require((*this)[tag].size() == 1, "Отсутствует обязательный признак события");
    return (*this)[tag].front();
  }

  std::string_view text(JournalFieldTag tag) {
    auto field = (*this)[tag];
    if (field.empty()) return {};
    return {reinterpret_cast<const char *>(field.data()), field.size()};
  }

  void check(const DecodedJournalSlot &slot, const EventInfo &info) {
    const auto code = info.code;
    const auto item = uint8_t(slot.code);
    if (code == JournalRecovered) {
      // M7 подтверждает восстановление служебной записью без полей сравнения.
      require(slot.subject == JournalSubject::Service && !slot.payloadSize, "Неверная запись восстановления");
      return;
    }
    if (info.table == GostEventTable::IntegrityControl ||
        code == HardwareDeviceChanged || code == HardwareDiskChanged) {
      require(byte(ObjectType) == item && byte(Reaction) == 1 && !text(ResourceName).empty(),
              "Неверные поля контроля");
      if (text(Method) == "compare") {
        // Отказ при проверке структуры или состава, когда сравнивать хеши ещё нельзя.
        require((code == HardwareDeviceChanged || code == HardwareDiskChanged ||
                 code == IntegrityNvramMismatch || code == IntegrityEspMismatch ||
                 code == IntegrityGptMismatch || code == IntegrityDxeMismatch) &&
                    (*this)[Algorithm].empty(), "Неверный метод сравнения");
      } else {
        require(info.table == GostEventTable::IntegrityControl &&
                    (text(Method) == "hash" || implicitHash(slot)) &&
                    !(*this)[Algorithm].empty(), "Неполная запись сравнения дайджестов");
      }
      return;
    }
    const auto result = byte(Result);
    if (info.table == GostEventTable::Authentication) {
      const bool release = code == AuthReleaseSecretSuccess || code == AuthReleaseSecretFailure;
      const bool admin = slot.subject == JournalSubject::Administrator;
      const bool failed = code == AuthLoginFailure || code == AuthUserBlocked || code == AuthReleaseSecretFailure;
      const bool rejected = code == AuthUserPasswordRejected || code == AuthAdminPasswordRejected;
      const bool password = rejected || code == AuthUserPasswordChanged || code == AuthAdminPasswordChanged;
      const bool adminOnly = password || code == AuthPasswordChanged || code == AuthUserUnblocked ||
                             code == AuthAdminSessionEnded;
      const bool user = slot.subject == JournalSubject::User;
      require(release ? slot.subject == JournalSubject::ReleaseSecret :
              adminOnly ? admin : code == AuthUserBlocked ? user : admin || user, "Неверная роль");
      require((code == AuthPasswordChanged || result == (failed || rejected)) &&
                  byte(AdminRights) == ((admin || release) && !failed && code != AuthLoginStarted),
              "Результат или права не соответствуют событию");
    } else if (info.table == GostEventTable::TrustedBoot) {
      const auto bus = byte(MediaType);
      const auto size = (*this)[MediaId].size();
      require(bus >= unsigned(DiskBusKind::Ata) && bus <= unsigned(DiskBusKind::Virtio) &&
                  (size == 16 || size == 20), "Неверный тип или идентификатор носителя");
      const auto stage = byte(Stage);
      require(stage >= 1 && stage <= 5, "Неверный этап загрузки");
      if (code >= BootStageSecOk && code <= BootSetupModeRollback) {
        const auto expected = code <= BootStageBdsOk ? item : code <= BootImageStartFailed ? 5 : 3;
        require(stage == unsigned(expected) &&
                    result == (code == BootUkiDenied || code == BootImageStartFailed || code == BootSetupModeRollback),
                "Этап или результат не соответствует событию");
      }
    } else {
      auto product = text(ProductNameVersion);
      require((code != SecurityJournalEpochStarted || !text(ResourceName).empty()) &&
                  !text(Component).empty() && product.find(' ') != product.npos &&
                  product.front() != ' ' && product.back() != ' ' && byte(ActionType) == item,
              "Неверные поля управления безопасностью");
    }
  }

  // HbJournalDxe::Mismatch опускает «hash», если две SHA-512 и имя занимают весь слот.
  bool implicitHash(const DecodedJournalSlot &slot) {
    constexpr auto overhead = 3 * 3 + 2 * (2 + 64) + 2; // Три признака, два хеша, TLV имени.
    return (*this)[Method].empty() && byte(Algorithm) == unsigned(HashAlgorithm::Sha512) &&
           slot.payloadSize == overhead + text(ResourceName).size() &&
           slot.payloadSize + 6u > kJournalPayloadMax;
  }
};
} // namespace reader

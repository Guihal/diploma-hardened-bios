/** @file
  M11 KeyEnrollDxe: зачисление ключей Secure Boot из манифеста выпуска.

  Единственный владелец зачисления PK/KEK/db/dbt/dbx (docs/architecture.md
  #modules, #secureboot, D23). Источник ключей — только манифест выпуска:
  SecureBootDefaultKeysDxe исключён из сборки, а *Default-переменные никто не
  создаёт. Значение каждой переменной обязано быть байт-в-байт равно KeyBlob
  манифеста, потому что M2 сравнивает NVRAM с манифестом ровным сравнением
  (NvramPolicy.cpp KeyEquals).

  Путь записи: EnrollFromInput (SecureBootVariableLib) оборачивает ровно
  переданные байты в time-based payload EFI_VARIABLE_AUTHENTICATION_2 и
  вызывает gRT->SetVariable; драйвер переменных сохраняет payload дословно.
  Поэтому после записи переменная равна манифестному ESL. Цепочка
  *Default-переменных (SecureBootVariableProvisionLib EnrollFromDefault)
  берёт сертификаты из FFS-секций и пересобирает EFI_SIGNATURE_LIST
  (SecureBootCreateDataFromInput), байтовую идентичность с манифестом она не
  гарантирует.

  Фаза зачисления хранится в M10 (VaultId::KeyEnrollPhase): до первой записи
  ключа пишется 1 («начато»), после проверки M2 на новом старте — 2 («завершено»). Решение
  принимает ядро M11KeyEnrollCore (host-тесты), здесь только ввод-вывод.

  Отказ = останов: POST-код 0x8C, HB-SB-01 на debugcon, бесконечный цикл.
  Для нарушения политики (SetupMode после завершённого зачисления) перед
  остановом M7 записывает событие и измеряет его в PCR 6 и TCG Event Log.
  Ошибка регистрации терминальна по HB-TPM-04.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/ImageAuthentication.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <UefiSecureBoot.h>
#include <Library/SecureBootVariableLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}

#include <cstddef>
#include <cstdint>

#include <HbErrors.hpp>
#include <HbEventCatalog.hpp>
#include <HbJournalCore.hpp>
#include <HbJournalFormat.hpp>
#include <HbManifest.hpp>
#include <HbSecureStore.hpp>
#include <HbTcg.hpp>
#include <HbVaultFormat.hpp>

#include "../../Library/HbSecManifestCheck/PlatformManifest.hpp"
#include "M11KeyEnrollCore.hpp"
#include "EnrollmentDxe.hpp"

namespace hb::m11 {
namespace {

/// POST-код M11: 0x80 SEC, 0x81..0x84 TPM, 0x85 M2, 0x86 журнал, 0x87 BDS-guard,
/// 0x88/0x89 M5, 0x8A M6, 0x8B M9.
constexpr UINT8 kPostKeyEnroll = 0x8C;

/// Диагностическая инъекция сбоя записи KEK (T-SB-8). В рабочем выпуске
/// HbTcgFaultActive всегда FALSE; имя читается только в тестовых сборках.
constexpr char kFaultKekWrite[] = "sb-kek-write";

/// Буферы фактических значений переменных: живут, пока жив EnrollInput.
struct KeyBuffers {
  std::uint8_t data[kSecureBootKeyCount][kMaxKeyBlob];
};

EFI_GUID GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  EFI_GUID guid;
  static_assert(sizeof(guid) == sizeof(bytes), "EFI_GUID и Guid: 16 байт");
  CopyMem(&guid, bytes, sizeof(guid));
  return guid;
}

EFI_STATUS PublishResult(HbError error, const char* reason)
{
  static EnrollmentResult result {};
  result = {error, reason};
  EFI_GUID guid = kEnrollmentResultGuid;
  EFI_HANDLE handle = nullptr;
  if (EFI_ERROR(gBS->InstallProtocolInterface(&handle, &guid, EFI_NATIVE_INTERFACE, &result))) {
    HbTcgHalt(kPostKeyEnroll, HbErrorCode(HbError::SecureBootEnrollConflict), "publish-m11");
  }
  return EFI_SUCCESS;
}

EFI_STATUS Halt(HbError error, const char* reason, HbEventCode code = HbEventCode::SecurityKeyEnrollFailed)
{
  // T-SB-6 requires an immediate stop. Other failures reach only the BDS diagnostic gate.
  if (code != HbEventCode::BootSetupModeRollback) {
    return PublishResult(error, reason);
  }
  AppendJournalEvent(code, "M11");
  HbTcgHalt(kPostKeyEnroll, HbErrorCode(error), reason);
  CpuDeadLoop();
  UNREACHABLE();
}

/// Одна автоматическая перезагрузка без запуска ОС. Depex держит
/// gEfiResetArchProtocolGuid: gRT->ResetSystem уже рабочий.
void ResetPlatform()
{
  DEBUG((DEBUG_INFO, "M11: keys written, reset for M2 verification\n"));
  gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, nullptr);
  CpuDeadLoop();
}

// --- M10: фаза и верификаторы ролей -----------------------------------------

bool FindStore(ISecureStore*& store)
{
  const EFI_GUID guid = GuidFromBytes(kSecureStoreProtocolGuid.bytes);
  SecureStoreProtocol* protocol = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(const_cast<EFI_GUID*>(&guid), nullptr,
                                   reinterpret_cast<VOID**>(&protocol))) ||
      protocol == nullptr || protocol->Signature != kSecureStoreProtocolSignature ||
      protocol->Store == nullptr) {
    return false;
  }
  store = protocol->Store;
  return true;
}

bool ReadPhase(ISecureStore& store, Phase& phase)
{
  HbResult<VaultValue> value = store.Read(VaultId::KeyEnrollPhase);
  if (!value) {
    return false;
  }
  phase = PhaseFromVault(value.Value().defined, value.Value().data, value.Value().size);
  return true;
}

bool RoleDefined(ISecureStore& store, VaultId id, bool& defined)
{
  HbResult<VaultValue> value = store.Read(id);
  if (!value) {
    return false;
  }
  defined = false;
  if (!value.Value().defined) {
    return true;
  }
  if (value.Value().size != kRoleVerifierSize) {
    return false;
  }
  for (std::size_t i = 0; i < value.Value().size; ++i) {
    if (value.Value().data[i] != 0) {
      defined = true;
      break;
    }
  }
  return true;
}

bool WritePhase(ISecureStore& store, std::uint32_t value)
{
  std::uint8_t bytes[kKeyEnrollPhaseSize] = {};
  EncodePhase(value, bytes);
  return static_cast<bool>(store.Write(VaultId::KeyEnrollPhase, bytes, sizeof(bytes)));
}

// --- Переменные UEFI -------------------------------------------------------

FlagState ReadFlag(const CHAR16* name, EFI_GUID& guid)
{
  UINT8 value = 0;
  UINTN size = sizeof(value);
  const EFI_STATUS status =
      gRT->GetVariable(const_cast<CHAR16*>(name), &guid, nullptr, &size, &value);
  if (status == EFI_NOT_FOUND) {
    return FlagState::Absent;
  }
  if (EFI_ERROR(status) || size != sizeof(value) || value > 1) {
    return FlagState::Invalid;
  }
  return value == 0 ? FlagState::Zero : FlagState::One;
}

void KeyIdentity(SecureBootKey key, const CHAR16*& name, EFI_GUID& guid)
{
  switch (key) {
    case SecureBootKey::Pk:
      name = (const CHAR16*)L"PK";
      guid = gEfiGlobalVariableGuid;
      break;
    case SecureBootKey::Kek:
      name = (const CHAR16*)L"KEK";
      guid = gEfiGlobalVariableGuid;
      break;
    case SecureBootKey::Db:
      name = (const CHAR16*)L"db";
      guid = gEfiImageSecurityDatabaseGuid;
      break;
    case SecureBootKey::Dbt:
      name = (const CHAR16*)L"dbt";
      guid = gEfiImageSecurityDatabaseGuid;
      break;
    case SecureBootKey::Dbx:
      name = (const CHAR16*)L"dbx";
      guid = gEfiImageSecurityDatabaseGuid;
      break;
  }
}

/// Прочитать переменную ключа. Отсутствие допустимо (пустое значение);
/// слишком большое значение отдаётся как конфликт по размеру.
bool ReadKey(SecureBootKey key, std::uint8_t* buffer, std::size_t capacity, KeyView& view)
{
  const CHAR16* name = nullptr;
  EFI_GUID guid = {};
  KeyIdentity(key, name, guid);
  UINTN size = 0;
  EFI_STATUS status = gRT->GetVariable(const_cast<CHAR16*>(name), &guid, nullptr, &size, nullptr);
  if (status == EFI_NOT_FOUND) {
    view = {};
    return true;
  }
  if (EFI_ERROR(status) && status != EFI_BUFFER_TOO_SMALL) {
    return false;
  }
  if (size > capacity) {
    view = {nullptr, size};
    return true;
  }
  if (size == 0) {
    view = {};
    return true;
  }
  status = gRT->GetVariable(const_cast<CHAR16*>(name), &guid, nullptr, &size, buffer);
  if (EFI_ERROR(status)) {
    return false;
  }
  view = {buffer, size};
  return true;
}

bool ReadAllKeys(KeyBuffers& buffers, KeyView (&views)[kSecureBootKeyCount])
{
  for (std::size_t i = 0; i < kSecureBootKeyCount; ++i) {
    if (!ReadKey(static_cast<SecureBootKey>(i), buffers.data[i], kMaxKeyBlob, views[i])) {
      return false;
    }
  }
  return true;
}

bool WriteKey(SecureBootKey key, const KeyBlob& blob)
{
  if (blob.size == 0 || blob.size > kMaxKeyBlob) {
    return false;
  }
  if (key == SecureBootKey::Kek && HbTcgFaultActive(kFaultKekWrite)) {
    DEBUG((DEBUG_ERROR, "M11: диагностическая инъекция сбоя записи KEK\n"));
    return false;
  }
  const CHAR16* name = nullptr;
  EFI_GUID guid = {};
  KeyIdentity(key, name, guid);
  return !EFI_ERROR(EnrollFromInput(const_cast<CHAR16*>(name), &guid, blob.size,
                                   const_cast<std::uint8_t*>(blob.data)));
}

KeyBlob ExpectedKey(const SecureBootKeys& keys, SecureBootKey key)
{
  switch (key) {
    case SecureBootKey::Pk: return keys.pk;
    case SecureBootKey::Kek: return keys.kek;
    case SecureBootKey::Db: return keys.db;
    case SecureBootKey::Dbt: return keys.dbt;
    case SecureBootKey::Dbx: return keys.dbx;
  }
  return KeyBlob {};
}

/// Записать ключ и подтвердить запись перечитыванием: SetVariable вернул
/// успех, но значение обязано совпасть с эталоном байт-в-байт.
bool WriteAndVerifyKey(SecureBootKey key, const SecureBootKeys& expected, KeyBuffers& buffers)
{
  const KeyBlob blob = ExpectedKey(expected, key);
  if (!WriteKey(key, blob)) {
    return false;
  }
  KeyView actual;
  if (!ReadKey(key, buffers.data[static_cast<std::size_t>(key)], kMaxKeyBlob, actual)) {
    return false;
  }
  return KeyStateOf(blob, actual) == KeyState::Match;
}

// --- Исполнение плана ------------------------------------------------------

bool ExecuteWrites(const EnrollPlan& plan, const SecureBootKeys& expected, KeyBuffers& buffers)
{
  for (std::size_t i = 0; i < plan.writeCount; ++i) {
    const SecureBootKey key = plan.writeOrder[i];
    if (!WriteAndVerifyKey(key, expected, buffers)) {
      DEBUG((DEBUG_ERROR, "M11: запись/проверка ключа %u не удалась\n",
             static_cast<UINT32>(key)));
      return false;
    }
  }
  return true;
}

EFI_STATUS ExecutePlan(const EnrollPlan& plan, ISecureStore& store, const SecureBootKeys& expected,
                 KeyBuffers& buffers)
{
  if (plan.action == Action::Halt) {
    return Halt(plan.haltError, plan.haltEvent == HbEventCode::BootSetupModeRollback ?
         "sb-violation" : "decide", plan.haltEvent);
  }
  if (plan.markStarted) {
    AppendJournalEvent(HbEventCode::SecurityKeyEnrollStarted, "M11");
    if (!WritePhase(store, kPhaseStartedValue)) {
      return Halt(HbError::SecureBootEnrollConflict, "phase-start");
    }
  }
  if (!ExecuteWrites(plan, expected, buffers)) {
    return Halt(HbError::SecureBootEnrollConflict, "key-write");
  }
  if (plan.reset) {
    ResetPlatform();
  }
  return PublishResult(HbError::None, nullptr);
}

/// Собрать вход решения из платформы. Ошибка чтения хранилища не маскируется:
/// она переносится во вход, и ядро исключает зачисление.
void ReadInput(ISecureStore& store, EnrollInput& input)
{
  input.setupMode = ReadFlag((const CHAR16*)L"SetupMode", gEfiGlobalVariableGuid);
  if (!ReadPhase(store, input.phase)) {
    input.tpmReadable = false;
    return;
  }
  if (input.phase == Phase::Completed && input.setupMode != FlagState::Zero) {
    return;
  }
  if (!RoleDefined(store, VaultId::UserVerifier, input.userRoleDefined) ||
      !RoleDefined(store, VaultId::AdminVerifier, input.adminRoleDefined)) {
    input.tpmReadable = false;
  }
  input.customMode = ReadFlag((const CHAR16*)EFI_CUSTOM_MODE_NAME, gEfiCustomModeEnableGuid);
}

void FillExpected(const ManifestReader& manifest, SecureBootKeys& keys)
{
  keys.pk = manifest.Key(SecureBootKey::Pk);
  keys.kek = manifest.Key(SecureBootKey::Kek);
  keys.db = manifest.Key(SecureBootKey::Db);
  keys.dbt = manifest.Key(SecureBootKey::Dbt);
  keys.dbx = manifest.Key(SecureBootKey::Dbx);
}

} // namespace
} // namespace hb::m11

/**
  Вход DXE-драйвера: зачислить ключи Secure Boot из манифеста выпуска.

  @param[in] ImageHandle  Хэндл образа.
  @param[in] SystemTable  Системная таблица.

  @retval EFI_SUCCESS  Зачисление не требуется или выполнено (после сброса
                      возврата нет).
**/
extern "C" EFI_STATUS EFIAPI M11KeyEnrollEntry(EFI_HANDLE ImageHandle,
                                               EFI_SYSTEM_TABLE* SystemTable)
{
  (void)ImageHandle;
  (void)SystemTable;
  using namespace hb;
  using namespace hb::m11;

  ManifestReader manifest;
  if (!hb::OpenPlatformManifest(manifest)) {
    return Halt(HbError::SecureBootEnrollConflict, "manifest");
  }
  ISecureStore* store = nullptr;
  if (!FindStore(store)) {
    return Halt(HbError::SecureBootEnrollConflict, "store");
  }

  EnrollInput input;
  ReadInput(*store, input);
  FillExpected(manifest, input.expected);

  KeyBuffers buffers {};
  if (input.phase != Phase::Completed && !ReadAllKeys(buffers, input.actual)) {
    return Halt(HbError::SecureBootEnrollConflict, "key-read");
  }
  const EnrollPlan plan = DecideEnroll(input);
  return ExecutePlan(plan, *store, input.expected, buffers);
}

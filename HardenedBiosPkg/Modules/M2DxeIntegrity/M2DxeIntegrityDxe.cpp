/** @file
  M2 DxeIntegrityDxe: DXE-адаптер проверки целостности DXE FV и политики NVRAM.

  Ядро проверки (DxeFvCheck.cpp, NvramPolicy.cpp) не зависит от EDK II и общее
  с host-тестами. Адаптер читает распакованный DXE FV из памяти по
  PcdOvmfDxeMemFvBase, манифест выпуска из SEC FV, переменные Secure Boot через
  GetVariable и фазу зачисления через протокол M10 SecureStore.

  Точка вызова: PlatformBootManagerAfterConsole через протокол HB_BDS_GUARD
  (первая проверка до аутентификации). Событие ReadyToBoot остаётся страховкой:
  повторный вызов перечитывает фазу и не дублирует завершение, а первый
  отказ останавливает загрузку.

  Отказ = останов: POST-код, HB-код на debugcon, бесконечный цикл.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Guid/GlobalVariable.h>
#include <Guid/AuthenticatedVariableFormat.h>
#include <Guid/ImageAuthentication.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PcdLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Tcg2Protocol.h>
#include <Protocol/HbBdsGuard.h>
#include <Protocol/HbAuthBoot.h>
}

#include "DxeIntegrityCore.hpp"

#include "../../Library/HbSecManifestCheck/HbSecCheckCore.hpp"
#include <HbCrypto.hpp>
#include <HbJournalDxe.hpp>
#include <HbJournalManagement.hpp>
#include <HbErrors.hpp>
#include <HbSecureStore.hpp>
#include <HbTcg.hpp>
#include <HbVaultFormat.hpp>
#include "../M11KeyEnrollDxe/EnrollmentDxe.hpp"

namespace {

// POST-код M2: 0x80 занят SEC, 0x81..0x84 и 0x86 отданы TPM и журналу.
constexpr UINT8 kPostDxeIntegrity = 0x85;

constexpr std::size_t kMaxKeyVariable = hb::kMaxKeyBlob;

struct KeyBuffer {
  std::uint8_t data[kMaxKeyVariable];
};

[[noreturn]] void Halt(hb::HbError error)
{
  HbTcgHalt(kPostDxeIntegrity, hb::HbErrorCode(error), "dxe-integrity");
  for (;;) {
    CpuDeadLoop();
  }
}

EFI_GUID GuidFromBytes(const std::uint8_t (&bytes)[16])
{
  EFI_GUID guid;
  CopyMem(&guid, bytes, sizeof(guid));
  return guid;
}

// --- Переменные политики ---------------------------------------------------

hb::FlagState FlagFromValue(UINT8 value)
{
  return value == 0 ? hb::FlagState::Zero : hb::FlagState::One;
}

hb::FlagState ReadFlag(const CHAR16* name, EFI_GUID& guid)
{
  UINT8 value = 0;
  UINTN size = sizeof(value);
  const EFI_STATUS status =
      gRT->GetVariable(const_cast<CHAR16*>(name), &guid, nullptr, &size, &value);
  if (status == EFI_NOT_FOUND) {
    return hb::FlagState::Absent;
  }
  if (EFI_ERROR(status) || size != sizeof(value) || value > 1) {
    return hb::FlagState::Invalid;
  }
  return FlagFromValue(value);
}

// Читает ESL-значение переменной. Отсутствие переменной допустимо (пустое
// значение); слишком большое значение не читается, но сравнится по размеру.
bool ReadKey(const CHAR16* name, const EFI_GUID& guid, KeyBuffer& buffer, hb::KeyValueView& view)
{
  UINTN size = 0;
  EFI_STATUS status = gRT->GetVariable(const_cast<CHAR16*>(name), const_cast<EFI_GUID*>(&guid),
                                      nullptr, &size, nullptr);
  if (status == EFI_NOT_FOUND) {
    view = {};
    return true;
  }
  if (EFI_ERROR(status) && status != EFI_BUFFER_TOO_SMALL) {
    return false;
  }
  if (size > sizeof(buffer.data)) {
    view = {nullptr, size};
    return true;
  }
  if (size == 0) {
    view = {};
    return true;
  }
  status = gRT->GetVariable(const_cast<CHAR16*>(name), const_cast<EFI_GUID*>(&guid),
                            nullptr, &size, buffer.data);
  if (EFI_ERROR(status)) {
    return false;
  }
  view = {buffer.data, size};
  return true;
}

// --- M10: фаза зачисления и верификаторы ролей ------------------------------

bool ReadRoleVerifier(hb::ISecureStore& store, hb::VaultId id, bool& defined)
{
  hb::HbResult<hb::VaultValue> value = store.Read(id);
  if (!value) {
    return false;
  }
  defined = false;
  if (!value.Value().defined) {
    return true;
  }
  if (value.Value().size != hb::kRoleVerifierSize) {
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

bool ReadPlatformState(hb::ISecureStore*& owner, hb::KeyEnrollPhase& phase, bool& roleVerifiersDefined)
{
  const EFI_GUID guid = GuidFromBytes(hb::kSecureStoreProtocolGuid.bytes);
  hb::SecureStoreProtocol* protocol = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(const_cast<EFI_GUID*>(&guid), nullptr,
                                   reinterpret_cast<VOID**>(&protocol))) ||
      protocol == nullptr || protocol->Signature != hb::kSecureStoreProtocolSignature ||
      protocol->Store == nullptr) {
    return false;
  }
  hb::ISecureStore& store = *protocol->Store;
  hb::HbResult<hb::VaultValue> value = store.Read(hb::VaultId::KeyEnrollPhase);
  if (!value) {
    return false;
  }
  owner = &store;
  phase = hb::m11::PhaseFromVault(value.Value().defined, value.Value().data, value.Value().size);
  bool user = false;
  bool admin = false;
  if (!ReadRoleVerifier(store, hb::VaultId::UserVerifier, user) ||
      !ReadRoleVerifier(store, hb::VaultId::AdminVerifier, admin)) {
    return false;
  }
  roleVerifiersDefined = user || admin;
  return true;
}

// --- Входы проверок --------------------------------------------------------

bool ReadDxeFv(const hb::ManifestReader& manifest, hb::DxeFvInput& input,
               hb::RangeDigest* ranges, std::size_t capacity)
{
  const UINTN base = FixedPcdGet32(PcdOvmfDxeMemFvBase);
  const UINTN mapped = FixedPcdGet32(PcdOvmfDxeMemFvSize);
  if (base == 0 || mapped < 56) {
    return false;
  }
  const auto* fv = reinterpret_cast<const std::uint8_t*>(base);
  std::uint64_t length = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    length |= static_cast<std::uint64_t>(fv[32 + i]) << (8 * i);
  }
  if (length < 56 || length > mapped || length > 32u * 1024u * 1024u) {
    return false;
  }
  const std::size_t count = manifest.DxeRangeCount();
  if (count > capacity) {
    return false;
  }
  for (std::size_t i = 0; i < count; ++i) {
    ranges[i] = manifest.DxeRange(i);
  }
  input.fv = fv;
  input.fvSize = static_cast<std::size_t>(length);
  input.ranges = ranges;
  input.rangeCount = count;
  return true;
}

[[noreturn]] void PolicyHalt(hb::HbError error)
{
  auto* journal = hb::audit::Locate();
  if (journal && journal->Verify()) {
    hb::audit::Failure(hb::HbEventCode::IntegrityNvramMismatch, error);
  }
  Halt(error);
}

void CompleteEnrollment(hb::ISecureStore& store)
{
  std::uint8_t bytes[hb::kKeyEnrollPhaseSize];
  hb::m11::EncodePhase(hb::m11::kPhaseCompletedValue, bytes);
  const auto written = store.Write(hb::VaultId::KeyEnrollPhase, bytes, sizeof(bytes));
  if (!written) {
    Halt(written.Error());
  }
  hb::m11::AppendJournalEvent(hb::HbEventCode::SecurityKeyEnrollCompleted, "M2");
}

bool AuthorizeRecovery()
{
  EFI_GUID guid = HB_AUTH_BOOT_GUID;
  HB_AUTH_BOOT* service = nullptr;
  return !EFI_ERROR(gBS->LocateProtocol(&guid, nullptr, reinterpret_cast<VOID**>(&service))) &&
         service && service->Signature == HB_AUTH_BOOT_SIGNATURE && service->AuthorizeJournalRecovery &&
         service->Service && service->AuthorizeJournalRecovery(service->Service);
}

void VerifyJournal(hb::ISecureStore& store, hb::PolicyAction action, bool interactive)
{
  using namespace hb;
  auto* journal = audit::Locate();
  if (!journal) {
    audit::Stop(HbError::JournalCorrupt);
  }
  const auto verified = journal->Verify();
  const bool rebind = action == PolicyAction::RecoverEnrollment;
  if (!rebind && verified) {
    return;
  }
  const auto reason = verified ? HbError::TpmAnchorMismatch : verified.Error();
  DEBUG((DEBUG_ERROR, "M2: journal recovery code=%a\n", HbErrorCode(reason)));
  if (!interactive || (reason != HbError::JournalCorrupt && reason != HbError::TpmAnchorMismatch) ||
      !AuthorizeRecovery()) {
    audit::Stop(reason);
  }

  auto event = audit::Event(HbEventCode::SecurityJournalEpochStarted);
  event.subject = JournalSubject::ReleaseSecret;
  if (!AddManagementFields(event, "M7", 0)) {
    audit::Stop(HbError::JournalCorrupt);
  }
  audit::Field(event, JournalFieldTag::ResourceName, HbErrorCode(reason), AsciiStrLen(HbErrorCode(reason)));
  const auto recovered = verified ? journal->Append(event) : journal->StartNewEpoch(event);
  if (!recovered) {
    audit::Stop(recovered.Error());
  }
  if (rebind) {
    CompleteEnrollment(store);
  }
  DEBUG((DEBUG_INFO, "M7: journal event=0x0407 PCR6 TCG-OK, reset\n"));
  gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, nullptr);
  audit::Stop(HbError::JournalCorrupt);
}

void VerifyAll(bool interactive)
{
  hb::ManifestReader manifest;
  if (!hb::OpenPlatformManifest(manifest)) {
    Halt(hb::HbError::SecManifestInvalid);
  }

  auto* ranges = static_cast<hb::RangeDigest*>(
      AllocatePool(sizeof(hb::RangeDigest) * hb::kMaxDxeRanges));
  if (ranges == nullptr) {
    Halt(hb::HbError::DxeFvStructure);
  }
  hb::DxeFvInput dxe;
  if (!ReadDxeFv(manifest, dxe, ranges, hb::kMaxDxeRanges)) {
    FreePool(ranges);
    Halt(hb::HbError::DxeFvStructure);
  }
  const hb::HbResult<void> dxeResult = hb::VerifyDxeFv(dxe);
  FreePool(ranges);
  if (!dxeResult) {
    Halt(dxeResult.Error());
  }
  DEBUG((DEBUG_INFO, "M2: DXE FV verified\n"));
  hb::m11::CheckEnrollmentResult();

  hb::KeyEnrollPhase phase = hb::KeyEnrollPhase::Absent;
  bool roleVerifiersDefined = false;
  hb::ISecureStore* store = nullptr;
  if (!ReadPlatformState(store, phase, roleVerifiersDefined)) {
    Halt(hb::HbError::TpmUnavailable);
  }

  KeyBuffer pk {};
  KeyBuffer kek {};
  KeyBuffer db {};
  KeyBuffer dbt {};
  KeyBuffer dbx {};
  hb::SecureBootPolicyInput policy;
  policy.setupMode = ReadFlag((const CHAR16*)L"SetupMode", gEfiGlobalVariableGuid);
  policy.secureBoot = ReadFlag((const CHAR16*)L"SecureBoot", gEfiGlobalVariableGuid);
  policy.customMode = ReadFlag((const CHAR16*)EFI_CUSTOM_MODE_NAME, gEfiCustomModeEnableGuid);
  policy.enrollPhase = phase;
  policy.roleVerifiersDefined = roleVerifiersDefined;
  policy.expected.pk = manifest.Key(hb::SecureBootKey::Pk);
  policy.expected.kek = manifest.Key(hb::SecureBootKey::Kek);
  policy.expected.db = manifest.Key(hb::SecureBootKey::Db);
  policy.expected.dbt = manifest.Key(hb::SecureBootKey::Dbt);
  policy.expected.dbx = manifest.Key(hb::SecureBootKey::Dbx);
  if (!ReadKey((const CHAR16*)L"PK", gEfiGlobalVariableGuid, pk, policy.pk) ||
      !ReadKey((const CHAR16*)L"KEK", gEfiGlobalVariableGuid, kek, policy.kek) ||
      !ReadKey((const CHAR16*)L"db", gEfiImageSecurityDatabaseGuid, db, policy.db) ||
      !ReadKey((const CHAR16*)L"dbt", gEfiImageSecurityDatabaseGuid, dbt, policy.dbt) ||
      !ReadKey((const CHAR16*)L"dbx", gEfiImageSecurityDatabaseGuid, dbx, policy.dbx)) {
    PolicyHalt(hb::HbError::NvramSecureBootDisabled);
  }

  const auto policyResult = hb::VerifySecureBootPolicy(policy, interactive);
  if (!policyResult) {
    PolicyHalt(policyResult.Error());
  }
  // На ReadyToBoot фаза перечитывается из M10. Подтверждённое зачисление
  // повторно не записывается и не измеряется (глава 2, §2.3.1).
  if (policyResult.Value() == hb::PolicyAction::ContinueEnrollment) {
    PolicyHalt(hb::HbError::NvramSecureBootDisabled);
  }
  VerifyJournal(*store, policyResult.Value(), interactive);
  if (policyResult.Value() == hb::PolicyAction::CompleteEnrollment) {
    CompleteEnrollment(*store);
  }
  if (interactive) {
    hb::audit::Boot(hb::HbEventCode::BootStageSecOk);
    hb::audit::Boot(hb::HbEventCode::BootStagePeiOk);
    hb::audit::Boot(hb::HbEventCode::BootStageDxeOk);
  }
  DEBUG((DEBUG_INFO, "M2: DXE FV и политика NVRAM совпадают с выпуском\n"));
}

VOID EFIAPI OnReadyToBoot(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  (void)Context;
  // Страховка: маршрут без PlatformBootManagerAfterConsole и изменения памяти
  // между AfterConsole и ReadyToBoot получают ту же проверку. Повторный вызов
  // идемпотентен при подтверждённой фазе, первый отказ останавливает загрузку.
  DEBUG((DEBUG_INFO, "M2: повторная проверка на ReadyToBoot (страховка)\n"));
  VerifyAll(false);
}

// Точка входа для BDS-guard: PlatformBootManagerAfterConsole вызывает её
// первой до аутентификации. VerifyAll останавливает процессор при отказе,
// поэтому успешный возврат означает, что обе проверки пройдены.
EFI_STATUS EFIAPI RunM2Integrity(VOID)
{
  VerifyAll(true);
  return EFI_SUCCESS;
}

// Протокол устанавливается на ImageHandle модуля и живёт всё время загрузки.
HB_BDS_GUARD mBdsGuard = {RunM2Integrity, nullptr};

} // namespace

EFI_STATUS
EFIAPI
M2DxeIntegrityEntry(
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE* SystemTable
  )
{
  (void)SystemTable;
  EFI_GUID guid = HB_BDS_GUARD_GUID;
  const EFI_STATUS status = gBS->InstallProtocolInterface(
      &ImageHandle, &guid, EFI_NATIVE_INTERFACE, &mBdsGuard);
  if (EFI_ERROR(status)) {
    return status;
  }
  EFI_EVENT event = nullptr;
  return gBS->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnReadyToBoot, nullptr,
                            &gEfiEventReadyToBootGuid, &event);
}

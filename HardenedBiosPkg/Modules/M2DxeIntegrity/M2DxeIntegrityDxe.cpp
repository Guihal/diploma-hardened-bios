/** @file
  M2 DxeIntegrityDxe: DXE-адаптер проверки целостности DXE FV и политики NVRAM.

  Ядро проверки (DxeFvCheck.cpp, NvramPolicy.cpp) не зависит от EDK II и общее
  с host-тестами. Адаптер читает распакованный DXE FV из памяти по
  PcdOvmfDxeMemFvBase, манифест выпуска из SEC FV, переменные Secure Boot через
  GetVariable и фазу зачисления через протокол M10 SecureStore.

  Точка вызова: PlatformBootManagerAfterConsole через протокол HB_BDS_GUARD
  (первая проверка до аутентификации). Событие ReadyToBoot остаётся страховкой:
  повторный вызов идемпотентен (проверка только читает память и NVRAM), а первый
  отказ останавливает загрузку.

  Отказ = останов: POST-код, HB-код на debugcon, бесконечный цикл.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Guid/GlobalVariable.h>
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
}

#include "DxeIntegrityCore.hpp"

#include "../../Library/HbSecManifestCheck/HbSecCheckCore.hpp"
#include <HbCrypto.hpp>
#include <HbErrors.hpp>
#include <HbSecureStore.hpp>
#include <HbTcg.hpp>
#include <HbVaultFormat.hpp>

namespace {

// POST-код M2: 0x80 занят SEC, 0x81..0x84 и 0x86 отданы TPM и журналу.
constexpr UINT8 kPostDxeIntegrity = 0x85;

// Фаза зачисления в M10 (VaultId::KeyEnrollPhase). Формат значения принадлежит
// M10/M11, в HbVaultFormat закреплён пока только размер. DERIVED (UNIT-5.1):
// 0 или записи нет = зачисление не начиналось, 1 = «начато», любое иное
// значение = завершено или неизвестно (fail closed в пользу HB-NVR-04).
constexpr std::uint32_t kKeyEnrollPhaseStarted = 1;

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

hb::FlagState ReadFlag(const CHAR16* name)
{
  UINT8 value = 0;
  UINTN size = sizeof(value);
  const EFI_STATUS status =
      gRT->GetVariable(const_cast<CHAR16*>(name), &gEfiGlobalVariableGuid, nullptr, &size, &value);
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

hb::KeyEnrollPhase PhaseFromValue(const hb::VaultValue& value)
{
  if (!value.defined) {
    return hb::KeyEnrollPhase::Absent;
  }
  if (value.size != hb::kKeyEnrollPhaseSize) {
    return hb::KeyEnrollPhase::Completed;
  }
  const std::uint32_t phase = static_cast<std::uint32_t>(value.data[0]) |
                              (static_cast<std::uint32_t>(value.data[1]) << 8) |
                              (static_cast<std::uint32_t>(value.data[2]) << 16) |
                              (static_cast<std::uint32_t>(value.data[3]) << 24);
  if (phase == 0) {
    return hb::KeyEnrollPhase::Absent;
  }
  return phase == kKeyEnrollPhaseStarted ? hb::KeyEnrollPhase::Started
                                         : hb::KeyEnrollPhase::Completed;
}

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

bool ReadPlatformState(hb::KeyEnrollPhase& phase, bool& roleVerifiersDefined)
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
  phase = PhaseFromValue(value.Value());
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

bool OpenManifest(hb::ManifestReader& reader)
{
  const UINTN base = FixedPcdGet32(PcdOvmfFdBaseAddress);
  const UINTN total = FixedPcdGet32(PcdOvmfFirmwareFdSize);
  const UINTN offset = FixedPcdGet32(PcdHbSecFvOffset);
  const UINTN size = FixedPcdGet32(PcdHbSecFvSize);
  if (base == 0 || offset >= total || size == 0 || size > total - offset) {
    return false;
  }
  const auto location =
      hb::LocateSecManifest(reinterpret_cast<const std::uint8_t*>(base + offset), size);
  if (!location) {
    return false;
  }
  const auto opened = hb::ManifestReader::Open(location.Value().data, location.Value().size);
  if (!opened) {
    return false;
  }
  reader = opened.Value();
  return true;
}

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

void VerifyAll()
{
  hb::ManifestReader manifest;
  if (!OpenManifest(manifest)) {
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

  hb::KeyEnrollPhase phase = hb::KeyEnrollPhase::Absent;
  bool roleVerifiersDefined = false;
  if (!ReadPlatformState(phase, roleVerifiersDefined)) {
    Halt(hb::HbError::TpmUnavailable);
  }

  KeyBuffer pk {};
  KeyBuffer kek {};
  KeyBuffer db {};
  KeyBuffer dbt {};
  KeyBuffer dbx {};
  hb::SecureBootPolicyInput policy;
  policy.setupMode = ReadFlag((const CHAR16*)L"SetupMode");
  policy.secureBoot = ReadFlag((const CHAR16*)L"SecureBoot");
  policy.customMode = ReadFlag((const CHAR16*)L"CustomMode");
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
    Halt(hb::HbError::NvramSecureBootDisabled);
  }

  const hb::HbResult<void> policyResult = hb::VerifySecureBootPolicy(policy);
  if (!policyResult) {
    Halt(policyResult.Error());
  }
  DEBUG((DEBUG_INFO, "M2: DXE FV и политика NVRAM совпадают с выпуском\n"));
}

VOID EFIAPI OnReadyToBoot(IN EFI_EVENT Event, IN VOID* Context)
{
  (void)Event;
  (void)Context;
  // Страховка: маршрут без PlatformBootManagerAfterConsole и изменения памяти
  // между AfterConsole и ReadyToBoot получают ту же проверку. Повторный вызов
  // идемпотентен (только чтение), первый отказ останавливает загрузку.
  DEBUG((DEBUG_INFO, "M2: повторная проверка на ReadyToBoot (страховка)\n"));
  VerifyAll();
}

// Точка входа для BDS-guard: PlatformBootManagerAfterConsole вызывает её
// первой до аутентификации. VerifyAll останавливает процессор при отказе,
// поэтому успешный возврат означает, что обе проверки пройдены.
EFI_STATUS EFIAPI RunM2Integrity(VOID)
{
  VerifyAll();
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

/** @file
  M6 ImageGate: проверка буфера UKI при LoadImage.

  NULL-библиотека с CONSTRUCTOR. Компилируется в SecurityStubDxe (общая
  Security2-таблица DxeSecurityManagementLib), а не отдельным DXE-драйвером:
  у каждого драйвера своя копия mSecurity2Table, и обработчик из отдельного
  драйвера не был бы виден SecurityStubDxe.

  Порядок в SecurityStubDxe: DxeImageVerificationLib регистрируется раньше
  M6, поэтому подпись UKI по db/dbx проверяется до решения M6. M6 получает
  тот же буфер и сверяет три дайджеста с UKI манифеста; повторное чтение UKI
  по пути исключено.

  Отказ = останов: POST-код 0x8A, HB-BOOT-02 на debugcon, бесконечный цикл.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/SecurityManagementLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/FirmwareVolume2.h>
#include <Protocol/HbBootGuard.h>
}

#include <HbCrypto.hpp>
#include <HbJournalDxe.hpp>
#include <HbUkiLoad.hpp>
#include <HbDigestTriple.hpp>
#include <HbErrors.hpp>
#include <HbManifest.hpp>
#include <HbTcg.hpp>

#include "../../Library/HbSecManifestCheck/PlatformManifest.hpp"
#include "M6ImageGateCore.hpp"

namespace hb::m6 {
namespace {

/// POST-код M6: 0x80 SEC, 0x81..0x84 TPM, 0x85 M2, 0x86 журнал, 0x87 BDS-guard,
/// 0x88/0x89 M5, 0x8A M6.
constexpr UINT8 kPostImageGate = 0x8A;

/// Образ из FV прошивки: путь ведёт к устройству с FirmwareVolume2.
bool IsFirmwareVolumeImage(const EFI_DEVICE_PATH_PROTOCOL* file)
{
  if (file == nullptr) {
    return false;
  }
  EFI_DEVICE_PATH_PROTOCOL* remaining = const_cast<EFI_DEVICE_PATH_PROTOCOL*>(file);
  EFI_HANDLE handle = nullptr;
  if (EFI_ERROR(gBS->LocateDevicePath(&gEfiFirmwareVolume2ProtocolGuid, &remaining, &handle))) {
    return false;
  }
  return !EFI_ERROR(gBS->OpenProtocol(handle, &gEfiFirmwareVolume2ProtocolGuid, nullptr, nullptr,
                                     nullptr, EFI_OPEN_PROTOCOL_TEST_PROTOCOL));
}

/// Останов с продуктовым кодом HB-BOOT-02; возврата нет (CpuDeadLoop).
[[noreturn]] void Halt(const char* reason, bool pending = true)
{
  if (pending) {
    audit::Boot(HbEventCode::BootUkiDenied, HbError::BootUkiDigestMismatch);
  }
  HbTcgHalt(kPostImageGate, HbErrorCode(HbError::BootUkiDigestMismatch), reason);
  for (;;) { CpuDeadLoop(); }
}

} // namespace

/**
  Security2-обработчик: применяется к каждому образу вне прошивки.

  @param[in] AuthenticationStatus  Состояние аутентификации от DXE Core.
  @param[in] File                  Device path образа (может быть NULL).
  @param[in] FileBuffer            Буфер образа.
  @param[in] FileSize              Размер буфера.
  @param[in] BootPolicy            Признак загрузочного образа.

  @retval EFI_SUCCESS  Образ из FV, не-образ или UKI, совпавший с манифестом.
  @retval EFI_...      Никогда при отказе: отказ останавливает процессор.
**/
EFI_STATUS EFIAPI VerifyImage(UINT32 AuthenticationStatus, const EFI_DEVICE_PATH_PROTOCOL* File,
                              VOID* FileBuffer, UINTN FileSize, BOOLEAN BootPolicy)
{
  (void)AuthenticationStatus;
  (void)BootPolicy;

  const ImageOrigin origin = IsFirmwareVolumeImage(File) ? ImageOrigin::FirmwareVolume
                                                         : ImageOrigin::External;
  const bool hasBuffer = FileBuffer != nullptr && FileSize != 0;
  if (!hasBuffer || origin == ImageOrigin::FirmwareVolume) {
    // Не образ либо модуль прошивки: их проверяют M1/M2.
    return EFI_SUCCESS;
  }

  EFI_GUID guid = HB_BOOT_GUARD_GUID;
  HB_BOOT_GUARD* guard = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&guid, nullptr, reinterpret_cast<VOID**>(&guard))) ||
      !guard || !guard->Context) {
    Halt("external-image", false);
  }
  auto* load = static_cast<UkiLoad*>(guard->Context);
  if (!load->Matches(FileBuffer, FileSize, File)) {
    Halt("external-image");
  }

  ManifestReader manifest;
  if (!hb::OpenPlatformManifest(manifest)) {
    Halt("manifest");
  }
  DigestTriple actual {};
  if (HashDigestTriple(FileBuffer, FileSize, actual) != HbError::None) {
    Halt("hash");
  }

  const GateAction action = Decide(origin, hasBuffer, manifest.UkiDigest(), actual);
  if (action == GateAction::DenyManifest) {
    Halt("uki-unlisted");
  }
  if (action == GateAction::DenyUkiDigest) {
    audit::Mismatch(HbEventCode::IntegrityUkiMismatch, manifest.UkiPath(), manifest.UkiDigest(), actual);
    Halt("uki-digest");
  }
  load->verified = true;
  DEBUG((DEBUG_INFO, "M6: образ вне прошивки совпал с UKI манифеста (%u байт)\n", FileSize));
  return EFI_SUCCESS;
}

} // namespace hb::m6

/**
  CONSTRUCTOR NULL-библиотеки: регистрирует M6 в Security2-таблице того
  драйвера, в который библиотека скомпилирована (SecurityStubDxe).

  @param[in] ImageHandle  Хэндл образа.
  @param[in] SystemTable  Системная таблица.

  @retval EFI_SUCCESS  Обработчик зарегистрирован.
**/
extern "C" EFI_STATUS EFIAPI M6ImageGateConstructor(EFI_HANDLE ImageHandle,
                                                   EFI_SYSTEM_TABLE* SystemTable)
{
  (void)ImageHandle;
  (void)SystemTable;
  const EFI_STATUS status =
      RegisterSecurity2Handler(hb::m6::VerifyImage,
                               EFI_AUTH_OPERATION_VERIFY_IMAGE | EFI_AUTH_OPERATION_IMAGE_REQUIRED);
  if (EFI_ERROR(status)) {
    return status;
  }
  DEBUG((DEBUG_INFO, "M6: обработчик UKI зарегистрирован в Security2-таблице SecurityStubDxe\n"));
  return EFI_SUCCESS;
}

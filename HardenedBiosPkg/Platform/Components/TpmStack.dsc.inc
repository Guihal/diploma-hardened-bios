##
# TPM 2.0 stack изделия (DSC, секция [Components]).
# Владелец: U6. Создан в U1.
#
# Отличие от OvmfPkg/Include/Dsc/OvmfTpmComponentsDxe.dsc.inc: исключены Tcg2ConfigDxe и
# Tcg2PlatformDxe (второй владелец платформенных иерархий TPM и лишняя конфигурация поверх M10;
# docs/architecture.md#build-policy), Tcg2PhysicalPresenceLib закрыт no-op экземпляром
# (TpmStackLibs.dsc.inc, D22).
#
# Диагностическая сборка дополнительно определяет HB_DIAG_BUILD для кода инъекций TCG2
# (Tcg2Pei/Tcg2Dxe) и приложений TcgFaults; рабочий выпуск инъекций не содержит.
##

[BuildOptions]
!if $(HB_DIAG_BUILD) == TRUE
  GCC:*_*_*_CC_FLAGS = -DHB_DIAG_BUILD=1
!endif

[Components]
!if $(TPM2_ENABLE) == TRUE
  SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf {
    <LibraryClasses>
      # ExitBootServices may still expose stale console pointers. Use only POST and debugcon.
      HbTcgHaltLib|HardenedBiosPkg/Library/HbTcgHaltLib/HbTcgHaltLib.inf
      Tpm2DeviceLib|SecurityPkg/Library/Tpm2DeviceLibRouter/Tpm2DeviceLibRouterDxe.inf
      NULL|SecurityPkg/Library/Tpm2DeviceLibDTpm/Tpm2InstanceLibDTpmSvsm.inf
      HashLib|SecurityPkg/Library/HashLibBaseCryptoRouter/HashLibBaseCryptoRouterDxe.inf
      NULL|SecurityPkg/Library/HashInstanceLibSha1/HashInstanceLibSha1.inf
      NULL|SecurityPkg/Library/HashInstanceLibSha256/HashInstanceLibSha256.inf
      NULL|SecurityPkg/Library/HashInstanceLibSha384/HashInstanceLibSha384.inf
      NULL|SecurityPkg/Library/HashInstanceLibSha512/HashInstanceLibSha512.inf
      NULL|SecurityPkg/Library/HashInstanceLibSm3/HashInstanceLibSm3.inf
  }
!endif

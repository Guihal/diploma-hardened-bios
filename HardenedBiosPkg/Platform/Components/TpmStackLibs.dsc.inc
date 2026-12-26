##
# TPM 2.0 library classes изделия.
# Копия OvmfPkg/Include/Dsc/OvmfTpmLibs.dsc.inc с единственным отличием: Tcg2PhysicalPresenceLib
# закрыт no-op экземпляром (D22, Interface Physical Presence выключен; иерархиями владеет M10).
# Владелец: U6. Создан в U1.
##

##
#    SPDX-License-Identifier: BSD-2-Clause-Patent
##

[LibraryClasses]
  Tpm2HelpLib|SecurityPkg/Library/Tpm2HelpLib/Tpm2HelpLib.inf
  #
  # U6: единая точка останова TCG2-измерений (Tcg2Pei/Tcg2Dxe).
  # HbTcgHaltLib печатает человеческий текст причины из единой таблицы кодов.
  #
  HbTcgHaltLib|HardenedBiosPkg/Library/HbTcgHaltLib/HbTcgHaltLib.inf
  HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
!if $(TPM2_ENABLE) == TRUE
!if $(TPM1_ENABLE) == TRUE
  Tpm12CommandLib|SecurityPkg/Library/Tpm12CommandLib/Tpm12CommandLib.inf
!endif
  Tpm2CommandLib|SecurityPkg/Library/Tpm2CommandLib/Tpm2CommandLib.inf
  #
  # Interface Physical Presence выключен (D22): no-op экземпляр вместо QEMU PPI.
  #
  Tcg2PhysicalPresenceLib|HardenedBiosPkg/Platform/Library/HbTcg2PhysicalPresenceLibNoop/HbTcg2PhysicalPresenceLibNoop.inf
  Tcg2PpVendorLib|SecurityPkg/Library/Tcg2PpVendorLibNull/Tcg2PpVendorLibNull.inf
!else
  Tcg2PhysicalPresenceLib|HardenedBiosPkg/Platform/Library/HbTcg2PhysicalPresenceLibNoop/HbTcg2PhysicalPresenceLibNoop.inf
!endif

!if $(TPM2_ENABLE) == TRUE || $(CC_MEASUREMENT_ENABLE) == TRUE
  #
  # DxeTpmMeasurementLib supports measurement functions for both TPM and Confidential Computing.
  # It should be controlled by TPM2_ENABLE and CC_MEASUREMENT_ENABLE.
  #
  TpmMeasurementLib|SecurityPkg/Library/DxeTpmMeasurementLib/DxeTpmMeasurementLib.inf
!else
  TpmMeasurementLib|MdeModulePkg/Library/TpmMeasurementLibNull/TpmMeasurementLibNull.inf
!endif

[LibraryClasses.common.PEIM]
!if $(TPM2_ENABLE) == TRUE
  BaseCryptLib|CryptoPkg/Library/BaseCryptLib/PeiCryptLib.inf
!if $(TPM1_ENABLE) == TRUE
  Tpm12DeviceLib|SecurityPkg/Library/Tpm12DeviceLibDTpm/Tpm12DeviceLibDTpm.inf
!endif
  Tpm2DeviceLib|SecurityPkg/Library/Tpm2DeviceLibDTpm/Tpm2DeviceLibDTpmSvsm.inf
!endif

!if $(TPM2_ENABLE) == TRUE || $(CC_MEASUREMENT_ENABLE) == TRUE
  #
  # PeiTpmMeasurementLib supports measurement functions for both TPM and Confidential Computing.
  # It should be controlled by TPM2_ENABLE and CC_MEASUREMENT_ENABLE.
  #
  TpmMeasurementLib|SecurityPkg/Library/PeiTpmMeasurementLib/PeiTpmMeasurementLib.inf
!else
  TpmMeasurementLib|MdeModulePkg/Library/TpmMeasurementLibNull/TpmMeasurementLibNull.inf
!endif

[LibraryClasses.common.DXE_DRIVER]
  HbTcgHaltLib|HardenedBiosPkg/Library/HbTcgHaltLib/HbTcgHaltDxeLib.inf
!if $(TPM2_ENABLE) == TRUE
!if $(TPM1_ENABLE) == TRUE
  Tpm12DeviceLib|SecurityPkg/Library/Tpm12DeviceLibTcg/Tpm12DeviceLibTcg.inf
!endif
  Tpm2DeviceLib|SecurityPkg/Library/Tpm2DeviceLibTcg2/Tpm2DeviceLibTcg2.inf
!endif

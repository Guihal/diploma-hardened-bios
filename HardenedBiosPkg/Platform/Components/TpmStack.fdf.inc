##
# TPM 2.0 stack изделия (FDF, секция DXEFV).
# Владелец: U6. Создан в U1.
#
# Отличие от OvmfPkg/Include/Fdf/OvmfTpmDxe.fdf.inc: нет Tcg2ConfigDxe и Tcg2PlatformDxe
# (docs/architecture.md#build-policy).
##

!if $(TPM2_ENABLE) == TRUE
!if $(TPM1_ENABLE) == TRUE
INF  SecurityPkg/Tcg/TcgDxe/TcgDxe.inf
!endif
INF  SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf
!endif

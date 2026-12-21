##
# Интеграционный фрагмент M2DxeIntegrity (FDF, секция DXEFV).
# Условие то же, что в M2DxeIntegrity.dsc.inc: рабочий образ, кроме
# диагностической сборки стенда.
##

!if $(HB_DIAG_BUILD) == FALSE
  INF HardenedBiosPkg/Modules/M2DxeIntegrity/M2DxeIntegrityDxe.inf
!endif

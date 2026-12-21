##
# Интеграционный фрагмент M5BootGuard (FDF, секция DXEFV).
# Условие то же, что в M5BootGuard.dsc.inc: рабочий образ, кроме
# диагностической сборки стенда.
##

!if $(HB_DIAG_BUILD) == FALSE
  INF HardenedBiosPkg/Modules/M5BootGuard/M5BootGuardDxe.inf
!endif

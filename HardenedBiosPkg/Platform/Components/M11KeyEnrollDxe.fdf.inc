##
# Интеграционный фрагмент M11KeyEnrollDxe (FDF, секция DXEFV).
# Условие то же, что в M11KeyEnrollDxe.dsc.inc: рабочий образ, кроме
# диагностической сборки стенда.
##

!if $(HB_DIAG_BUILD) == FALSE
  INF HardenedBiosPkg/Modules/M11KeyEnrollDxe/M11KeyEnrollDxe.inf
!endif

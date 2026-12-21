##
# Интеграционный фрагмент M9InventoryGuard (FDF, секция DXEFV).
# Условие то же, что в M9InventoryGuard.dsc.inc: рабочий образ, кроме
# диагностической сборки стенда.
##

!if $(HB_DIAG_BUILD) == FALSE
  INF HardenedBiosPkg/Modules/M9InventoryGuard/M9InventoryGuard.inf
!endif

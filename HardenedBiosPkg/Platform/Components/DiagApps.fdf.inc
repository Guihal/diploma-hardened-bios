##
# Интеграционный фрагмент DiagApps (FDF, секция DXEFV).
# Владелец содержимого: U1–U17. U1 создаёт пустой фрагмент.
##

!if $(HB_DIAG_BUILD) == TRUE
  # U6: живая сверка TCG Event Log с PCR и проверка таблицы Final Events.
  INF HardenedBiosPkg/Test/DiagApps/TcgFaults/TcgFaultsDxe.inf
!endif

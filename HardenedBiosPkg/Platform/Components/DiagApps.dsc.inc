##
# Интеграционный фрагмент DiagApps (DSC).
# Владелец содержимого: U1–U17. U1 создаёт пустой фрагмент; модуль подключается владельцем.
##

[Components]
!if $(HB_DIAG_BUILD) == TRUE
  # U6: живая сверка TCG Event Log с PCR и проверка таблицы Final Events.
  HardenedBiosPkg/Test/DiagApps/TcgFaults/TcgFaultsDxe.inf
  # U7: удаление ключей Secure Boot через переменные сервисы для --drop-pk.
  HardenedBiosPkg/Test/DiagApps/PkDrop/PkDropDxe.inf
!endif

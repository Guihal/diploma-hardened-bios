##
# Интеграционный фрагмент M10SecureStore (DSC).
# Владелец содержимого: U4. U1 создаёт пустой фрагмент; модуль подключается владельцем.
##

[Components]
!if $(HB_DIAG_BUILD) == TRUE
  # Диагностическая сборка: self-test M10 и диагностический NV-индекс.
  HardenedBiosPkg/Modules/M10SecureStore/M10SecureStoreDxe.inf {
    <BuildOptions>
      GCC:*_*_*_CC_FLAGS = -DHB_DIAG_BUILD=1
  }
!else
  HardenedBiosPkg/Modules/M10SecureStore/M10SecureStoreDxe.inf
!endif

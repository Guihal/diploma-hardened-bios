##
# Интеграционный фрагмент M9InventoryGuard (DSC).
#
# M9 входит в рабочий образ (не в диагностическую сборку стенда): в
# диагностической сборке маршрут BDS принадлежит консольному тесту, а
# лабораторный манифест не описывает выпуск.
#
# Проверку запускает M5 из PlatformBootManagerAfterConsole после подключения
# контроллеров: InventoryGuard публикует протокол при входе драйвера, а M5
# вызывает его до собственных проверок носителя (M9 реагирует раньше M5).
##

[Components]
!if $(HB_DIAG_BUILD) == FALSE
  HardenedBiosPkg/Modules/M9InventoryGuard/M9InventoryGuard.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
      HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
      IntrinsicLib|CryptoPkg/Library/IntrinsicLib/IntrinsicLib.inf
  }
!endif

##
# Интеграционный фрагмент M5BootGuard (DSC).
#
# M5 входит в рабочий образ (не в диагностическую сборку стенда): в
# диагностической сборке маршрут BDS принадлежит консольному тесту, а
# лабораторный манифест не описывает выпуск.
##

[Components]
!if $(HB_DIAG_BUILD) == FALSE
  HardenedBiosPkg/Modules/M5BootGuard/M5BootGuardDxe.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
      HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  }
!endif

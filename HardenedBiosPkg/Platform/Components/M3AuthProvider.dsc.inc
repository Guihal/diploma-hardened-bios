##
# Интеграционный фрагмент M3AuthProvider (DSC).
#
# M3 публикует протокол предзагрузочного входа для BDS-конвейера
# (PlatformBootManagerAfterConsole) и в диагностической сборке исполняет
# сценарий стенда из fw_cfg. Проверки M3 в рабочем образе исполняются в BDS,
# поэтому модуль входит в оба профиля.
##

[Components]
  HardenedBiosPkg/Modules/M3AuthProvider/M3AuthProviderDxe.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
      HbLockoutCoreLib|HardenedBiosPkg/Library/HbLockoutCore/HbLockoutCore.inf
      HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  }

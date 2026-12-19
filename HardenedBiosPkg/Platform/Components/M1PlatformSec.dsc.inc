##
# Интеграционный фрагмент M1PlatformSec (DSC).
# Владелец содержимого: U8. U1 создаёт пустой фрагмент; модуль подключается владельцем.
##

[LibraryClasses.common.SEC]
  # SEC-хук M1: манифест, хеши и сама проверка линкуются в SEC.
  HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
  HbSecManifestCheckLib|HardenedBiosPkg/Library/HbSecManifestCheck/HbSecManifestCheckLib.inf

[Components]

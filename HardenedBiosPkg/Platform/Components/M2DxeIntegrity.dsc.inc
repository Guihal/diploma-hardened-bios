##
# Интеграционный фрагмент M2DxeIntegrity (DSC).
#
# M2 входит в каждый рабочий образ, независимо от наличия манифеста: карта DXE
# в манифесте выпуска снимается с того же DXEFV (tools/hb/release.py), поэтому
# состав DXEFV не должен зависеть от HB_HAS_MANIFEST. Без манифеста том нечего
# проверять, и M2 останавливает загрузку так же, как M1 в SEC.
#
# Диагностическая сборка использует лабораторный манифест с фиктивной картой
# DXE и фиктивными ключами (apps/hb-manifest/ManifestFixture.hpp) и не может
# пройти проверку выпуска; проверки M2 в ней не исполняются. Полноценные
# проверки M2 живут в выпускной сборке и host-тестах.
##

[Components]
!if $(HB_DIAG_BUILD) == FALSE
  HardenedBiosPkg/Modules/M2DxeIntegrity/M2DxeIntegrityDxe.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
      HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  }
!endif

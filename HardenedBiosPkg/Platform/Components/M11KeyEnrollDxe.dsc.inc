##
# Интеграционный фрагмент M11KeyEnrollDxe (DSC).
#
# M11 входит только в рабочий образ: диагностическая сборка стенда не
# зачисляет ключи (лабораторный манифест не описывает выпуск). Host-тесты ядра
# собираются всегда через HardenedBiosPkg.dsc.
#
# Depex модуля требует протокол M10 SecureStore: без хранилища фазу
# зачисления прочитать нельзя, поэтому зачисление без TPM исключено.
##

[Components]
!if $(HB_DIAG_BUILD) == FALSE
  HardenedBiosPkg/Modules/M11KeyEnrollDxe/M11KeyEnrollDxe.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
      HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  }
!endif

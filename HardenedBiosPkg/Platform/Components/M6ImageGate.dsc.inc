##
# Интеграционный фрагмент M6ImageGate (DSC).
#
# Включается ВНУТРИ блока <LibraryClasses> модуля SecurityStubDxe
# (HardenedPlatform.dsc): NULL-библиотека с CONSTRUCTOR регистрирует
# обработчик в ТОЙ ЖЕ Security2-таблице DxeSecurityManagementLib, что и
# SecurityStubDxe. Отдельным [Components] M6 подключать нельзя: у драйвера
# была бы своя копия таблицы и обработчик не вызывался бы.
#
# Условие как у M5/M2: рабочий образ, кроме диагностической сборки стенда
# (лабораторный манифест не описывает выпуск).
##

!if $(HB_DIAG_BUILD) == FALSE
  NULL|HardenedBiosPkg/Modules/M6ImageGate/M6ImageGate.inf
  # Зависимости M6 разрешаются в контексте SecurityStubDxe: библиотеки
  # объявлены в его <LibraryClasses> вместе с самим NULL-модулем.
  HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
  HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
!endif

##
# Интеграционный фрагмент M7Journal (DSC).
# Владелец содержимого: U5.
##

[Components]
  HardenedBiosPkg/Modules/M7Journal/M7JournalDxe.inf {
    <LibraryClasses>
      HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf
  }

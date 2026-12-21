##
# Пакетный DSC: host-тесты изделия на UnitTestFrameworkPkg.
# Платформенная сборка прошивки — HardenedBiosPkg/Platform/HardenedPlatform.dsc.
##

[Defines]
  PLATFORM_NAME           = HardenedBiosPkg
  PLATFORM_GUID           = 1b6e4f8a-2c9d-4a5e-8f37-6d0b9c2e5a41
  PLATFORM_VERSION        = 0.1
  DSC_SPECIFICATION       = 0x00010005
  OUTPUT_DIRECTORY        = Build/HardenedBiosPkg
  SUPPORTED_ARCHITECTURES = X64
  BUILD_TARGETS           = NOOPT
  SKUID_IDENTIFIER        = DEFAULT

!include UnitTestFrameworkPkg/UnitTestFrameworkPkgHost.dsc.inc

[LibraryClasses]
  HbManifestLib|HardenedBiosPkg/Library/HbManifestLib/HbManifestLib.inf
  HbReleaseSpecLib|HardenedBiosPkg/Library/HbReleaseSpecLib/HbReleaseSpecLib.inf
  HbCryptoLib|HardenedBiosPkg/Library/HbCryptoLib/HbCryptoLib.inf

[LibraryClasses.common.HOST_APPLICATION]
  BaseCryptLib|CryptoPkg/Library/BaseCryptLib/UnitTestHostBaseCryptLib.inf
  OpensslLib|CryptoPkg/Library/OpensslLib/OpensslLibFull.inf
  MmServicesTableLib|MdePkg/Library/MmServicesTableLib/MmServicesTableLib.inf
  SynchronizationLib|MdePkg/Library/BaseSynchronizationLib/BaseSynchronizationLib.inf
  TimerLib|MdePkg/Library/BaseTimerLibNullTemplate/BaseTimerLibNullTemplate.inf
  RngLib|MdePkg/Library/BaseRngLib/BaseRngLib.inf

[PcdsPatchableInModule]
  gEfiMdePkgTokenSpaceGuid.PcdDebugPropertyMask|0x1F

[Components]
  HardenedBiosPkg/Test/Smoke/SmokeHostTest.inf
  HardenedBiosPkg/Test/HostTests/Manifest/ManifestHostTest.inf
  HardenedBiosPkg/Test/HostTests/Crypto/CryptoHostTest.inf
  HardenedBiosPkg/Test/HostTests/SecureStore/SecureStoreHostTest.inf
  HardenedBiosPkg/Test/HostTests/Sec/SecHostTest.inf
  HardenedBiosPkg/Test/HostTests/Journal/JournalHostTest.inf
  HardenedBiosPkg/Test/HostTests/DxeIntegrity/DxeIntegrityHostTest.inf
  HardenedBiosPkg/Test/HostTests/BootGuard/BootGuardHostTest.inf
  HardenedBiosPkg/Test/HostTests/M6ImageGate/M6ImageGateHostTest.inf
  HardenedBiosPkg/Test/HostTests/M9InventoryGuard/M9InventoryGuardHostTest.inf
  HardenedBiosPkg/Test/HostTests/M11KeyEnrollDxe/M11KeyEnrollDxeHostTest.inf
  HardenedBiosPkg/Test/HostTests/Lockout/LockoutHostTest.inf

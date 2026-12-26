# Патчи к дереву EDK II

Дерево TianoCore EDK II не форкается. `tools/hb/build.py` готовит одноразовую рабочую
копию закреплённого коммита (`edk2-stable202608`,
`2970e5699ba6267f3384ffab20f96647578aebc8`) и применяет патчи этого каталога в порядке
имён файлов. Уже применённый патч повторно не накладывается (проверка `git apply --reverse --check`).

Правила:

- патч минимален и аддитивен: меняет только необходимую точку, не переносит файлы и не
  переписывает upstream-код без технической необходимости;
- каждый патч имеет тест, который без патча даёт ожидаемый отказ (красная линия), и
  попадает в отчёт сборки;
- C++-код модулей живёт в `HardenedBiosPkg`, а не в патчах;
- порядок применения фиксирован именами файлов (`NNNN-имя.patch`).

Состав (план, §6.6; добавляется владельцами unit'ов):

| патч | unit | назначение |
| --- | --- | --- |
| `0001-sec-manifest-hook.patch` | U7 | вызов `HbSecVerifyFvMainCompact()` в `FindPeiCoreImageBase` (запрет S3) и `DecompressMemFvs` до `ExtractGuidedSectionGetInfo` |
| `0002-tcg2pei-bank-and-halt.patch` | U5 | обязательный TPM 2.0, проверка банка SHA-256, исключение allocate/reset, останов при ошибке HOB/расширения |
| `0003-tcg2dxe-eventlog-and-halt.patch` | U5 | контроль HOB, основного журнала, Final Events и поздних измерений ExitBootServices, останов вместо DEBUG |
| `0004-hardened-console-and-boot.patch` | U1, U8 | запрет включения S3 через fw_cfg и прямого запуска ядра QEMU, вход в проверку клавиатуры только в диагностике после подключения консоли |
| `0005-bds-guard-route.patch` | U5.2 | вызов проверки M2 из `PlatformBootManagerAfterConsole` через протокол BDS-guard до аутентификации; в рабочем образе без протокола — останов (`0x87`, `bds-guard`) |
| `0006-m5-boot-guard-route.patch` | U5.3 | M5 BootGuard: `LockdownBootPaths` в `PlatformBootManagerBeforeConsole` (без горячих клавиш и меню), `CheckBootMedia` + `TakeOverBootRoute` после подключения устройств в `PlatformBootManagerAfterConsole`; без протокола — останов (`0x88`, `boot-guard`) |
| `0007-auth-boot-route.patch` | M3 | вход через протокол аутентификации, сервисные операции не передают управление ОС |
| `0008-flash-erased-ranges.patch` | M7 | в QEMU при копировании FTW не программировать уже стёртые байты 0xFF после проверки чтением |

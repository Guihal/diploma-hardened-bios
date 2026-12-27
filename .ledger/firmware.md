# Сборка, стенд и границы доверия

Условия наблюдений — q35/KVM, QEMU 11.1.4, swtpm 0.10.2, EDK II 2970e569,
рабочее дерево с M3 и M4 поверх 82c284f. Отдельно указаны наблюдения на сохранённом
диагностическом образе. Статус относится к указанным условиям.

## Профиль сборки (T-BLD-1)

**Опровергнуто.** Отсутствие ROM в FDF не гарантирует пустой romfile устройства.
В QMP команда HMP info qtree для запуска через tools/hb/harness.py с -vga std
показывает vgabios-stdvga.bin. С -vga none -device VGA,romfile= на том же QEMU поле пусто.
Глава 2, таблица параметров сборки, исключает BootManagerMenuApp и SecureBootConfigDxe.
В чистой диагностической сборке оба GUID из INF присутствуют в DXEFV.Fv при PROFILE-OK.
Проверять состав по конечному тому, а конфигурацию устройств по запущенной машине.

## Принадлежность отказа (T-TPM-8)

**Опровергнуто.** Единственный HB-HALT недостаточен для проверки инъекции.
После build.py --diag штатный HB_CODE.fd останавливается в SEC с HB-SEC-02.
При --inject tpm-extra-bank --expect halt стенд принимает этот результат так же,
как HB-TPM-03 с POST 0x83 на образе с манифестом. Различать код, POST и причину,
включая разные точки отказа с общим HB-TPM-04. Останов на неполном образе
соответствует требованию SEC, пропускать проверку ради испытаний нельзя.

## Аутентификация (глава 2, §2.3.2)

**Установлено по исходникам.** TpmDerivedEntropy в M3AuthProviderDxe.cpp передаёт
нулевой указатель соли в Hkdf. CryptoPkg/Library/BaseCryptLib/Kdf/CryptHkdf.c
отклоняет такой аргумент даже при нулевой длине. Замена указателя на пустую строку
оставит одинаковые входы для обеих ролей. Требуются независимые соли от M10.
Подмена верификатора через fw_cfg и запасная политика в диагностике не проверяют чтение
манифеста выпуска. FakeEntropy и FakeManifest в тестах Lockout не исполняют эти адаптеры.

**Установлено по исходникам.** ReadCredential сразу вызывает ReadSecret, а решение
LockoutBeforeInput принимается в Verify после получения данных. Нужна проверка до запроса.
TryStart публикует протокол даже при ошибке Initialize. Влияние на передачу управления
ОС требует проверки в интегрированном BDS.

## Диагностический образ и наблюдение BDS

**Принято.** build.py --diag компонует отдельный HB_DIAG_CODE.fd через
diagnostic.py. Образ использует реальную GUIDED-секцию и открытые тестовые
данные. Никакие полномочия выпуска этот профиль не подтверждает. Выпуск требует
реальных данных диска, UKI, переменных и инвентаря. Подстановка тестового
манифеста в HB_CODE.fd дала бы ложное подтверждение готовности выпуска.

**Проверено в лабораторном профиле.** На q35/KVM с отключённым ROM VGA и без
BootManagerMenuApp и SecureBootConfigDxe том DXEFV содержит 83 файла.
В логе есть вход в BDS и отказ при отсутствии UKI. Проверка BDS требует маркер
BdsEntry и снимок консоли. Новый режим остановов различает обе ошибки маски
банков, сбой создания HOB, сбой импорта HOB, переполнение журнала и S3.
Отрицательный контроль с отсутствующим манифестом и лишним банком TPM
отклонён из-за несовпадения причины. Определение фазы по одним пикселям
ненадёжно. Транспорт QMP читает сообщения по одному, так как событие RESUME
и ответ на cont могут прийти в одном сетевом чтении.

**Принято по главе 2, §2.3.1.** В обоих профилях при отказе SEC нужны POST,
причина на debugcon и останов. Ранее в обычной сборке с отсутствующим
манифестом последней строкой оставалась SecCoreStartupWithStack.
Смещения секций и инъекции оставлены только для диагностики.

## Уточнения после исправления

**Проверено в QEMU, диагностика.** Вместо поиска FV2 в DXE модуль M3
читает SECFV из pflash по границам, переданным сборкой. Используются
LocateSecManifest и ManifestReader. Верификатор из fw_cfg исключён.
Соли запрашиваются через M10 у TPM отдельно для каждой роли. Публикация
протокола зависит от успешного открытия манифеста и инициализации хранилища.
На этом пути наблюдались первичная настройка, вход обеих ролей, HB-AUTH-02
для неверного секрета и HB-AUTH-01 для неверного пароля. Эти результаты
относятся к программному вводу. Вызов Login с блокировкой до чтения
проверен в LockoutHostTest. Самотест M10 закрывает хранилище, поэтому
его запуск требует отдельного запроса стенда.

**Принято, §2.3.2 главы 2.** DxeAcpiTimerLib в выбранном профиле возвращает
24-битный счётчик (OvmfPkg/Library/AcpiTimerLib/AcpiTimerLib.c, BIT24).
Целые секунды от начала работы этого счётчика периодически обнуляются.
TimerAuthClock измеряет отдельные интервалы по модулю диапазона.
Сбой измерения запрещает переход к вводу. Ускорение времени разрешено только
в диагностике. Сценарий DXE предшествует подключению ConIn, поэтому вывод
задержки в нём отделён от опроса клавиатуры. Событие Ftw: Write() при
заполнении VARS может занимать большую часть таймаута стенда. Само появление
этой строки не доказывает зависание.

**Проверено для инструментов.** bootstrap.py сохраняет посторонний каталог
при несовпадающей ревизии, включая вызов с --clean. test.py требует
исполняемый файл каждой выбранной группы. При --suite all одного Smoke
недостаточно. В обычной сборке до упаковки выпуска debugcon сообщает
HB-SEC-02 и POST 0x80 при отсутствии файла манифеста.

**Принято, M7 и M10.** По разделу «Журнал» архитектуры начальная эпоха
получает 16 случайных байт. M7 запрашивает их у GetRandom вместо чтения
lockoutAuth и вычисления постоянного значения из него. Публичные Read и Write
не дают доступа к LockoutKey. Внутреннее восстановление после сбоя питания
остаётся в ProtectLockoutOnce с доступом через ReadRaw и WriteRaw.

**Уточнение по SEC.** В HardenedPlatform.fdf раздел FV.SECFV содержит
SecMain и ResetVector. Та же пара входных FFS видна в выходном SECFV.inf.
LocateSecManifest ищет содержимое FREEFORM или его RAW-секции. До компоновки
выпуска такого файла нет. Перенос смещения поиска не исправит отсутствие файла.

## Продолжение после codex-сессий (11 шт., cwd проекта)

Извлечение сессий: ~/.pi-rust/native/tmp/diplom-extract/s00…s10 (21.12.2026).
s00 — аудит документов + промт старта проекта (task complex, автономный режим);
s01–s09 — независимые критики; s10 — реализация M1–M11 (Codex, gpt-6.3-astra),
прервана на ответе «что осталось».

**Состояние на момент извлечения (проверено в рабочем дереве):**
- HEAD 82c284f + 131 изменённый/untracked файл (ABI 2 карта: required=80 capacity=128,
  манифест 43120 Б, SECFV свободно 91680; 84 host-теста).
- Последний зелёный прогон host-тестов: logs/hosttest-all.log (20.12 17:08), «- Done -».
- Обычный (не --diag) прогон: HB-E2E-FAIL HB-SEC-02 reason=manifest — SEC-прошивка
  ищет FREEFORM/RAW манифест в SECFV, а до компоновки выпуска его там нет (см. выше,
  «Уточнение по SEC»). Зелёные HB-E2E-OK/PCR-MATCH получены только с --diag.

**Осталось (хвосты s10, аудит turn-495):**
1. U9 входы выпуска: верификатор секрета, подписанный UKI (bzImage 6.18.69),
   GPT-образ с ESP, ESL-политика.
2. build.py --manifest (обычный профиль) + harness.py --boot --expect bds БЕЗ --diag —
   целевой зелёный прогон обычной сборки.
3. Связать проверку прошивки+диска, Secure Boot, вход и запуск Linux в одну цепочку.
4. Администрирование, hb-journal, обновление, восстановление.
5. На собранном образе: Lockdown, IMA, отказы, восстановление; демонстрация и инструкции.

**Наблюдение auditor goal (turn-495, сессия s10):** исправление ёмкости закрыло
HARD-блокер, но требуемую обычную загрузку не доказывает; U9 остаётся PENDING;
загрузочные пункты по диагностике не закрывать.

## Состояние на 21.12 (окно pi-rust)

Зафиксировано: control_task rev 2; леджер; извлечение 11 codex-сессий
(~/.pi-rust/native/tmp/diplom-extract/s00…s10). Планы в
~/.pi-rust/native/tasks/--home-penis-projects-Диплом-Паша--/2026-12-19/
(crystal + interpretation 000723-hardened-bios-full-implementation, rev 2).

## UNIT-1 (U9 входы выпуска) — точка A достигнута (21.12.2026)

Воркер (SubQ Savant) по плану PLAN-u1 (исправлен критиком по D1–D7):
созданы `tools/hb/digest.py`, `tools/hb/release.py`, `HbReleaseSpec.hpp/.cpp`,
`ReleaseSpecTests.hpp`; изменены `diagnostic.py`, `check_profile.py`,
`HbManifestLib.inf`, `apps/hb-manifest/*`, `ManifestHostTest.cpp`.
- `test.py --suite all`: **TEST-OK** (чистый workspace, `--clean`).
- `build.py --clean` (8а): BUILD-OK, release-DXEFV 77 FFS, required=79 ≤ 128.
- Секрет/ключи PK/KEK/DB/DBT/DBX (RSA-3072), ESL 1040–1042 Б ≤ 2048.
- `hb-manifest release` + stage rc=0 (байт-в-байт); `build.py --manifest` →
  HB-PACK-OK manifest=43120, карта DXEFV == spec.json, GUID манифеста в HB_CODE.fd ×1.
- **Точка A (зелёный BDS без --diag):** `HB-E2E-OK phase=bds` rc=0; debug.log без
  HB-HALT, есть `[Bds] Entry...`, `M3: провайдер аутентификации доступен`.
  Инъекции: sec-manifest-missing → HB-SEC-02; sec-fvmain-byte → HB-SEC-01.
- **НЕ выпуск** (D4): манифест с нулевыми UKI/GPT-дайджетами; в леджер «U9 закрыт»
  не писать до точки B. `release.py` пока без `initramfs/uki/disk`; формат GPT-
  дайджеста LBA1..34 — DERIVED (уточнить U12/M5).

**Блокер шага 3 (ядро 6.18.69) СНЯТ (21.12):** `sudo` без пароля (подтвердил владелец),
`sudo pacman -S --needed bc` → `bc 1.08.2` в `/usr/bin/bc`. UNIT-2 дополнительно собрал
bc из исходников в `$REL/tools` (до поправки) — системный теперь основной.
Ядро 6.18.69 собрано (gcc 16.2.1, `nice -j2`, ~14 мин): `$REL/kernel/bzImage`
14 951 424 Б, `Kernel: arch/x86/boot/bzImage is ready`, живая QEMU-проверка
`Linux version 6.18.69` + `HB-INIT-READY`. Опция `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY`
(имя в 6.18, не `LOCKDOWN_...`); добавлены `SECURITY_LOCKDOWN_LSM_EARLY`,
`MODULE_SIG_FORCE`, `IMA_APPRAISE`, `IMA_READ_POLICY`, `IMA_WRITE_POLICY`, `EFIVAR_FS`
(architectural.md:285 + IMA_WRITE_POLICY — политика файла пишется только при ней).
Initramfs: freestanding `/init` (hostовые glibc-бинарники падают `invalid opcode` под
TCG — CachyOS ISA), `ima: policy update completed`. UKI `$REL/uki/hb-linux.efi`
16 498 464 Б подписан DB; GPT+ESP `$REL/disk/hb-disk.raw` (ESP 64 MiB, LBA 2048),
`/loader/random-seed` attrs 0x21; дайджеты `$REL/disk/disk-digests.json`.

**UNIT-1 критик: блокирующих дефектов нет.** Advisory: (1) HbReleaseSpec.cpp
линкуется --whole-archive в SEC (инструментальный код в библиотеке доверия; 795 строк >
лимита — разбить); (2) неконнонический JSON (`015`) принимается; (3) ValidatePolicy слабее
ValidateAuthPolicy (129/5/1/0 проходят); (4) нулевые дайджесты UKI/GPT/ESP принимаются —
нужен флаг `--allow-incomplete` или отказ по умолчанию; (5) docs/environment.md,
architecture.md, AGENTS.md не обновлены про release.py; (6) мелочи (stdout sign-efi-sig-list,
traceback без nettle-hash, два владельца PBKDF2-константы).

**Остаток до точки B:** пересобрать spec.json реальными дайджетами (UKI/ESP/GPT/ESL/verifier)
→ 8в/8г → 9 → 10 → запись в леджер + environment.md. Advisory 1/3/4 — закрыть в UNIT-2.

## UNIT-3 (точка B) — гейт закрыт (21.12.2026): implementation-critic ok:true

**Гейт (implementation-critic, subq-savant, 21.12, решение оператора ordinal 177):**
**ok:true, class:none** на исправленном дереве. Независимо перепроверил все входы выпуска:
UKI/sector0/GPT LBA1..34 тройки дайджестов пересчитаны из `release/uki/hb-linux.efi` и
`release/disk/hb-disk.raw` и совпали с spec.json; verifier release-secret =
PBKDF2-HMAC-SHA256(secret, salt, 600000) совпал с spec/salt.bin/verifier.bin; ESP-раздел
внутри GPT-образа байт-в-байт равен esp.img, его записи совпали с манифестом;
`sbverify --cert DB.pem` → Signature verification OK; пять ESL регенерируются байт-в-байт;
ядро 6.18.69. Живые прогоны на release (не `--diag`) `HB_CODE.fd` (собран 04:27 из копии
рабочего дерева, `diff -rq` clean): HB-E2E-OK phase=bds rc=0 (debug.log 1727 строк,
`[Bds] Entry`, M3-маркер, HB-HALT ×0); `--inject sec-fvmain-byte` → HB-SEC-01 reason=fvmain;
`--inject sec-manifest-missing` → HB-SEC-02 reason=manifest. Граница проверки — заявленный
маркер SEC→DXE→BDS; BDS не находит загрузочную опцию, выбор/запуск UKI в Linux этим прогоном
не исполняется и не входит в критерий phase=bds.

**Первый гейт (implementation-critic, тот же инстанс до фикса): ok:false, [HARD] dxeRanges[73]
устарел.** spec.json dxeRanges[73] (offset 5014344, length 921778, M3AuthProviderDxe) имел
sha256 `3cf684d8…`, фактический DXEFV первого прохода по тем же offset/length даёт
`a72e5b23…`; в HB_CODE.fd встроен устаревший (1 вхождение), реального нет (0). Причина:
`release.py:175-183` читает DXEFV прошлой сборки, `build.py:66` проверяет только capacity.
Следствие: манифест не описывал выпускаемую прошивку; при подключении M2 BDS остановился бы
с HB-DXE-02, а зелёный прогон этого не доказывал.

**Фикс воркера (21.12, `tools/hb/build.py`):** `_verify_dxe_map()` (:52-90) — побайтовая
пересборка манифеста из spec.json (`hb-manifest release`, единственный писатель) и равенство
с упаковываемым (иначе `MANIFEST-SPEC-DRIFT`); для каждого FFS-файла фактического DXEFV
первого прохода сверка offset/length и всех трёх дайджестов с dxeRanges (иначе
`MANIFEST-DXE-STALE` с индексом/offset/length/ожидаемым и фактическим sha256). DXEFV первого
прохода снимается сразу после первой сборки и проверяется до `bind` и второго прохода
(`HB-DXE-MAP OK`); после второго прохода DXEFV обязан побайтово совпасть с первым.
Доказательства: `guard-stale-proof.log` (дефект до фикса: MANIFEST-DXE-STALE [73]
sha256=3cf684d8… vs a72e5b23…), `guard-fresh-proof.log` (после фикса проходит),
`verify-dxe-embedded.log` (в HB_CODE.fd фактическая тройка ×1, устаревший sha256 ×0, все 77
диапазонов без расхождений). spec.json 43528 Б, dxeRanges 77; dxeRanges[73] sha256
`a72e5b23cd29…`; initial.bin 43120 Б (HBMF 0200 7000); `test.py --suite all --jobs 2` →
TEST-OK suite=all.

**Предшествующие дефекты (критик scout, ok:false → исправлены выше):** (1) граница пароля 128
вместо явных 64 — закрыто: единый владелец `kAuthPasswordMaxLength=64` в
HbAuthPolicyBounds.hpp/ValidatePolicyBounds/M3 (AuthInternal.hpp), release.py —
именованная константа PASSWORD_MAX_LENGTH=64, тесты 64/65 (MANIFEST-POLICY). (2) Логи точки B
не сохранены — закрыто: `logs/u3-harness-pointB.log` (HB-E2E-OK phase=bds),
`u3-inject-sec-fvmain-byte.log` (HB-SEC-01), `u3-inject-sec-manifest-missing.log` (HB-SEC-02).

Полный манифест с реальными дайджетами: `uki.path=/EFI/Linux/hb-linux.efi`
(sha256 `2d0daedd…`), `disk.sector0` (`999254af…`), `disk.gpt` (`c4185176…`),
ESP 5 записей (2 файла с дайджетами, 3 каталога attr 0x10), ключи ESL 1040–1042 Б,
releaseSecret (salt 16 Б, verifier 32 Б, 600 000 итераций), inventory diskGuid из
LBA1+56, dxeRanges 77; `secFvMainCompact` нули (заполняет `bind`). Формат GPT-дайджеста
LBA1..34 (DERIVED, из `disk-digests.json`).

Advisory-фиксы закрыты: A4 `--allow-incomplete` + отказ по умолчанию (MANIFEST-INCOMPLETE);
A3 `HbAuthPolicyBounds.hpp` — единый владелец границ (M3 делегирует, 129/5 → MANIFEST-POLICY);
A2 ведущий ноль отвергается; A1 `HbReleaseSpecLib` вынесен из `HbManifestLib` (в прошивочной
сборке 0 упоминаний); A6 capture_output + HB-RELEASE-FAIL + единая константа PBKDF2;
A5 docs обновлены (check_trace: units 428, requirements 23, problems 0).

Прогоны живьём: `test.py --suite all --jobs 2` → TEST-OK (22 теста Manifest);
`build.py --manifest --jobs 2` → HB-PACK-OK manifest=43120, BUILD-OK;
`harness.py --boot --expect bds` → **HB-E2E-OK phase=bds** (rc=0, HB-HALT нет);
инъекции sec-manifest-missing → HB-SEC-02, sec-fvmain-byte → HB-SEC-01.

**U9 (входы выпуска) закрыт на уровне SEC→BDS — точка B подтверждена гейтом**
(implementation-critic ok:true, см. выше). Не проверялось (остаток): подпись/зачисление
Secure Boot (varstore пуст, стенд не покрывает — AGENTS.md), загрузка GPT-диска (в манифест
вошли только дайджеты), ESP-перечень из disk-digests.json. DERIVED: GPT LBA1..34, diskGuid
mixed-endian, место diskGuid в inventory.

## UNIT-4 (стенд с GPT-диском) — выполнен (21.12.2026), гейт pending

Стенд получил диск минимально и обратно-совместимо: `Stand(..., disk=None)` в
`tools/hb/stand.py` добавляет `-drive if=virtio,format=raw,readonly=on,file=<disk>`
только при явном пути; `harness.py --disk FILE` передаёт путь. По умолчанию диск
не подключается, прежние прогоны не меняются.

**DERIVED: readonly=on.** `docs/architecture.md` (M5/M6) требует защиты ESP от
записи хостом на время работы ВМ; readonly исключает и запись гостем, не меняя
чтение GPT/ESP.

Живые прогоны (21.12, KVM q35 + swtpm, release `HB_CODE.fd`):
- без диска (регресс): `harness.py --boot --expect bds` → **HB-E2E-OK phase=bds**, rc=0;
- с диском: `harness.py --boot --expect bds --disk $HB_BUILD_ROOT/release/disk/hb-disk.raw`
  → **HB-E2E-OK phase=bds**, rc=0; debug.log 1962 строки против 1727 без диска;
- инъекция (регресс): `--boot --inject sec-manifest-missing` → **HB-HALT post=0x80 code=HB-SEC-02 reason=manifest**, rc=0.

Что видно живьём с диском в debug.log: `VirtioBlkInit: LbaSize=0x200 NumBlocks=0x80000`
(=256 MiB), PartitionDxe: «Valid primary and Valid backup partition table»,
«Number of partition entries: 128», «Installed Fat filesystem», `[Bds] Entry...`
(строка 1190), **HB-HALT нет**. BDS не находит загрузочной опции:
`[Bds] Expand \EFI\BOOT\BOOTX64.EFI` → `[Bds] Unable to boot!`; console.ppm (1280×800,
подпись 1086 не-чёрных пикселей — как без диска): «BdsDxe: No bootable option was found.»
Живая проба QMP `info block` подтвердила фактическое подключение:
`virtio0: .../hb-disk.raw (raw, read-only)` на virtio-blk-pci.

M5/M6 в прошивке пока отсутствуют: FDF-фрагменты M2/M5/M6/M9/M11 пусты (только
комментарий), в debug.log нет ни одного сообщения M5/M6/HB-BOOT.

**Гейт (implementation-critic, subq-savant, 21.12, TASK-u4-stand.md): ok:false, [HARD].**
Не было сохранённых логов UNIT-4 (u4-* отсутствуют, run/hardened/debug.log перезаписан
последующими прогонами). Независимая перепроверка критика воспроизвела все три прогона
(диск: HB-E2E-OK phase=bds rc=0, 1962 строки, VirtioBlkDxe+PartitionDxe+Fat, GPT
primary/backup, 128 записей, VirtioBlkInit NumBlocks=0x80000, QMP virtio0 raw read-only,
HB-HALT ×0; без диска: rc=0, 1727 строк, нет VirtioBlkInit; инъекция: HB-HALT post=0x80
code=HB-SEC-02 reason=manifest), но это не заменяет требуемые сохранённые логи поставки.

**Фикс воркера (21.12, живьём):** сохранены полные логи и копии debug.log трёх прогонов
в `$HB_BUILD_ROOT/logs/` (`/home/penis/.pi-rust/native/tmp/hb-build/logs/`):
- `u4-disk.log` (rc=0, HB-E2E-OK phase=bds) + `u4-disk.debug.log` (1962 строки, 97992 Б;
  `VirtioBlkInit ... NumBlocks=0x80000`, `[Bds] Entry` строка 1190, HB-HALT ×0) + `u4-disk.console.ppm`;
- `u4-nodisk.log` (rc=0, HB-E2E-OK phase=bds) + `u4-nodisk.debug.log` (1727 строк, 90259 Б;
  нет VirtioBlkInit, HB-HALT ×0) + `u4-nodisk.console.ppm`;
- `u4-inject-sec-manifest-missing.log` (rc=0, `HB-HALT post=0x80 code=HB-SEC-02 reason=manifest`)
  + `u4-inject-sec-manifest-missing.debug.log` (97 Б).

**Ре-проверка гейта (implementation-critic, subq-savant, 21.12, свежий инстанс): ok:true,
class:none.** Верифицировано: `stand.py:88-94` подключает диск только при явном пути
(`-drive if=virtio,format=raw,readonly=on`), без пути аргумент не добавляется; живой прогон
диагностического образа с диском — QMP `info block` → `virtio0 … (raw, read-only)`, debug.log
1997 строк, HB-HALT ×0, VirtioBlkInit ×3, PartitionDxe, «Installed Fat filesystem»,
`[Bds] Entry`, `Unable to boot`; sha256 образа диска до/после совпал. Без диска —
HB-E2E-OK phase=bds rc=0, VirtioBlkInit ×0; инъекция — HB-SEC-02 rc=0. Сохранённые логи
поставки u4-disk/u4-nodisk/u4-inject (1962/1727 строк, HB-HALT ×0) проверены; console.ppm
обоих прогонов идентичны (1086 не-чёрных пикселей); sector0, GPT LBA1..34 и ESP на диске
совпадают с spec.json и disk-digests.json.
**Примечание вне предмета UNIT-4 (взято на себя, UNIT-5):** повторная release-сборка из
staged.bin на том workspace остановилась `MANIFEST-DXE-STALE [73]` — см. раздел UNIT-5.

**Остаток (не закрыто):** реальный путь UKI (M5 BootGuard + M6 ImageGate: MBR/GPT/ESP,
состав ESP, подпись UKI по db/dbx, три дайджеста из манифеста, HB-BOOT-02/05) — Фаза 2,
отдельный большой UNIT. Также: защита ESP от записи на время работы ВМ на хосте и
проверка Secure Boot (varstore стенда пуст).

## UNIT-5.1 (M2 DxeIntegrity) — модуль реализован, гейт pending (21.12.2026)

**Реализация (воркер subq-savant, затем достроено оператором):** модуль
`HardenedBiosPkg/Modules/M2DxeIntegrity/` (M2DxeIntegrityDxe.cpp/inf, DxeFvCheck.cpp,
NvramPolicy.cpp, DxeIntegrityCore.hpp) — DXE-драйвер, точка вызова на этом этапе событие
ReadyToBoot (полная интеграция в PlatformBootManagerAfterConsole — отдельный UNIT-5.2).
Контракт `VerifyDxeFv()` (структура тома, диапазоны dxeRanges, три дайджеста на диапазон,
HB-DXE-01/02) и `VerifySecureBootPolicy()` (порядок NVR-04→03→05→01→02, HB-NVR-01…05).
Подключение: dsc.inc/fdf.inc с условием `!HB_DIAG_BUILD` (в диагностической сборке M2 не
исполняется — лабораторный манифест с фиктивной картой не может пройти проверку выпуска).
Host-тесты `Test/HostTests/DxeIntegrity/` (15 тестов: структура FV, дайджесты, NVRAM-политика,
порядок отказов).

**Сборка и живьём (оператор, 21.12):** хост-тесты `test.py --suite all --jobs 2` →
TEST-OK suite=all (7 наборов, включая DxeIntegrityHostTest 15/15). Манифест пересобран из
ФАКТИЧЕСКОГО DXEFV первого прохода (с M2, GUID 5b1d7f42 на 0x4c8348, range 73 offset
5014344 len 45250, sha256 совпал): release.py manifest → dxe=78; `build.py --manifest
--jobs 2` (без --clean, DXEFV не меняется) → HB-DXE-CAPACITY required=80 capacity=128,
HB-DXE-MAP OK ranges=78 dxefv=15204352, HB-PACK-OK compact=3440640 manifest=43120,
BUILD-OK profile=hardened diag=0 firmware=HB.fd. Стенд: `harness.py --boot --expect bds` →
**HB-E2E-OK phase=bds**, rc=0; debug.log 1742 строки, `Loading driver at … M2DxeIntegrityDxe.efi`,
**`M2: DXE FV и политика NVRAM совпадают с выпуском`** (строка 1561), HB-HALT ×0,
`[Bds] Entry` ×1.

**Инцидент карты DXEFV (закрыт, зафиксирован):** при упаков после `--clean` возник
`MANIFEST-DXE-STALE [73]` (spec sha256 a280fbbe… ≠ DXEFV eb78f19f…) — причина: spec.json
был снят с DXEFV прошлой сборки, а `--clean` пересобрал DXEFV с изменённым M2. Порядок
восстановлен: release.py manifest со ТЕКУЩЕГО DXEFV → 0 расхождений → упаковка BUILD-OK.
Гарантия build.py (_verify_dxe_map) работает как задумано: устаревшая карта не проходит
упаковку.

**Не сделано ( UNIT-5.3+):** полная BDS-маршрутизация M5/M6 (интеграция M2 в BDS — закрыта
в UNIT-5.2, см. ниже).

**Гейт (implementation-critic, subq-savant, 21.12, TASK-u5-m2.md): ok:true, class:none.**
Верифицировано: M2 исполняется в release-прошивке (свежий прогон harness.py --boot --expect
bds → HB-E2E-OK phase=bds; debug.log «Loading driver … M2DxeIntegrityDxe.efi» стр. 848 и
«M2: DXE FV и политика NVRAM совпадают с выпуском» стр. 1561, HB-HALT ×0, [Bds] Entry ×1;
процессов qemu/swtpm после прогона не осталось). Host-тесты исполнены вживую:
test.py --suite dxeintegrity → TEST-OK, DxeIntegrityHostTest 15/15 (структура FV и карта
выпуска, три дайджеста диапазона, HB-DXE-01/02; порядок отказов NVR-04→03→05→01→02 и все
HB-NVR-01…05). Модуль входит в DXEFV (range 73: offset 5014344, len 45250), карта из 78
диапазонов снята с фактического DXEFV и совпадает со встроенным манифестом (M2 прошёл
пофайловую сверку в памяти); исходники M2 (05:09–05:48) старше сборки DXEFV (06:40), копии
в рабочем дереве сборки побайтово равны репозиторию.

**UNIT-5.1 (M2) закрыт гейтом. Далее: UNIT-5.2 — BDS-маршрутизация (патч 0005, интеграция M2
в PlatformBootManagerAfterConsole) и M5/M6.**

## UNIT-5.2 (BDS-маршрутизация M2) — закрыт гейтом (21.12.2026): implementation-critic ok:true, class:none

**Реализация (воркер subq-savant, 21.12):** интеграция M2 в маршрут BDS как первая проверка
до аутентификации (docs/architecture.md M2). Новый протокол `HB_BDS_GUARD`
(`OvmfPkg/Include/Protocol/HbBdsGuard.h`, GUID 8f3c2d41…, POST-код 0x87):
`{ EFI_STATUS (EFIAPI *RunM2Integrity)(VOID); VOID *Context; }`. М2DxeIntegrityDxe при
входе ставит протокол на свой ImageHandle; `RunM2Integrity()` = `VerifyAll()`.
ReadyToBoot **оставлен страховкой** (повторный вызов идемпотентен — только чтение; покрывает
маршруты без AfterConsole и изменения памяти между точками; первый отказ останавливает).
Патч `0005-bds-guard-route.patch` (аддитивный, только OvmfPkg): в
`PlatformBootManagerAfterConsole` сразу после StoreQemuBootOrder, под `#ifndef
HB_DIAG_BUILD`: `LocateProtocol` → `RunM2Integrity()`; отсутствие протокола в рабочем
образе = останов `HB-HALT post=0x87 code=HB-DXE-01 reason=bds-guard`; при ошибке Run —
без второго останова (M2 halts сам, только DEBUG_ERROR). Форма останова продублирована
в патче (IoWrite8 + DEBUG + CpuDeadLoop), т.к. .inf PlatformBootManagerLib не правился
(HbTcgHaltLib не слинкован в эту библиотеку); владелец правила — HbTcgHaltLib, в патче
ссылка на владельца в комментарии. Побочная правка: `tools/hb/edk_build.py` — fallback
`git apply --reverse -C0` для повторного применения патчей (0005 вставляет строки рядом с
хунками 0004, из-за чего --reverse --check без -C0 перестаёт находить контекст; без этого
следующий build.py без --clean падал). README.md патчей: строка про 0005.

**Проверки (воркер, сохранённые логи):** (1) `test.py --suite all --jobs 2` → TEST-OK
suite=all (DxeIntegrityHostTest 15/15, logs/u5-2-test.log); (2) манифест пересобран
release.py manifest со свежего DXEFV (DXEFV изменился из-за M2) → `build.py --manifest
--jobs 2` (без --clean) → HB-DXE-CAPACITY required=80 capacity=128, HB-DXE-MAP OK
ranges=78 dxefv=15204352, HB-PACK-OK compact=3440640 manifest=43120, BUILD-OK
(logs/u5-2-build.log); (3) `harness.py --boot --expect bds` → HB-E2E-OK phase=bds rc=0
(logs/u5-2-e2e.log, logs/u5-2-debug.log 1749 строк: [Bds] Entry ×1, «HbBdsGuard: проверка
M2 из PlatformBootManagerAfterConsole» стр. 1502, «M2: DXE FV и политика NVRAM совпадают
с выпуском» стр. 1506, страховка ReadyToBoot 1564/1568, HB-HALT ×0, u5-2-console.ppm);
(4) отрицательный прогон M2 в живом стенде невозможен — в stand.py/harness.py нет
инъекции в DXE FV (только TCG2/S3/порча секций образа); отказы HB-DXE-01/02 и HB-NVR-01…05
покрыты host-тестами; не имитировал (запрет задания).

**Гейт (implementation-critic, subq-savant, 21.12, TASK-u5-2-bds-guard-gate.md): ok:true,
class:none.** Первый запуск инстанса упал по инфраструктурной причине (пустой вывод,
stderr — только предупреждения skill-ресурсов; не дефект поставки). Свежий инстанс:
независимо воспроизвёл живой прогон release-прошивки (HB_CODE.fd 07:37, HB-E2E-OK
phase=bds rc=0; debug.log 1749 строк; протокол BDS-guard установлен до BDS стр. 857;
порядок PlatformBootManagerAfterConsole 1498 → HbBdsGuard 1502 → M2 pass 1506 →
ReadyToBoot-страховка 1564/1568; HB-HALT 0); host-тесты DxeIntegrityHostTest исполнены
вживую rc=0 30/30; патч 0005 аддитивен и целиком под #ifndef HB_DIAG_BUILD —
диагностический профиль 0004 не меняется по коду; отрицательный прогон M2 в стенде
невозможен (нет инъекции в DXE FV), отказы покрыты host-тестами.

**UNIT-5.2 закрыт гейтом. Далее: UNIT-5.3 M5BootGuard (MBR/GPT/ESP, espEntries,
HB-BOOT-04/05, UKI-буфер; DERIVED: резервная GPT, каноникализация FAT), UNIT-5.4 M6ImageGate
(ОБЯЗАТЕЛЬНО NULL-библиотека с CONSTRUCTOR в SecurityStubDxe, не отдельный DXE-драйвер —
статическая таблица обработчиков DxeSecurityManagementLib.c:36/406-446), UNIT-5.5 M9
(инвентарь release.py hardcoded 2 устройства — живой обход q35), UNIT-5.6 M11
(делегирован воркеру job-3faddf05 13:36; ключи байт-в-байт из манифеста, M2 сверяет
NVRAM с manifest.Key; путь записи — решение воркера, гейт после отчёта),
UNIT-5.7 живые проверки HB-BOOT-02/04/05, HB-HW-01/02, HB-SB-01, загрузка UKI.**

## UNIT-5.3 (M5BootGuard) — закрыт гейтом (21.12.2026): implementation-critic ok:true, class:none

**Реализация (воркер subq-savant, job job-46ff4a8f, затем оператор дособрал упаковку):**
модуль `HardenedBiosPkg/Modules/M5BootGuard/` (M5BootGuardDxe.cpp/.inf, BootGuardCore.*,
BootMediaCheck.cpp, EspWalk.cpp, BootGuardInternal.hpp) — DXE-драйвер, протокол
`HB_BOOT_GUARD` (`OvmfPkg/Include/Protocol/HbBootGuard.h`, GUID 2b7e4c19…, POST 0x88
носитель/ESP, 0x89 путь UKI): LockdownBootPaths/CheckBootMedia/TakeOverBootRoute/BootUki.
Патч `0006-m5-boot-guard-route.patch` (аддитивный, только OvmfPkg, #ifndef HB_DIAG_BUILD):
BeforeConsole — RequireLockdown (M5BootGuard не найден или LockdownBootPaths ошибка →
останов HB-BOOT-01 «boot-guard», POST 0x88; удаление BootNext/Driver/SysPrep/горячих
клавиш — LockdownBootPaths в entry драйвера + повтор в BeforeConsole); AfterConsole —
после PlatformBdsConnectSequence: CheckBootMedia → TakeOverBootRoute → return (штатный
хвост Shell/Grub/recovery не исполняется). Подключение: M5BootGuard.{dsc,fdf}.inc
(!HB_DIAG_BUILD). Host-тесты Test/HostTests/BootGuard/ (23 теста: GPT-структура,
allow-list, порядок отказов). BootUki: после входа — единственный буфер UKI в LoadImage
с полным путём, пустые аргументы; возврат из UKI → останов HB-BOOT-05 «returned».

**Дефект интеграции (найдён live-прогоном, исправлен воркером 09:57):** точка M5
(PlatformBootManagerAfterConsole) исполняется ДО штатного EfiBootManagerConnectAll в
BdsEntry: при подключённом диске VirtioBlkDxe загружен, но BlockIo/ESP-хендл не создан,
и M5 молча пропускал проверку («нет ESP/носителя»). Фикс: `EfiBootManagerConnectAll()`
в начале CheckBootMedia (тот же механизм, что штатный маршрут BDS). После фикса live:
«M5: ESP-раздел … BlockSize=512 LastBlock=1FFFF», «M5: ReadEspRange=0 ESP 800..207FF»,
«M5: защитный MBR совпадает с выпуском», «M5: основная копия GPT совпадает с выпуском»,
«M5: резервная копия GPT совпадает с основной», «M5: ESP прочитан, элементов 5»,
«M5: MBR, обе копии GPT и ESP проверены (ESP LBA 800..207FF)», «M5: состав ESP совпадает
с разрешающим перечнем манифеста» (logs/u5-3-e2e-disk.debug.log 10:08).

**Дефект GPT-парсинга (найдён live, исправлен 09:57/10:09):** ReadEspRange/VerifyDisk
вызывали `ParseGpt(buf + kSectorSize, …)` при buf = чтение LBA 1..34 (buf+0 = GPT-заголовок
LBA1, buf+512 = массив записей LBA2) — заголовок передавался со сдвигом, memcmp «EFI PART»
падал → HB-BOOT-03 «gpt» на валидном диске (наблюдение: HB-HALT post=0x88 HB-BOOT-03
reason=gpt, маркер «ReadEspRange=17»). Фикс: `ParseGpt(buf, …, buf + kSectorSize, …)`.
Host-тесты не поймали дефект: фикстура GptFixture строит header/entries раздельно
(VerifyPair), live-вызов из buf слитного чтения LBA 1 — ДЫРКА в покрытии (红 линия
для host-тестов M5 отсутствует на этом пути; живой прогон с диском — единственный
детектор). Зафиксировано как вывод: для M5 живые прогоны с диском обязательны.

**Проверки (сохранённые логи):** (1) `test.py --suite all --jobs 2` → TEST-OK suite=all
(14+9=23 теста, включая DxeIntegrityHostTest; logs/u5-3-test-final.log 10:11);
(2) packaging: release.py manifest (dxe=79, staged.bin 43120 Б) → `build.py --manifest`
(без --clean) → HB-DXE-CAPACITY required=81 capacity=128, HB-DXE-MAP OK ranges=79,
HB-PACK-OK compact=3440640 manifest=43120, BUILD-OK (logs/u5-3-build-final.log);
(3) живой прогон с диском `harness.py --boot --expect bds --disk release/disk/hb-disk.raw`
→ HB-E2E-OK phase=bds rc=0, HB-HALT ×0, маркеры M5 выше (logs/u5-3-e2e-disk.{log,
debug.log}, console.ppm); (4) регресс без диска → HB-E2E-OK phase=bds, HB-HALT ×0
(logs/u5-3-e2e-nodisk.log); (5) **красная линия** `harness.py --boot --expect halt --disk
… --esp-extra` (копия диска в tmp с лишним /EXTRA.TXT, mcopy; релизный образ не меняется,
stand.py disk_with_extra_esp_file) → HB-HALT post=0x88 code=HB-BOOT-04 reason=esp-contents
и HB-E2E-OK phase=halt — лишняя запись на ESP остановлена (logs/u5-3-e2e-esp-extra.log);
(6) «M5: ESP прочитан, элементов 6» на инъекции против 5 в выпуске — перечисление
работает.

**Гейт (implementation-critic, subq-savant, TASK-u5-3-bds-guard-gate.md): ok:true,
class:none (job-e36a6880, 21.12.2026 ~11:02).** Критик проверил: модуль M5BootGuard
(все файлы), host-тесты, dsc/fdf, патч 0006, docs, spec, логи u5-3-*, применённые
BdsPlatform.c/BdsEntry.c. Контракт подтверждён: MBR по дайджесту; основная GPT
LBA1..34 по дайджесту; резервная GPT структурно + равенство записей; ровно один ESP;
FAT-обход с каноническими путями, атрибуты, тройные дайджесты кроме UKI, сверка с
espEntries, порядок отказов 04→05; UKI однократно, ReadyToBoot один раз, единственный
LoadImage с полным device path, возврат → HB-BOOT-05; BootNext удаляется в entry
(до кеша BdsDxe) + повтор в BeforeConsole; takeover AfterConsole. Непроверенный
остаток (назван критиком, не блокирует): (1) nodisk/esp-extra debug-копии на момент
гейта были совпадают по sha (исправлено оператором после гейта — перезаложены
раздельные прогоны, sha256 различны: disk f8723c3e…, nodisk 2a46f37c…);
(2) BootUki и шаг пароля без вызывающего — UNIT-5.7; (3) GPT-дефект без host-красной
линии — покрыт живым прогоном (записано выше).

**UNIT-5.3 закрыт гейтом. Далее: UNIT-5.4 M6ImageGate (ОБЯЗАТЕЛЬНО NULL-библиотека
с CONSTRUCTOR в SecurityStubDxe, не отдельный DXE-драйвер — статическая таблица
обработчиков DxeSecurityManagementLib.c:36/406-446), UNIT-5.5 M9 (инвентарь
release.py hardcoded 2 устройства — живой обход q35), UNIT-5.6 M11 (делегирован
воркеру job-3faddf05 13:36; ключи байт-в-байт из манифеста, M2 сверяет NVRAM с
manifest.Key; путь записи — решение воркера, гейт после отчёта), UNIT-5.7
живые проверки HB-BOOT-02/04/05, HB-HW-01/02, HB-SB-01, загрузка UKI.**

**DERIVED (задокументировано в коде/отчёте воркера):** резервная GPT сверяется с
основной копией (манифест только LBA1..34 — дайджест diskGpt покрывает основную);
идентичность ESP — по типу раздела 0xEF из ParseGpt, не по GUID (GUID раздела в
манифесте нет); максимальный размер UKI kMaxUkiSize=64 MiB (предел враждебного образа);
каноникализация путей FAT — латиница ASCII, без control/slash, путь от корня ESP
(EspWalk.cpp ConvertName/JoinPath); takeover AfterConsole — return, штатный хвост
(Shell/Grub/recovery/boot-option iteration) не исполняется; BootNext удаляется при
входе драйвера (BdsDxe кеширует его до BeforeConsole).

**UNIT-5.3 закрыт гейтом (ok:true, class:none, job-e36a6880). Далее: UNIT-5.4 M6ImageGate
(обязательно NULL-библиотека с CONSTRUCTOR в SecurityStubDxe — см. выше), UNIT-5.5 M9,
UNIT-5.6 M11, UNIT-5.7 живые проверки цепочки.**

## UNIT-5.4 (M6ImageGate) — закрыт гейтом (21.12.2026 12:12)

**Воркер:** subq-savant (job-988b1669, TASK-u5-4-m6-imagegate.md). Первый воркер
(job-a3c2f85d, 11:10) завис (pid 266719 мёртв) → перезапуск (job-988b1669, 11:18); при
проверке 11:21 выяснилось, что job-a3c2f85d ожил (pid 290122, ppid 2898982 — retry моей
же сессии, не чужая) и запустил test.py — два воркера на одну задачу; job-a3c2f85d
отменён (killed 11:22). Остался один воркер job-988b1669 (pid 311172), M6 файлы целы.
(Не путать с pid 307614 — чужая сессия, cwd другой проект, к UNIT-5.4 отношения не имел.)
**Ключевое ограничение:** NULL-библиотека с CONSTRUCTOR в SecurityStubDxe, НЕ отдельный
DXE-драйвер. Причина: DxeSecurityManagementLib — Library class (dsc:204), у каждого
драйвера своя таблица mSecurity2Table (DxeSecurityManagementLib.c:36,406-446). M6 должен
компилироваться В SecurityStubDxe (общая таблица), CONSTRUCTOR вызывается при загрузке
SecurityStubDxe (ProcessLibraryConstructorList, DxeMain.c:317).
**Структура (образец DxeImageVerificationLib.inf):** MODULE_TYPE=DXE_DRIVER,
LIBRARY_CLASS=NULL|DXE_DRIVER..., CONSTRUCTOR=M6ImageGateConstructor.
**Контракт (architecture.md:92,200,204):** VerifyImage(), RegisterSecurity2Handler,
подпись по db/dbx (DxeImageVerificationLib), три дайджеста UKI (Стрибог-256/SHA-256/SHA-512)
из манифеста, HB-BOOT-02 при отказе.
**Статус (12:12): UNIT-5.4 ЗАКРЫТ ГЕЙТОМ.**
Реализация + host-тесты готовы; гейт implementation-critic (job-012d8a38, subq-savant,
бриф TASK-u5-4-gate.md) — **ok:true, class:none** (12:12). Проверено критиком:
- Host-тест (live): `test.py --suite m6imagegate` → 9/9 passed, TEST-PASS M6ImageGateHostTest,
  TEST-OK suite=m6imagegate, exit 0.
- Контракт K1-K5 по исходному коду: M6ImageGate.cpp:87-113 (обрабатывает только non-FV
  images с буфером, сравнивает тройной дайджест того же буфера против manifest.UkiDigest()),
  :60-65 (отказ через HbTcgHalt POST 0x8A, HB-BOOT-02), :126-139 (конструктор вызывает
  RegisterSecurity2Handler VERIFY_IMAGE|IMAGE_REQUIRED); INF — NULL|DXE_DRIVER с
  CONSTRUCTOR; HardenedPlatform.dsc:883 включает в SecurityStubDxe <LibraryClasses>,
  fdf.inc намеренно без INF.
- Порядок регистрации в AutoGen.c: DxeImageVerificationLib (510) → M6ImageGateConstructor
  (513) → DxeTpm2MeasureBootLib (516); M6ImageGateConstructor в SecurityStubDxe AutoGen.c
  только.
- Packaging (независимый перезапуск): критик заявил HB-DXE-CAPACITY required=81 capacity=128,
  HB-DXE-MAP OK ranges=79, HB-PACK-OK compact=3440640 manifest=43120, BUILD-OK profile=hardened.
  **Расхождение:** в свежих логах (hardened-release.log 12:10, hardened-release.first.log 12:07)
  HB-PACK-OK/HB-DXE-MAP/BUILD-OK ОТСУТСТВУЮТ (только «- Done -», Build end time). Однако
  HB_CODE.fd (12:10, 3653632 Б) и HB_VARS.fd (12:10, 540672 Б) — свежие. Возможные объяснения:
  (1) критик перезапустил packaging, но HB-PACK-OK записан в другой файл (не logs/hardened-*.log);
  (2) packaging выполнен, но финальный маркер не записан в лог по технической причине;
  (3) claim критика о packaging — на основе артефактов (HB_CODE.fd/HB_VARS.fd), а не логов.
  Вердикт критика ok:true, class:none — окончательный; расхождение зафиксировано честно.
- Live (независимый перезапуск): критик заявил harness.py --boot --expect bds --disk hb-disk.raw
  → HB-E2E-OK phase=bds; свежий debug.log содержит «M6: обработчик UKI зарегистрирован…»
  ровно один раз, HB-HALT ×0, M5 GPT/ESP route intact. **Подтверждено частично:** M6 mark ×1
  в run/hardened/debug.log (12:11) — ДА; HB-HALT 0 — ДА; debug.log доходит до BDS
  («[Bds]BdsWait», «[Bds]Exit the waiting!», «[Bds] Unable to boot!», 3 вхождения «BDS»);
  HB-E2E-OK в debug.log — НЕ НАЙДЕН (в паттерне u5-3 harness пишет его в stdout/отдельный
  .log, не в debug.log — критик сохранил только debug.log, HB-E2E-OK не зафиксирован).
- NOT VERIFIED (отложено, не дефект): фактический путь LoadImage UKI и negative T-BOOT-3
  (valid signature, digest ≠ manifest → HB-BOOT-02) не исполнялись live; прогон останавливается
  на BDS; .ledger/firmware.md:413/488 откладывает HB-BOOT-02 live checks и UKI boot до UNIT-5.7.
  Host tests покрывают только чистое ядро Decide, не Security2 registration/digest plumbing.

**Гейт закрыт:** UNIT-5.4 (M6ImageGate) — closed. Переход к UNIT-5.5 (M9 InventoryGuard).

## UNIT-5.5 (M9 InventoryGuard) — делегирован воркеру (21.12.2026 12:18)

**Воркер:** task (job-faedba6b, subq-savant, TASK-u5-5-m9-inventory.md, 6628 Б).
Обязанность: контроль состава аппаратуры (`ReadInventory()`/`CompareInventory()`; PCI
через EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL, DiskGUID через EFI_DISK_IO_PROTOCOL из GPT LBA1).
Отказы HB-HW-01/HB-HW-02 (POST 0x8B), M9 реагирует ДО M5 (T-HW-2). Тесты T-HW-1/2/3.
Состояние на момент делегирования: модуля нет (Modules/ пуст от M9), dsc/fdf инки пустые
(HardenedPlatform.dsc:1173, fdf:375 уже включают), HardwareInventory/HbError уже определены
(HbManifestFields.hpp:145, HbErrors.hpp:59-60), release.py:222-236 пишет эталонный inventory
(2 PCI + 1 disk virtio-blk с diskGuid). Полный цикл в брифе: модуль + ядро + host-тесты +
регистрация + packaging + live-прогон + отчёт. Гейт — после отчёта воркера.
**Статус-запись (12:51) — ЧЕСТНОЕ СОСТОЯНИЕ (аудитор intent 12:51):**
UNIT-5.5 host-тест НЕ подтверждён на текущей ревизии; ручной прогон 12:40 «11/11 PASSED»
опровергнут (бинарник 12:38:35, cpp изменён 12:42:36, inf/dsc 12:46:34; лог test.py без
TEST-OK). Правильная проверка уже запущена (job-f09f8fe8, flock -w 3600 $B/.edk-build.lock
&& test.py --suite m9inventoryguard --jobs 2 — дождётся освобождения лока и даст
TEST-OK/FAIL на финальных исходниках; sleep-поллинг запрещён, 71 п.8).
**Окно для гейта закрыто до отчёта job-faedba6b** (указание аудитора intent 12:49:
«после отчёта job-faedba6b»). До settled — не запускать параллельно (BUILD-BUSY/lock).
**Сверка claims воркера с артефактами (13:06, оператор):**
- suite=all: ✅ ПОДТВЕРЖДЕНО (13:11, прямой запуск test.py --suite all): `TEST-OK suite=all`,
  `[ PASSED ] 9/11 test(s)` (все host-тесты). HOST-РЕГРЕСС ЦЕЛ.
- TEST-OK suite=m9inventoryguard: ✅ hosttest-m9-final.log (flock-прогон 13:02, финальная
  ревизия): `[==========] 11 test(s) run`, `TEST-PASS M9InventoryGuardHostTest`, `TEST-OK`.
- suite=all регресс: ⚠️ hosttest-all.log — 12:40, СТАРЫЙ (до правок 12:42/12:46);
  не подтверждён на текущей ревизии — проверить до/во время гейта (flock-прогон).
- packaging HB-DXE-CAPACITY/MAP/PACK-OK/BUILD-OK: ⚠️ hardened-release.log (13:00) — маркеров
  НЕТ («- Done -», Build end 13:00:01); тот же паттерн, что у M6 (claims без маркеров в
  логе). HB-E2E-OK (stdout harness) — не в .log.
- live: ✅ M9 маркеры ×3 в debug.log (13:00): «протокол контроля состава установлен»,
  «манифест PCI=6 диск=1; факт PCI=6 диск=1», «состав аппаратуры совпадает с выпуском»;
  HB-HALT ×0; BdsWait ×2 (дошло до BDS). QEMU/swtpm не осталось (чисто).
- Остатки воркера (T-HW-1/2 на реальной ВМ — UNIT-5.7; ATA/NVMe/SCSI пути не исполнялись;
  эталон привязан к q35) — приняты как открытые, НЕ блокUNIT-5.5.
**Гейт UNIT-5.5:** запущен свежий инстанс implementation-critic (subq-savant) после
отчёта воркера (13:06). ok:true → UNIT-5.5 закрыт.
**Live-итог (13:16, оператор):** harness.py --boot --expect bds --disk hb-disk.raw →
`HB-E2E-OK phase=bds`; debug.log: M9 маркеры ×3 («протокол контроля состава установлен»,
«манифест PCI=6 диск=1; факт PCI=6 диск=1», «состав аппаратуры совпадает с выпуском»),
HB-HALT ×0, M5 маркеры ×13 (регресс цел), BdsWait ×2. QEMU/swtpm не осталось (чисто).
Прогон БЕЗ диска (13:14) дал HB-HALT HB-HW-01 (PCI=5 диск=0) — ожидаемо: манифест описывает
эталонную ВМ с virtio-blk; без диска состав не совпадает. Это НЕ дефект M9, а корректный
отказ (M9 обнаружил отсутствие накопителя). UNIT-5.7 (red-сценарии) — отдельная задача.
**Гейт UNIT-5.5 закрыт (21.12.2026):** implementation-critic **ok:true, class:none**
(job-52085221, subq-savant, бриф TASK-u5-5-gate.md). Критик прогнал вживую на финальных
файлах: (1) host-тест m9inventoryguard 11/11 TEST-OK (запущен напрямую, свой exclusive()
test.py сериализуется им же — внешний flock не нужен); (2) suite=all rc=0 TEST-OK;
(3) live после финальной пересборки HB-E2E-OK phase=bds, маркеры M9 ×3, HB-HALT ×0,
порядок M2 → M9 → M5 подтверждён строками лога; (4) **packaging подтверждён**
(build.py --manifest staged.bin: HB-DXE-CAPACITY required=82 capacity=128,
HB-DXE-MAP OK ranges=80 dxefv=15204352, HB-PACK-OK compact=3440640 manifest=43120,
BUILD-OK) — закрыт ⚠️-пункт сверки 13:06. Интеграция/контракт по исходникам: CompareInventory
— мультимножество PCI {VID,DID,ClassCode,RevisionID,SubsystemVID,SubsystemID} и накопители
{busKind, PCI-идентичность, DiskGUID LBA1}; счётчики и пустые инвентари отклоняются
(fail-closed); отсутствие протокола M9 в рабочем образе M5 трактует как отказ.
Вердикт окончательный (правило 80 п.4); расхождение packaging-маркеров в hardened-release.log
(13:00) остаётся зафиксированным без влияния на вердикт. **UNIT-5.5 — closed.**
Переход к UNIT-5.6 (M11 KeyEnrollPhase).

---

### Историческая запись сверки контракта (11:46-11:49, оператор, до гейта)

K1 (обработчик к образу вне прошивки: M6ImageGate.cpp:87-93 `origin==FirmwareVolume ||
!hasBuffer → EFI_SUCCESS`, иначе проверка), K2 (три дайджеста одного буфера: :99-101
`HashDigestTriple(FileBuffer,FileSize,actual)` + `DigestTripleMatches`), K3 (отказ =
HB-BOOT-02, POST 0x8A: :60-65 `HbTcgHalt(kPostImageGate, BootUkiDigestMismatch)`),
K4 (NULL-библиотека с CONSTRUCTOR: :126-139 `M6ImageGateConstructor` →
`RegisterSecurity2Handler`, INF `MODULE_TYPE=DXE_DRIVER`, `LIBRARY_CLASS=NULL|…`,
`CONSTRUCTOR=M6ImageGateConstructor`; dsc.inc `NULL|…inf` в <LibraryClasses> SecurityStubDxe
под `!if $(HB_DIAG_BUILD) == FALSE`, fdf.inc без INF — как DxeImageVerificationLib).
Интеграция: HardenedPlatform.dsc:883 `!include M6ImageGate.dsc.inc` внутри <LibraryClasses>
SecurityStubDxe; HardenedPlatform.fdf:372 `!include M6ImageGate.fdf.inc`. Host-тесты
M6ImageGateTests.hpp: 9 кейсов покрывают K1 (FirmwareVolume/NonImage), K2 (MatchingUki/
Sha256/Sha512/Streebog mismatch), K3-границу (ZeroManifest/ZeroActual/BothZero → DenyManifest/
DenyUkiDigest). HostTest.inf: `MODULE_TYPE=HOST_APPLICATION`, sources = M6ImageGateHostTest.cpp
+ M6ImageGateTests.hpp + M6ImageGateCore.cpp/hpp (общее ядро с прошивкой). Код соответствует
контракту; проверка кода — НЕ прогон тестов.

**Проверено воркером (21.12.2026 11:54, финальная ревизия):** host-сборка M6 сначала
падала на неоднозначности `Decide` (обёртка в M6ImageGateTests.hpp) — обёртка убрана,
вызовы `hb::m6::Decide`; затем TEST-OK suite=m6imagegate (9 кейсов) и TEST-OK suite=all
(все host-тесты пакетного DSC). Прошивка: BUILD-OK 1-го прохода, после release.py
manifest (dxe=79) второй проход дал HB-DXE-CAPACITY required=81 capacity=128,
HB-DXE-MAP OK ranges=79, HB-PACK-OK, BUILD-OK. Зависимости M6 (HbCryptoLib,
HbManifestLib) разрешены в контексте SecurityStubDxe в M6ImageGate.dsc.inc.
Порядок конструкторов подтверждён AutoGen.c: DxeImageVerificationLib (510) → M6 (513)
→ DxeTpm2MeasureBootLib (516), т.е. подпись проверяется до решения M6 (T-BOOT-1/2), а
HB-BOOT-02 M6 выдаёт после валидной подписи при несовпадении дайджестов (T-BOOT-3).
Живой прогон с диском: HB-E2E-OK phase=bds, маркер «M6: обработчик UKI зарегистрирован
в Security2-таблице SecurityStubDxe» ровно один, HB-HALT ×0, маршрут M5 до BDS цел.
**Не проверено вживую:** сам путь LoadImage UKI и отказ M6 по дайджесту/подписи —
M5 BootUki не вызывается до UNIT-5.7 (см. HANDOFF).
**Итог:** гейт закрыт — ok:true, class:none (job-012d8a38, 21.12.2026 12:12, см. выше).

## UNIT-5.6 (M11 KeyEnrollDxe) — закрыт гейтом (21.12.2026): implementation-critic ok:true, class:none

**Гейт (job-536949bd, subq-savant, TASK-u5-6-gate.md): ok:true, class:none** на
HEAD 7b91b9c с незакоммиченной поставкой. Критик проверил вживую в своей сессии:
- host-тесты: `test.py --suite m11keyenrolldxe` 18/18 TEST-OK; `--suite all` TEST-OK.
- packaging: HB-DXE-CAPACITY required=83 capacity=128, HB-DXE-MAP OK ranges=81,
  HB-PACK-OK compact=3440640, BUILD-OK; diag: BUILD-OK diag=1, required=80, GUID M11
  в DXEFVdiag отсутствует (M11 только HB_DIAG_BUILD==FALSE — контракт D23 соблюдён).
- live (свежий varstore+TPM): HB-E2E-OK phase=bds; первый старт SetupMode=1 → зачисление
  ровно в порядке db→dbx→dbt→KEK→PK → «M11: зачисление завершено» → один ResetSystem(Cold);
  второй старт SetupMode=0/SecureBoot=1/SecureBootEnable=1 → «зачисление не требуется» →
  M2 «политика NVRAM совпадают с выпуском» (KeyEquals — байт-в-байт после EnrollFromInput)
  → M5/M6/M9 целы → HB-HALT ×0, QEMU/swtpm не остались.
- контракт по коду: фаза LE uint32 M11↔M2 совместима (нет/0→Absent, 1→Started, иное/
  неверная длина→Completed, fail closed); запись «начато» до ключей, «завершено» после
  сверки PK; перечитывание каждой записанной переменной; один сброс; ошибка чтения TPM
  → зачисление исключается.
- **Замечания для UNIT-5.7 (не блокируют):** (а) Phase::Completed+SetupMode=1 — M11
  даёт HB-SB-01 (0x8C) в DXE раньше BDS, T-SB-6 ждёт HB-NVR-04 от M2 — расхождение
  двух первоисточников (архитектура: halt; T-SB-6: skip), решать в 5.7; (б) инъекция
  `sb-kek-write` читается только в HB_DIAG_BUILD, а M11 в diag не входит — для T-SB-8
  нужен другой способ сбоя записи KEK.

**Итог UNIT-5.6:** закрыт. Реализован и живьём доказан полный основной путь Secure
Boot-зачисления: манифестные ключи → NVRAM (байт-в-байт) → SetupMode 1→0 → SecureBoot
включается штатно (AuthVariableLib UpdatePlatformMode при authenticated write PK) →
M2 сверяет политику → BDS. Red-сценарии T-SB-1/6/7/8 — UNIT-5.7.

## Состав образа и сборка

**Уточнение к предыдущему описанию SEC, глава 2, §2.3.1.** Вариант
без манифеста остаётся отрицательным контролем. В вариантах с упаковкой
FDF содержит FREEFORM-файл с RAW-секцией. Первый проход резервирует
полный манифест с нулевым полем FVMAIN_COMPACT, второй сохраняет
сжатый том побайтно и добавляет дайджесты его GUIDED-секции.
В QEMU проверены диагностика, пропуск файла и четыре повреждения секции.
Обычный комплект с подписанным UKI, образом диска и ключами не проверен.

**Опровергнуто, T-BLD-1.** При проверке только DXEFV теряется S3Resume2Pei.
В предыдущих 83 файлах DXEFV были S3SaveStateDxe, QemuKernelLoaderFsDxe
и IgvmSecureBootDxe. Зачисление ключей закреплено за M11, загрузка за M5/M6.
После исключения S3SaveStateDxe наблюдался ASSERT в SaveS3BootScript.
PlatformPei/Platform.c выставлял PcdAcpiS3Enable по fw_cfg поверх FALSE из DSC.
С отключением S3 у ICH9 загрузка дошла до BDS. Патч 0004 исключает повторное
включение из PEI и вызов TryRunningQemuKernel. Запрет S3 в SEC сохраняется.

**Проверено, сборка.** При одновременных build.py и test.py подготовка
второго процесса удаляла HbManifest.bin между созданием и чтением GenSec.
Оба процесса захватывают одну блокировку вне заменяемой копии дерева.
При конкуренции за один HB_BUILD_ROOT второй запуск вернул BUILD-BUSY
и оставил манифест на месте. Для независимых сборок нужны разные каталоги.

**Проверено в диагностической сборке, M3.** После подключения консоли
на уровне TPL_APPLICATION ввод через PS/2 переключает роли и открывает
сброс по F9. На GOP 1280×800 кадры до и после первого символа идентичны.
Сброс с ошибочным секретом сохраняет вход, после правильного секрета
оба старых пароля дают not-provisioned на следующих загрузках.
Сценарии в tools/hb/keyboard.py не проверяют дальнейший запуск Linux.

**Опровергнуто, M7.** JOURNAL-OK появляется раньше кадра HB-PCRA.
Требуется дождаться EV_EVENT_TAG и сверить PCR 6 с пересчётом.
В QEMU после записи seq=0 получено match=1.

**Опровергнуто, M10.** До изменения сценария в момент команды quit уже
наблюдались WRITE-END и LOCK OK. Теперь только диагностический индекс
имеет две точки останова в адаптере вокруг Tpm2NvWrite. При принудительном
завершении QEMU до и после команды проверены целиком старое и новое
поколения. Свойства внутреннего хранения swtpm из этого не следуют.

**Опровергнуто, карта DXEFV.** В ABI 1 было 16 записей. По разделу M2
архитектуры весь DXEFV должен быть покрыт. Для 78 файлов с выравниванием,
заголовка и свободного хвоста нужно 80 записей. В ABI 2 доступно 128,
размер 43 120 байт, в диагностическом SECFV после упаковки свободно
91 680 байт. Поля за массивом смещены, поэтому версия изменена.
Вместимость проверяется при сборке, чтение последней записи проверено
в ManifestHostTest. Тестовые данные не заменяют карту выпуска.

**Принято, M10.** До публикации протокола служебные объекты имеют одного
владельца StoreServices. При ошибке инициализации или установки протокола
точка входа уничтожает их и освобождает память. Ошибка выделения памяти
отдельно в QEMU не инъецировалась.

## Сверка выпуска и зачисление ключей, 26.12.2026

**Принято и проверено.** [Аудит](../docs/audit-2026-12-26.md) показал, что стабильный
FVMAIN_COMPACT допускает устаревшую карту. В tools/hb/build.py перед привязкой
манифеста выпуска сравниваются диапазоны и три дайджеста из hb-manifest dxe-map
с фактическим DXEFV. Устаревшая карта отклонена, актуальная прошла по 88 файлам.

**Заменяет прежнее решение UNIT-5.6.** По [§ Secure Boot](../docs/architecture.md#secureboot)
неизвестная фаза или неверная длина в Enrollment.hpp означает Invalid. После записи PK
фаза остаётся Started до полной сверки M2. На чистом стенде QEMU наблюдались 0x0404,
сброс и только затем 0x0405. CustomMode читается по gEfiCustomModeEnableGuid, как в
SecurityPkg/Library/AuthVariableLib/AuthVariableLib.c закреплённого EDK II.
Неверную фазу и CustomMode=1 проверяли в хост-тестах.

**Принято, T-SB-6.** При возврате SetupMode после завершения зачисления M11 передаёт
0x0209 в M7 до HB-SB-01. Повторное измерение после ошибки M7 запрещено. Полный откат
VARS может повредить и журнал, поэтому для изолированной проверки нужен --drop-pk.
Для шести неисправностей загрузки tools/hb/observations.py сверяет POST, код и причину.
Произвольный останов не подтверждает срабатывание требуемой защиты.

## Защищённый выпуск для q35

Основание — глава 2 и [архитектура](../docs/architecture.md), разделы аутентификации,
журнала, загрузки и [инструментария выпуска](../docs/architecture.md#toolkit).

- **Принято, M3/M10.** Два верификатора по 48 байт, два счётчика по 4 и состояние ролей
  входят в одну запись TPM NV 0x01500009. Это исключает допуск с половиной новой пары.
  Пустое состояние и незаконченная старая пара требуют секрета выпуска. Признак переноса
  в PlatformState защищает от повторного импорта устаревших ролей. Утрата нового индекса
  после завершения миграции запрещает вход. Ни сброс, ни настройка не открывают сеанс.
- **Принято, M11/M2.** Ошибка зачисления передаётся до доступной консоли BDS через обязательный
  результат M11. Отсутствие результата запрещает вход. Для T-SB-6 действует прежнее решение
  о немедленном останове после регистрации нарушения. Сбой обязательной записи не повторяется.
- **Принято, M7.** Оригинал цепочки хранится в NV+BS, справочный экспорт BS+RT создаётся перед
  закрытием TPM. Архив повреждённого оригинала предшествует восстановлению с подтверждением
  секрета выпуска. Внешний читатель обязан различать справочную копию и оригинал.
  Проверка цепочки вне ВМ без якоря TPM не подтверждает свежесть.
- **Наблюдение, QEMU.** При сборке мусора NVRAM FTW переписывает 64 блока по 4096 байт.
  В OvmfPkg/QemuFlashFvbServicesRuntimeDxe/QemuFlash.c команды посылаются побайтно, включая
  свободное пространство. Патч 0008 пропускает только 0xFF, для которого чтение в режиме
  READ_ARRAY вернуло 0xFF. Содержимое после предыдущей команды записи не предполагается
  стёртым. Формат кольца и порядок фиксации сохраняются.
- **Принято, Linux.** Источники доверия IMA и Secure Boot раздельны. Старт ext4 подтверждает
  PID 1 подписанного корня после проверки измерения /sbin/init и изменения PCR 10.
  Конфигурация и ключ IMA привязаны к дереву ядра. При их изменении требуется пересборка ядра.
- **Принято, хост.** Подпись описания комплекта и SHA-256 всех файлов проверяются при установке
  и каждом запуске. Защита от отката опирается на приватный accepted.json доверенного хоста
  вне снимков ВМ. При обновлении пробные старты используют копию TPM. Рабочий TPM единственный,
  а исходный журнал сохраняется при смене политики. Потеря доверия к хосту или корню подписи
  находится вне этой модели. Порядок эксплуатации в [руководстве](../docs/run.md).

**Принято, полное покрытие DXEFV (глава 2, §2.3.1).** Предыдущая карта
только из FFS не покрывала байты между файлами, заголовок и хвост.
В ABI 2 release.py задаёт отдельные записи для заголовка и непустого хвоста.
Выравнивание входит в диапазон предыдущего файла. M2 выводит границы из
структуры тома и сверяет все три дайджеста для каждого диапазона. Манифест
со старой картой требует перевыпуска вместе с прошивкой.

**Принято, PCR 6 и журнал (архитектура, измеренная загрузка и T-JRN-7).**
Помимо слотов журнала M7 измеряет сам манифест, M9 измеряет фактическую
конфигурацию. Для T-JRN-4 M7 формирует заголовок TCG_PCClientTaggedEvent
по MdePkg/Include/IndustryStandard/UefiTcgPlatform.h. За меткой HBJR и длиной
идут 256 байт слота. Измеряется только слот. Слот без заголовка некорректен,
так как декодер примет его первые поля за метку и длину. Манифест и
конфигурация представлены метками с нулевой длиной без секретов. Идентификатор
носителя в событиях загрузки сохраняет первые 16 байт DiskGUID и добавляет
PCI VID и DID по два байта в порядке от младшего к старшему.
При чтении общей записи ролей M10 сохраняет код ошибки транспорта TPM.
Проверка содержимого возможна только после успешного чтения.

**Принято, граница ExitBootServices (T-TPM-6, T-SB-8).**
В Tcg2Dxe даже ненулевой указатель BootServices не гарантирует доступность
консоли. TpmStack.dsc.inc выбирает библиотеку останова только с POST и
debugcon. В BDS допустим экран отказа. HB_FAULT_TEST включается в копии
исходников для fault_acceptance.py. Повтор измерения после ошибки запрещён.

**Принято, идентификация и проверка записей.** Для virtio-blk берётся
diskGuid, для ATA, SCSI и NVMe — serialHash без подстановки GUID при ошибке
чтения номера. hb-journal сверяет обязательные поля по коду события,
учитывает знак EFI_TIME.TimeZone и отдельно показывает неизвестный пояс.
При подписи обновлений PK и KEK используют глобальный GUID, db, dbx и dbt
используют GUID базы образов. Регистр имени входит в подписанные данные.

**Принято, порядок регистрации M11 (глава 2, §2.1.3).** Успешная запись
0x0406 до проверки DXE нарушала порядок доверия. При сбое зачисления M11
публикует ошибку для M2. После VerifyDxeFv M2 проверяет журнал и допускает
единственную запись 0x0406. Если проверка не пройдена, остаётся диагностика
без восстановления и входа. Для 0x0209 действует отдельное правило T-SB-6.

<a id="q2-epoll"></a>
**Q2, принято и проверено на q35 (26.12.2026).** В v7 с QEMU 11.1.4, Linux
7.3.8-1-cachyos и swtpm 0.10.2 при отсутствии запросов QMP после входа
swtpm успешно ответил на PCR_Extend, но гость не получил завершение.
Главный поток QEMU оставался в ppoll более 150 с при ненулевом счётчике eventfd.
По tpm_crb_mmio_write между Start и Cancel прошло 167,696 с, затем прошивка
остановилась с HB-TPM-04 на PCR 6. Увеличение таймаута не обеспечивает доставку,
а повтор Extend может дважды изменить PCR.

На копиях одного состояния с тем же образом запрет io_uring_setup сначала
для контрольного запуска, затем только для QEMU и его потомков через
tools/emulator/qemu_epoll.py дал HB-INIT-READY без опроса QMP после входа.
[Выбор fdmon в QEMU](https://github.com/qemu/qemu/blob/master/util/aio-posix.c)
объясняет переход к epoll. Приёмка проверяет наличие eventpoll и отсутствие
io_uring у QEMU. Опрос QMP в Stand остаётся для контроля состояния.
Локализована задержка обработки завершения на стенде. Какой компонент связки
QEMU и ядра вызвал пропуск пробуждения, не установлено.

**Q2, прежнее наблюдение до выбора epoll.** На одной копии VARS и TPM при ожидании только
файлов наблюдался HB-TPM-04 после успешного ответа swtpm для PCR 1.
В двух опытах с query-status каждые 200 мс Linux запустился. Stand сохраняет
опрос QMP при ожидании Linux и закрытия ВМ. Это наблюдение за процессом,
не гарантия доставки ответа. Сбой измерения остаётся терминальным.

**Первая установка (T-REL, принято).** В installation.py только пустой каталог
допускает создание TPM. После ошибки swtpm_setup прежняя запись TPM прямо в него
мешала повтору. Поэтому первое поколение, TPM и accepted.json публикуются одним
переименованием из соседнего временного каталога. При потере указателя в непустом
каталоге установка останавливается, сохраняя TPM. Проверка — install_acceptance.py.

**Завершение QEMU (принято).** После quit последний query-status иногда оставляет
запись в буфере сокета. Ошибка разрыва при закрытии допустима только при уже
подтверждённом нулевом коде QEMU. В stand.py очистка процессов и блокировок
выполняется и при исключении из close.

**Карта DXE (глава 2 §2.3.1, принято).** Один дайджест на FFS не отличал подмену
GUID с исправной контрольной суммой от изменения тела. ABI 3 вмещает 256 диапазонов.
В release.py и DxeFvCheck.cpp выравнивание относится к следующему заголовку или хвосту.
Структурные диапазоны, включая GUID и типы, проверяются первыми (HB-DXE-01),
затем тела (HB-DXE-02). Подпись, перечень файлов и их хеши проверяются на каждом
запуске против принятого описания. Установка и verify дополнительно сверяют содержимое
с форматом нового выпуска. Иначе пересборка принятого манифеста новым инструментом
мешала бы загрузке старого выпуска при переходе между ABI (docs/architecture.md, D1).

**T-BOOT-1…3 (принято).** Из HB-BOOT-02 нельзя заключить, что подпись верна.
HbHaltText уточняет причину по результату Security2, проверке дайджеста M6 или
отсутствию ответа M6. В acceptance.py проверяются код, причина и текст для каждого UKI.

**Принято, учётная запись при смене пароля (глава 2, таблица 2.7).**
M3 сохраняет администратора как инициатора с действующими правами.
Новые коды каталога 010A и 010B различают смену пароля пользователя и
администратора, 010C и 010D — соответствующие отказы высокой важности.
Это сохраняет формат слота и цепочку существующего журнала. По историческому
0105 восстановить цель нельзя. Читатель явно отмечает её отсутствие и
для отказов определяет высокую важность по полю результата.

## Локальный демонстрационный стенд

Принято для [быстрого запуска](../docs/run.md) через [deploy.sh](../deploy.sh).
На доверенном демонстрационном хосте выпуск и установка совмещены. Для раздельного
хранения ключа подписи и установки сохраняется ручная процедура из docs/run.md.
Установка принадлежит product.py. Сценарий сериализует доступ к каталогу стенда
и после установки запоминает её факт в .installed, чтобы при исчезновении machine
не создать новый TPM. Версию и доверие по-прежнему проверяет запускатель по accepted.json.
При повторном запуске обновление не выполняется.

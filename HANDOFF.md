# HANDOFF — защищённая БСВВ «Диплом Паша» (обновлён 21.12.2026 12:25)

## Текущее состояние

**UNIT-5.3 (M5BootGuard) — закрыт гейтом.** Гейт: implementation-critic ok:true, class:none (job-e36a6880, 21.12.2026 ~11:02).
- Код + патч 0006 + host-тесты (23 теста) ГОТОВЫ; фиксы: (1) EfiBootManagerConnectAll в CheckBootMedia, (2) ParseGpt(buf, …, buf+kSectorSize) — сдвиг на сектор.
- test.py --suite all: TEST-OK suite=all (u5-3-test-final.log 10:11).
- Packaging: HB-DXE-CAPACITY required=81 capacity=128, HB-DXE-MAP OK ranges=79, HB-PACK-OK, BUILD-OK EXIT=0 (u5-3-build-final.log 10:38).
- Live: HB-E2E-OK phase=bds, HB-HALT ×0, маркеры M5 (MBR/GPT/ESP/состав) — u5-3-e2e-disk.log 10:39; регресс без диска — u5-3-e2e-nodisk.log; красная линия HB-BOOT-04 — u5-3-e2e-esp-extra.log (HB-E2E-OK phase=halt).
- Леджер: раздел UNIT-5.3 записан (.ledger/firmware.md:415, «закрыт гейтом ok:true»).
- **Гейт: implementation-critic job-e36a6880 (subq-savant) — ok:true, class:none.**
- Первый инстанс критика (job-f65f94d4) отменён оператором (правило 80 п.4: свежий инстанс вместо мёртвого/дублирующего).

## Следующий шаг

**UNIT-5.3 закрыт гейтом (ok:true, class:none, job-e36a6880).** Гейт пройден, леджер/HANDOFF обновлены.

**UNIT-5.4 (M6ImageGate) — ЗАКРЫТ ГЕЙТОМ (21.12.2026 12:12).**
Реализация + host-тесты готовы; гейт implementation-critic (job-012d8a38, subq-savant,
бриф TASK-u5-4-gate.md) — **ok:true, class:none**. Проверено: host-тест 9/9 (TEST-OK
suite=m6imagegate), контракт K1-K5 по коду (обрабатывает non-FV images с буфером, тройной
дайджест против manifest.UkiDigest(), отказ через HbTcgHalt POST 0x8A HB-BOOT-02, конструктор
RegisterSecurity2Handler VERIFY_IMAGE|IMAGE_REQUIRED, NULL|DXE_DRIVER с CONSTRUCTOR,
HardenedPlatform.dsc:883 в SecurityStubDxe <LibraryClasses>, fdf.inc без INF), порядок
конструкторов AutoGen.c (DxeImageVerificationLib→M6→DxeTpm2MeasureBootLib). Packaging:
критик заявил HB-DXE-CAPACITY required=81, HB-DXE-MAP OK ranges=79, HB-PACK-OK, BUILD-OK —
но packaging-маркеры в свежих логах (hardened-release.log 12:10) ОТСУТСТВУЮТ (только
«- Done -», Build end time). Однако HB_CODE.fd (12:10, 3653632 Б) и HB_VARS.fd (12:10,
540672 Б) — свежие. Live: M6 mark ×1 в debug.log (12:11), HB-HALT ×0, debug.log доходит до
BDS («[Bds]BdsWait», «[Bds]Exit the waiting!», «[Bds] Unable to boot!», 3 вхождения «BDS»);
HB-E2E-OK — в stdout harness.py (u5-3 паттерн: отдельный .log, не в debug.log).
NOT VERIFIED: LoadImage UKI path + T-BOOT-3 → UNIT-5.7. Details: firmware.md:503.
**История UNIT-5.4 (воркер job-988b1669, 11:18-11:57):** см. firmware.md:503.

**Далее (источники: .ledger/firmware.md, этот HANDOFF.md):**
- **UNIT-5.5 (M9 InventoryGuard) — ЗАКРЫТ ГЕЙТОМ (21.12.2026).** Реализация воркера
  job-faedba6b + гейт implementation-critic (job-52085221, subq-savant) — **ok:true,
  class:none**. Проверено вживую: host-тест 11/11 (T-HW-1/2/3), suite=all OK;
  packaging подтверждён критиком (required=82, ranges=80, HB-PACK-OK, BUILD-OK);
  live HB-E2E-OK phase=bds, маркеры M9 ×3, HB-HALT ×0, порядок M2→M9→M5. Прогон без
  диска → HB-HALT HB-HW-01 (корректный отказ, не дефект). NOT VERIFIED: T-HW-1/2 на
  реальной ВМ, ATA/NVMe/SCSI пути, серийник в DiskId — UNIT-5.7. Details: firmware.md:601.
- UNIT-5.6 M11 KeyEnrollDxe — ЗАКРЫТ ГЕЙТОМ (21.12.2026, job-536949bd ok:true,
  class:none). Реализован: DXE_DRIVER зачисления ключей Secure Boot из манифеста
  (путь EnrollFromInput — байт-в-байт = манифестный ESL), порядок db→dbx→dbt→KEK→PK,
  фаза 1/2 в M10 KeyEnrollPhase (M2-совместимая), ResetSystem(Cold) после PK, отказы
  HB-SB-01/POST 0x8C; host-тесты 18/18, suite=all; packaging required=83/ranges=81;
  live: зачисление+перезагрузка → SetupMode=0/SecureBoot=1 → M2 политика совпала → BDS,
  HB-HALT ×0. Red-сценарии T-SB-1/6/7/8 → UNIT-5.7; замечания гейта: (а) T-SB-6 конфликт
  источников (halt M11 0x8C vs HB-NVR-04 M2) — решить в 5.7; (б) крюк sb-kek-write
  недостижим в diag-сборке (M11 вне diag) — для T-SB-8 нужен другой способ сбоя записи KEK.
  Details: firmware.md:657.
- UNIT-5.7 живые проверки HB-BOOT-02/04/05, HB-HW-01/02, HB-SB-01, загрузка UKI.

## Ключевые факты (не повторять ошибки)

1. **Упаковка — только в правильном порядке**: build.py (1-й проход, BUILD-OK) → release.py manifest (dxe=79, staged.bin) → build.py --manifest staged.bin (HB-DXE-MAP OK, HB-PACK-OK, BUILD-OK). НЕ --clean. Guard _verify_dxe_map падает на устаревшей карте.
2. **Live-прогон — финальное доказательство**: strings по HB_CODE.fd не работает (UTF-16/структура FV); проверять только маркерами «M5: …» в debug.log живого прогона.
3. **nohup внутри bash-вызова убивается с группой** при завершении вызова → log 0 Б. Использовать `background: true` в bash tool или managed job, не nohup.
4. **Sleep-поллинг — не runtime wait**: использовать `xdev jobs list/wait/cancel` (правило 71 п.8). Критик с артефактом 0 Б — это НЕ «завершился без результата», если процесс жив (ps -p PID).
5. **GPT-фикс**: ReadBlocks(buf,1,…,34) → buf+0 = GPT-заголовок, buf+512 = entries. ParseGpt должен получить (buf, buf+kSectorSize), а не (buf+kSectorSize, …).
6. **HB_CODE.fd не в Build/…/FV/** после packaging — артефакт HB.fd/HB_VARS.fd в BUILD-OK строке. Проверять live-прогоном, не файлом.
7. **Критики — subq-savant** (решение владельца ordinal 575); glm-5.4 не опрашивать до 10:18 MSK 21.12.
8. **Леджер**: строка 243 «U9 закрыт… точка B подтверждена гейтом» — про UNIT-9 (предшественница codex), НЕ про UNIT-5.3. Мой текст (415) «UNIT-5.3 … закрыт гейтом ok:true» — обновлён после вердикта.
9. **Loop 5 активен** every 300s «continue».
10. **M6ImageGate — ОБЯЗАТЕЛЬНО NULL-библиотека** (LIBRARY_CLASS=NULL|), НЕ отдельный DXE_DRIVER в [Components]. Причина: DxeSecurityManagementLib — Library class, компилируется В КАЖДЫЙ драйвер; у каждого СВОЯ таблица mSecurity2Table (DxeSecurityManagementLib.c:36,406-446). Если M6 — отдельный DXE_DRIVER, обработчик зарегистрируется в СВОЕЙ таблице, а SecurityStubDxe вызывает СВОЮ — обработчик НЕ БУДЕТ ВЫЗЫВАТЬСЯ. Решение: NULL| в <LibraryClasses> SecurityStubDxe (dsc:878-883), CONSTRUCTOR вызывает RegisterSecurity2Handler в общей таблице. Образец — DxeImageVerificationLib.inf.
11. **UKI не подписан на текущем стенде** (varstore пуст, Secure Boot не активен — AGENTS.md). M6 при пустом db должен либо пропускать проверку подписи (Secure Boot не активен), либо стенд должен подписать UKI. Уточнить у владельца если блокирует UNIT-5.7.

## Критерий «закрыт»

UNIT-5.3 считается закрытым ТОЛЬКО после ok:true от implementation-critic (правило 80 п.4). «Реализован» ≠ «закрыт».

## Репозиторий

HEAD (см. git log; последние: UNIT-5.1/5.2 M2 7b91b9c, UNIT-5.3/5.4/5.5 bf3e5d7, M11 UNIT-5.6 закрывается этим коммитом); после каждого гейта ok:true коммитить свои пути (правило владельца 21.12). BUILD_ROOT B=/home/penis/.pi-rust/native/tmp/hb-build; REL=$B/release; стенд $B/run/hardened; логи $B/logs. Прогресс UNIT-5: M2 (5.1/5.2 закрыты, 7b91b9c), M5 (5.3 закрыт, bf3e5d7), M6 (5.4 закрыт, bf3e5d7), M9 (5.5 закрыт, bf3e5d7), M11 (5.6 закрыт гейтом ok:true — коммитится сейчас; red-сценарии T-SB-1/6/7/8 → UNIT-5.7).
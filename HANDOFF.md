# HANDOFF — защищённая БСВВ «Диплом Паша» (обновлён 26.12.2026)

## После [аудита](docs/audit-2026-12-26.md) от 26.12.2026

Для выпуска сначала соберите профиль hardened без манифеста, затем выполните
`python3 tools/hb/release.py manifest` и сборку с `--manifest` для полученного staged.bin.
При изменении DXEFV повторите последовательность. Для этого нужны готовые артефакты диска и UKI.

На чистой ВМ M11 записывает ключи и перезапускает платформу. Завершение подтверждает M2.
Без настроенных ролей выпуск останавливается с HB-AUTH-02. Следующий приоритет — настройка
обеих ролей с восстановлением после прерывания. Диагностический auth-provision служит только для стенда.
Границы проверки загрузки и открытые вопросы ОС перечислены в аудите.

## Архив на 23.12.2026

**UNIT-5.1…5.6 закрыты гейтами** (M2 `7b91b9c`; M5/M6/M9 в `bf3e5d7`; M11 `daa45c1`).

**Человекочитаемые коды ошибок — закрыто гейтом** (commit `c9232a0`, implementation-critic ok:true,
job-b4ccc49e; леджер `d51182f`): единая таблица `HardenedBiosPkg/Library/HbManifestLib/HbErrors.cpp`
+ контракт `Include/HbErrorText.h` (`HbErrorTextByCode`, fallback для неизвестного кода);
все точки останова печатают `HB-REASON code=… text=…` перед неизменным `HB-HALT`.
Host `TEST-OK`, release/diag `BUILD-OK`, живьём тексты на HB-TPM-01/HB-HW-01/HB-SEC-02/HB-AUTH-02.

**UNIT-5.7/U12 (вход M3 → BootUki → Linux) — ПРИНЯТ product-validator (ok:true, job-7055d050).**
- Поставка U12 закоммичена `29dcceb`, гейт implementation-critic ok:true (job-e403ebd2).
- Seal-политика `DecideSeal` + host-тесты, укрепление `stand.py` закоммичены `b10d2d4`, гейт ok:true
  (job-39c3c100).
- **Product-validator: ok:true** (job-7055d050) на чистой цепочке: верный пароль → M3-BOOT-OK →
  HB-INIT-READY 2/2; неверный → ОС не грузится 4/4. Ранее ok:false (job-3200452d, job-2f83de20)
  из-за средовой гонки QEMU↔swtpm и устаревшего снимка стенда (см. ниже).
- **Повторная приёмка финального продукта: product-validator ok:true (job-687e766c)** после
  PkDrop/human-errors/Depex: верный пароль → M3-BOOT-OK → HB-INIT-READY → ядро стартовало;
  неверный → ОС не грузится; без ролей → HB-AUTH-02 halt 0x8D; host TEST-OK, release+diag BUILD-OK.
- **Q2 (HB-TPM-04): наблюдаемые факты, причина ремонта не найдена.**
  - Сигнал: `Tpm2SubmitCommand` получает CRB-таймаут (cc=0x182) на PCR6-extend, при этом swtpm
    уже записал ответ `TPM_RC_SUCCESS`. Гость не получает ответ.
  - Воспроизводится на ОБОИХ интерфейсах (CRB и TIS), без корреляции с нагрузкой
    (QEMU 11.1.4, swtpm 0.10.2).
  - Не зависит от сохранённого TPM-состояния: логин из идентичного seed — 6/10 (job-0b19314d).
  - Из stand.py не устранено: `swtpm_ioctl -i`, seed/restore, `cap-chunk=off`, смена интерфейса.
  - 4 дайджеста не причина: прямой `tpm2_pcrextend` с 4 алгоритмами проходит, активен только SHA-256.
  - Надёжность цепочек НЕ доказана: бисект дал 3/3 на цепочке «provision + пароль», но
    product-validator на своей цепочке получил HB-TPM-04 (job-2f83de20, ok:false).
  - Точная цепочка (job-add73210): отказ 3/3 на ПЕРВОМ верном пароле в release-интерактивном
    пути M3 (PCR6 после ввода через PS/2). Наблюдения по снимкам: diag verify-only на снимке
    q2A-provisioned дал AUTH-FAIL; после reset+provision release-логин дал M3-BOOT-OK →
    HB-INIT-READY 2/3. Различающий фактор НЕ установлен; гонка TPM-04 остаётся отдельной.
- **invalid-secret на верном пароле: причина установлена** (job-eea8b01) — устаревший верификатор
  в снимке стенда `q2A-provisioned` (не соответствует текущему паролю; ввод верен, верификатор
  детерминирован, diag-проба на том же снимке тоже AUTH-FAIL). Не дефект продукта. После
  reset+provision release-логин: M3-BOOT-OK → HB-INIT-READY 2/3 (третий — гонка TPM-04).

## Следующий шаг

1. invalid-secret закрыт по причине (устаревший верификатор в снимке: перепровижинить снимок).
   Product-validator на финальном продукте повторён: **ok:true** (job-687e766c, леджер `f90447c`).
   Гонка HB-TPM-04 остаётся средовой и может задеть отдельный прогон.
2. Решения владельца (конфликты источников, не решаются исполнителем):
   - политика при ошибке TPM: архитектура (#lockout «ошибка TPM исключает вход», #journal
     «неполный журнал измерений = останов») требует терминального отказа, бриф U12 п.3 ждёт retry;
   - T-SB-6: M11 halt 0x8C vs HB-NVR-04 от M2 при Phase Completed + SetupMode=1.
   HB-SB-01 закрыт гейтом (implementation-critic ok:true, коммит `4f93129`): PkDrop удаляет
   PK/KEK/db/dbx/dbt через DeleteSecureBootVariables (VSS), SetupMode=1/SecureBoot=0 без ASSERT.
3. Depex M7 закрыт гейтом (`131de49`, леджер `52e1b2e`): PcdM7SecureStoreDepex — release
   gHbSecureStoreProtocolGuid, diag gEfiTcg2ProtocolGuid (Lock необратим); release+diag проверены живьём.
4. Остаток: живой admin-fallback после блокировки пользователя (host-only до решения по Q2).

## Ключевые факты (не повторять ошибки)

1. **Упаковка — только в правильном порядке**: build.py (1-й проход) → release.py manifest →
   build.py --manifest (HB-PACK-OK, BUILD-OK). НЕ --clean. Guard `_verify_dxe_map` падает на устаревшей карте.
2. **Live-прогон — финальное доказательство**: strings по HB_CODE.fd не работает (UTF-16/структура FV);
   проверять маркерами в debug.log живого прогона.
3. **nohup внутри bash-вызова убивается с группой** → использовать `background: true` / managed job.
4. **Sleep-поллинг запрещён**: `xdev jobs list/wait/cancel` (правило 71 п.8).
5. **Diag-сборка перегенерирует `HB_CODE.fd`** (общий Build-каталог): перед живым release-прогоном
   пересобирать release двухпроходно.
6. **GPT-фикс**: ParseGpt получает (buf, buf+kSectorSize), а не (buf+kSectorSize, …).
7. **Критики и воркеры — `gpt-6.3-astra`** (решение владельца), субагенты только в фоне с явной моделью.
8. **M6ImageGate — NULL-библиотека** в SecurityStubDxe, не отдельный DXE_DRIVER (иначе обработчик
   регистрируется в чужой таблице Security2).
9. **Порядок провижининга**: M11 зачисляет ключи Secure Boot только на «чистой» платформе (без ролей M3);
   роли M3 задаются после, на сохранённом стенде: `harness.py --script auth-provision --preserve`.
10. **TPM стенда**: HB-TPM-04 (гость не получает ответ swtpm) — гонка доставки QEMU↔swtpm;
    воспроизводится на CRB и TIS, не зависит от сохранённого состояния, нагрузки, дайджестов;
    из stand.py не устранена (TPM_Init, seed, cap-chunk, интерфейс). Один удачный прогон не
    доказывает надёжность: судить по серии.
11. **Снимки стенда стареют**: сохранённый верификатор в снимке может не соответствовать текущему
    паролю (invalid-secret); перед выводами о входе перепровижинить снимок.

## Критерий «закрыт»

Юнит закрыт ТОЛЬКО после ok:true от implementation-critic (и, где маршрут требует, product-validator).
«Реализован» ≠ «закрыт». После каждого гейта ok:true коммитить свои пути (правило владельца).

## Репозиторий

Продукт на `b10d2d4` (актуальный HEAD — см. `git log`). Цепочка: `7b91b9c` M2 … `daa45c1` M11 … `29dcceb` U12 … `b10d2d4` seal/stand.
BUILD_ROOT B=/home/penis/.pi-rust/native/tmp/hb-build; REL=$B/release; стенд $B/run/hardened; логи $B/logs.

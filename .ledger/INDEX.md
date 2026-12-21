# Защищённая БСВВ Linux

## Источники и поведение

Цель изделия и границы программной реализации заданы в [AGENTS.md](../AGENTS.md).
[Требования](../docs/requirements.md) читаются вместе с главой 2 и [архитектурой](../docs/architecture.md).
Для входа нужен один скрытый ввод, задержка предшествует приглашению. При отказе до консоли
наблюдаем POST и debugcon. После подключения консоли нужны понятные код и способ восстановления.
Для экранов принято минималистичное оформление с явным действием и состоянием, без стандартного меню OVMF.

## Наблюдения и решения

[Сборка, стенд и границы доверия](firmware.md)

## Unresolved
- **U12 (послеаутентификационный конвейер BDS) делегирован (21.12.2026):** job-b0f4397d
  (task, subq-savant, TASK-u5-8-u12-continuation.md). Цель: в PlatformBootManagerAfterConsole
  после M2 — вход M3 (один скрытый пароль), при успехе BootGuard->BootUki() (M5: UKI из ESP →
  ReadyToBoot → LoadImage/StartImage). Факты: HB_BOOT_GUARD уже содержит BootUki, M3 ставит
  auth-протокол, вызывающего нет; патчи 0004/0005 не подключают аутентификацию. Гейт после отчёта.
- **Сборка и живой путь восстановлены (21.12.2026, 5b6d460 + 7ce86d5):** согласованы
  [Sources]/include host-тестов (Journal все 6 .cpp, Sec GuidedSection/SecManifest,
  Manifest pinned sizeof(Manifest)=43120, Sec FV под N+1 копий); восстановлен build.py
  --manifest (двухпроходная сборка, baseline 6738db8); возвращены SET PCD границ SEC FV;
  M10 провижинит NV-индексы до Initialize; эпоха журнала M7 из GetRandom, а не из
  зарезервированного LockoutKey. Живьём: build → release.py manifest (dxe=87) →
  build --manifest → стенд: HB-E2E-OK phase=bds, JOURNAL-OK state=Consistent, HB-HALT ×0;
  host suite all TEST-OK. Остаток: T-SB-6 конфликт источников (Phase Completed +
  SetupMode=1: halt M11 0x8C vs HB-NVR-04 M2) — решить в 5.7; HB-SB-01 живьём не
  подтверждён; HB-BOOT-02/T-BOOT-3 и StartImage недостижимы (нет вызывающего BootUki);
  Depex M7 без gHbSecureStoreProtocolGuid (работает через protocol notify) — усилить.
  **Гейт 7ce86d5 закрыт (job-d5be8f1b): ok:true, class:none.** Критик вживую проверил
  двухпроходность (sha256 манифеста в SECFV = независимый пересчёт GUIDED-секции,
  FVMAIN неизменен, HB_CODE = FVMAIN+SEC, дайджест воспроизвёлся), PCD границ SEC FV
  (AutoGen M2/M3 + живой SecCoreStartupWithStack), идемпотентность Define M10,
  стабильность эпохи M7 (два старта: seq=0 → seq=3, Consistent), сборку и живой путь
  (HB-E2E-OK phase=bds, HB-HALT ×0, HB-TPM-* ×0). Вне предмета (предсуществующее):
  diag не компилирует M10SecureStoreDxe (EdkTpmNv.cpp M10PowerCut) и нет [FD.HB_DIAG*].
- **UNIT-5.6 (M11 KeyEnrollDxe) закрыт гейтом (21.12.2026):** implementation-critic
  ok:true, class:none (job-536949bd, subq-savant). Реализация: DXE_DRIVER зачисления
  ключей Secure Boot из манифеста — единственный владелец зачисления (D23); путь
  записи EnrollFromInput (time-based EFI_VARIABLE_AUTHENTICATION_2 → SetVariable,
  payload сохраняется дословно — байт-в-байт = манифестный ESL); порядок db→dbx→dbt→
  KEK→PK, фаза 1=начато/2=завершено в M10 VaultId::KeyEnrollPhase (M2-совместимая);
  ResetSystem(Cold) после сверки PK; отказы HB-SB-01/POST 0x8C; «не чистая платформа»
  → skip (код M2). Host-тесты 18/18, suite=all OK; packaging required=83/ranges=81/
  HB-PACK-OK/BUILD-OK; diag — M11 отсутствует (required=80). Live (свежий varstore):
  зачисление+перезагрузка → SetupMode=0/SecureBoot=1 → M2 политика совпала → BDS,
  HB-HALT ×0. Red-сценарии T-SB-1/6/7/8 → UNIT-5.7; замечания гейта: (а) T-SB-6
  конфликт источников (halt M11 vs HB-NVR-04 M2) — решить в 5.7; (б) крюк sb-kek-write
  недостижим вdiag-сборке — для T-SB-8 нужен другой способ сбоя. Details: firmware.md:657.
- **UNIT-5.5 (M9 InventoryGuard) закрыт гейтом (21.12.2026):** implementation-critic ok:true,
  class:none (job-52085221, subq-savant). Реализация: DXE_DRIVER с протоколом
  HB_INVENTORY_GUARD, вызов из M5 до GPT/ESP (T-HW-2); PCI-мультимножество + DiskGUID GPT
  LBA1 через EFI_DISK_IO; HB-HW-01/HB-HW-02 (POST 0x8B); host-тесты 11/11 (T-HW-1/2/3),
  suite=all OK; packaging подтверждён критиком (required=82, ranges=80, HB-PACK-OK,
  BUILD-OK); live HB-E2E-OK phase=bds с маркерами M9 ×3, порядок M2→M9→M5. Прогон без
  диска → HB-HALT HB-HW-01 (корректный отказ). NOT VERIFIED: T-HW-1/2 на реальной ВМ,
  ATA/NVMe/SCSI пути, серийник в DiskId — UNIT-5.7. Details: firmware.md:601.
- **Утечка ключей API в артефакты инструментов (21.12):** ключи z.ai/vora/opencode-go
  (auth.json) напечатаны в логах инструментов (tool-output-artifacts/jobs/*.log,
  agent-hub/*/*.jsonl) и скопированы в ~/.pi-rust/native/tmp/ (проверки живости).
  Владелец (21.12): «Не ротируй, риск принят». Повторный запрос не задавать.
- **Критик на subq-savant (решение оператора 21.12):** glm-5.4 429 до 10:18 MSK;
  временная замена — subq-savant-1.4-free. Ре-проверка UNIT-3 (дефекты 128→64 и
  сохранённые логи точки B) — **ok:true** (21.12, свежий инстанс). После сброса
  квоты glm-5.4 — решение владельца о возврате.
- **UNIT-5.4 (M6ImageGate) закрыт гейтом (21.12.2026):** implementation-critic ok:true,
  class:none (job-012d8a38, subq-savant). Реализация: NULL-библиотека с CONSTRUCTOR в
  SecurityStubDxe, тройной дайджест UKI (Streebog-256/SHA-256/SHA-512) манифеста против
  буфера LoadImage, HB-BOOT-02/POST 0x8A, порядок конструкторов DxeImageVerificationLib→M6→
  DxeTpm2MeasureBootLib. 9 host-тестов (TEST-OK suite=m6imagegate). Packaging: критик заявил
  HB-DXE-MAP ranges=79, HB-PACK-OK, BUILD-OK — но packaging-маркеры в свежих логах (12:10)
  отсутствуют (только «- Done -»); HB_CODE.fd/HB_VARS.fd свежие (12:10). Live: M6 mark ×1
  в debug.log (12:11), HB-HALT ×0, debug.log доходит до BDS («[Bds]BdsWait»…); HB-E2E-OK —
  stdout harness.py (u5-3 паттерн). NOT VERIFIED: LoadImage UKI path + T-BOOT-3 → UNIT-5.7.
  Details: firmware.md:503.
- **UNIT-5.3 (M5BootGuard) закрыт гейтом (21.12.2026):** implementation-critic ok:true,
  class:none (job-e36a6880, subq-savant). Реализация: MBR/GPT/ESP по манифесту, HB-BOOT-04/05,
  отключение альтернативных путей BDS. Фиксы: EfiBootManagerConnectAll в CheckBootMedia;
  ParseGpt(buf, …, buf+kSectorSize) — сдвиг на сектор. 23 host-теста; packaging HB-DXE-MAP
  ranges=79; live HB-E2E-OK с маркерами M5; красная линия HB-BOOT-04. Details: firmware.md:415.

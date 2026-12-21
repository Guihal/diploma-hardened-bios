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
- **UNIT-5.6 (M11 KeyEnrollDxe) делегирован воркеру (21.12.2026 13:36):** job-3faddf05
  (task, subq-savant, TASK-u5-6-m11-keyenroll.md). Ключи — байт-в-байт из манифеста (M2
  сверяет NVRAM с manifest.Key); путь записи ключей (прямой SetVariable vs *Default-цепочка)
  — решается воркером с доказательством идентичности. Гейт — после отчёта.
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

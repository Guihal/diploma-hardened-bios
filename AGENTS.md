# AGENTS.md — Диплом Паша (защищённая БСВВ)

Проект на раннем подготовительном этапе: зафиксирована реализация из диплома целиком и проект
архитектуры будущей реализации. Код изделия и главы диплома на этой стадии не пишутся;
реализация — только программный продукт, аппаратная часть вне охвата.

## Где истина

| что | где |
| --- | --- |
| Исходный документ | `Spirin_VKB61_diplom_1_glava.docx` |
| Полный текст диплома (извлечение с якорями) | `docs/source/Spirin_VKB61_diplom_1_glava/text.md` (+ `media/`) |
| Требования из диплома целиком, с трассировкой | `docs/requirements.md` |
| Проект архитектуры, решения, уточнения к главе 1 | `docs/architecture.md` |
| Окружение запуска и сборки | `docs/environment.md` |
| Реестр проверенных ссылок на дерево EDK II | `docs/reference/edk2-stable202608-anchors.json` |

Дерево EDK II, на которое ссылаются документы, — тег `edk2-stable202608`
(commit `2970e5699ba6267f3384ffab20f96647578aebc8`). Клона в проекте нет (черновик удаляется):

```bash
git clone --depth 1 --branch edk2-stable202608 https://github.com/tianocore/edk2.git /home/penis/.omo/agent/tmp/edk2-ref
```

## Инструменты и проверки

```bash
# 1. Извлечение docx и проверка полноты (257 абзацев, 0 потерь)
python3 tools/docx/extract.py "Spirin_VKB61_diplom_1_glava.docx" docs/source
python3 tools/docx/check_coverage.py "Spirin_VKB61_diplom_1_glava.docx" docs/source/Spirin_VKB61_diplom_1_glava/text.md

# 2. Двусторонняя трассировка требований: units 428, requirements 23, problems 0
python3 tools/docx/check_trace.py docs/source/Spirin_VKB61_diplom_1_glava/text.md docs/requirements.md docs/architecture.md

# 3. Сверка реестра ссылок с деревом EDK II (после клонирования)
python3 tools/edk2/check_anchors.py /home/penis/.omo/agent/tmp/edk2-ref docs/reference/edk2-stable202608-anchors.json docs/*.md AGENTS.md

# 4. Живой запуск эмулятора: q35 + OVMF + swtpm -> EMU-OK (Secure Boot этот стенд не проверяет: varstore пустой)
python3 tools/emulator/smoke.py
```

Дымовой тест останавливает QEMU и swtpm при любом исходе и не оставляет процессов.

## Ключевые решения (подробности — в `docs/architecture.md`)

- Корень проверки целостности — SEC: дайджест сжатого `FVMAIN_COMPACT` до распаковки; на BDS —
  пофайловая проверка DXE FV в памяти и проверка политики NVRAM (PK/KEK/db побайтно).
- Загрузка — только UKI на ESP; дайджест всего UKI из манифеста + штатная подпись Secure Boot;
  состав ESP — разрешающий список из манифеста.
- Аутентификация — пароль (PBKDF2-HMAC-SHA256, 600 000 итераций), автомат блокировки;
  верификаторы и счётчики — в TPM NV, задание секретов — по секрету выпуска;
  интерфейс провайдера — точка расширения для токена.
- Хеши — Стрибог-256, SHA-256 и SHA-512 параллельно; ГОСТ Р 34.11-2012 — в прошивке, IMA — SHA-256.
- Отказ в SEC — POST-код и debugcon (журнала и PCR там нет); полный журнал — с BDS.
- Lockdown LSM включается конфигурацией ядра (`FORCE_INTEGRITY`): авто-связки с Secure Boot
  в mainline нет (уточнение 1 в `docs/architecture.md#corrections`).
- Субагенты (критики, роли) запускаются с явно переданной моделью `zai-coding/glm-5.4` (указание владельца).

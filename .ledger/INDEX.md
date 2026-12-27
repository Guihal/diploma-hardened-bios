# Защищённая БСВВ Linux

## Источники и поведение

Цель изделия и границы программной реализации заданы в [AGENTS.md](../AGENTS.md).
[Требования](../docs/requirements.md) читаются вместе с главой 2 и [архитектурой](../docs/architecture.md).
Для входа нужен один скрытый ввод, задержка предшествует приглашению. При отказе до консоли
наблюдаем POST и debugcon. После подключения консоли нужны понятные код и способ восстановления.
Для экранов принято минималистичное оформление с явным действием и состоянием, без стандартного меню OVMF.

## Наблюдения и решения

[Сборка, стенд и границы доверия](firmware.md)

**Q2 на q35 (26.12.2026)** — [выбор epoll в запускателе](firmware.md#q2-epoll)
заменяет прежний вывод о невозможности исправления на стороне стенда.
Перенос на физическую плату и испытания на ней остаются открытыми.

## Unresolved
- **U12 (21.12.2026): состояние и решения.** Доставлено в рабочем дереве (не закоммичено): M3 boot-auth
  (AuthBoot.cpp, HB_AUTH_BOOT, патч 0007), M5 нормализация UKI-пути, diag-правки (M10PowerCut,
  [FD.HB_DIAG*]), harness (HB-INIT-READY, пароль, --preserve для provision, serial.log, Shift).
  Владельцы правок: воркер job-b0f4397d (M3/BDS/harness-ядро); оператор/MAIN (M5-нормализация,
  M10PowerCut, FDF diag, критерий harness, provision --preserve, DEBUG статуса в 0003).
  Живое подтверждение на чистой цепочке: пароль → M6 (15090976 байт) → ядро → HB-INIT-READY
  (HB-BOOT-OBSERVED boot); неверный пароль → M3-BOOT-RETRY, ОС не грузится.
  Решения (DERIVED, владелец недоступен, ask истёк): (1) под Lockdown Tab переключает роль
  user↔admin, F9 запрещён — основание docs/architecture.md #lockout «может сменить роль»,
  «Администратор сохраняет возможность входа с задержкой»; прежняя строка брифа «никаких
  горячих клавиш» не является требованием владельца; (2) diag-правки остаются в цикле с живой
  проверкой --crash-during-write (воспроизведённый дефект сборки diag, правило 88/81).
  **Проверено живьём (21.12.2026):** вход пользователя → M6 → ядро → HB-INIT-READY (чистая цепочка,
  дважды); вход администратора (--boot-role admin); HB-BOOT-04, HB-BOOT-05, HB-HW-01, HB-HW-02;
  --crash-during-write: M10-CRASH-OK generation=1 state=old и generation=2 state=new; неверный пароль →
  M3-BOOT-RETRY. Гейт плана (rev 5): ok:true (job-8b2bc206).
  **Открыто:** (1) HB-BOOT-02 живьём не доказан: побайтная порча UKI ломает подпись, DxeImageVerification
  отклоняет до M6 (HB-BOOT-05 load-image) — нужен подписанный UKI с чужим дайджестом манифеста;
  (2) HB-SB-01 через --drop-pk: переменное хранилище становится невалидным (ASSERT Platform.c(995)),
  нужен корректный апдейт заголовка VSS или иной способ; (3) seal-маркер M5-BOOT-SEAL не наблюдался
  на чистом прогоне (переменная экспорта BS|RT, в varstore не сохраняется); (4) HB-TPM-04
  (TcgDxeHashLogExtendEvent, Device Error, PCR6) на стенде, переиспользованном после загрузки ОС:
  swtpm показывает TPM_RC_FAILURE (0x101) на первой команде старта, затем RC=0; чистая цепочка
  проходит всегда — состояние TPM/жизненный цикл стенда, не изолировано; (5) T-SB-6 (конфликт
  источников) и Depex M7 — ждут решения владельца.
  **Ремонт по гейту результата (воркер job-07c56d91):** RA — при блокировке пользователя
  BootLogin переключает вход на администратора, останов только при его отказе
  (IAuthCredentialIo::SwitchLoginRole, host BootLoginStopsOnLockout обновлён);
  RB — --uki-tamper портит PE CheckSum вне Authenticode-хеша, живой прогон дал
  HB-BOOT-02 reason=uki-digest без загрузки ОС. Живой retry неверного пароля остаётся
  неподтверждённым из-за HB-TPM-04 (Q2).
  **Гейт результата: ok:true, class:none (job-e403ebd2, свежий после ремонта).** Поставка U12
  закоммичена 29dcceb (26 путей).
  **Product-validator: ok:false, negative-path-broken (job-16cffaed). U12 НЕ принят.** Неверный
  пароль живьём даёт HB-TPM-04 (post 0x84, PCR=6 Type=6) вместо M3-BOOT-RETRY; верный пароль на
  том же артефакте доходит до ядра (M5-BOOT-SEAL export=1 lock=1 → HB-INIT-READY). Открыто Q2
  (HB-TPM-04: состояние TPM/жизненный цикл стенда; архитектура #lockout/#journal требует
  терминального отказа при ошибке TPM, бриф U12 п.3 ждёт retry — конфликт источников заявлен
  владельцу). План живёт ревизиями 6–11: гейты критика rev 7 ok:false → rev 8 ok:false →
  rev 9 ok:false → rev 10 ok:false → rev 11; бюджет plan-гейта исчерпан, остаток переносится в
  ремонт результата. HB-SB-01: owner-blocked остаток (--drop-pk делает varstore невалидным).
  Admin-fallback: host-only (живой путь блокирует Q2).
  **b10d2d4** (seal-политика DecideSeal + host-тесты, укрепление stand.py): гейт
  implementation-critic ok:true (job-39c3c100). **Опровержение:** product-validator на b10d2d4
  (job-3200452d) дважды воспроизвёл неверный пароль → TcgDxeHashLogExtendEvent Device Error PCR=6
  → HB-HALT 0x84 HB-TPM-04; на том же артефакте верный пароль проходит. Заявление коммита
  «неверный пароль → M3-BOOT-RETRY без HB-TPM-04» (наблюдение критика) не воспроизводится:
  свойство флаки до установления причины. Ремонт делегирован (job-d4952663): измерение события
  входа активным банком TPM либо до успешного резервирования попытки не измерять; приёмка
  MAIN ждёт ok:true.
  **Q2 установлен (job-d4952663):** на чистой цепочке (4 прогона) неверный пароль даёт штатный
  AUTH-FAIL/HB-AUTH-01 с повтором, HB-TPM-04 отсутствует; верный пароль проходит. Отказ
  воспроизводится только на сохранённом TPM-состоянии прошлого прогона: Tpm2SubmitCommand
  получает CRB-таймаут (cc=0x182), при этом swtpm отвечает TPM_RC_SUCCESS (0x000) —
  рассинхронизация CRB↔swtpm в эмуляции стенда, а не в продукте. 4 дайджеста
  (SHA1/256/384/512) не причина: прямой tpm2_pcrextend проходит, активен только банк SHA-256.
  Незакоммиченная правка stand.py (swtpm_ioctl -i) воспроизводящее состояние не устранила и
  откачена. Политика терминальности (архитектура) vs retry (бриф) остаётся конфликтом владельцу.
  **Product-validator на чистой цепочке (job-2f83de20): ok:false, behavior-broken.** Верный пароль
  дважды → TcgDxeHashLogExtendEvent Device Error PCR=6 → HB-HALT 0x84 HB-TPM-04, serial пуст, ядро
  не стартует; swtpm отвечает на PCR_Extend RC=0. Негативный путь на том же артефакте корректен
  (неверный пароль → retry, без TPM-04). U12 в главном пути не доставлен до устранения
  CRB-рассинхронизации. Причина флаки (TPM-интерфейс/нагрузка/эмуляция), подход сменён:
  бисект интерфейса TIS/CRB и условий, а не дайджестов.
  **Бисект завершён (job-1dd8fd79):** свежий стенд — 3/3 успеха и на CRB, и на TIS, ни одного
  Q2-CRB-TIMEOUT/HB-TPM-04. На сохранённом после загрузки ОС TPM-состоянии отказ воспроизводится на
  ОБОИХ интерфейсах (CRB: таймаут cc=0x182; TIS: зависание QEMU ~100% CPU при уже отправленном
  ответе swtpm TPM_RC_SUCCESS). Корреляции с нагрузкой и параллельными процессами нет
  (QEMU 11.1.4, swtpm 0.10.2); `tpm-crb.cap-chunk=off` не фикс. Правок нет, дерево чистое.
  Вывод: гонка доставки ответа в эмуляции QEMU/swtpm на восстановленном post-OS состоянии TPM;
  не устраняется из stand.py без подавления ошибки или изменения таймаутов продукта (запрещено).
  Политика терминальности при ошибке TPM остаётся решением владельца. Надёжность свежих
  цепочек НЕ доказана: бисект дал 3/3 на цепочке provision+пароль, но product-validator на
  своей цепочке (свежий TPM → M11 enroll → auth-provision → верный пароль дважды) дважды
  получил HB-TPM-04. Различие цепочек (число стартов/операций до логина) и есть различающий
  фактор, подлежащий проверке; утверждение «отказ только на post-OS состоянии» снято.
  **Снапшот TPM (job-0b19314d) опроверг предпосылку «детерминизм через seed»:** механизм
  save/restore поставлен и проверен (восстановление побайтно, BDS из seed 3/3, цепочки 3/3),
  но логин из идентичного seed дал 6/10 (4× HB-TPM-04 при swtpm RC=0). При одинаковых входных
  данных исход различается → гонка доставки ответа QEMU/swtpm, не состояние TPM. WIP откачен
  (дерево чистое).
  **KVM/тайминги (job-7a79c65b): проба не завершена** — исчерпан бюджет задания (timedOut),
  доказательств нет; WIP (HB_QEMU_ACCEL/QEMU_SMP в config.py/stand.py) откачен как непроверенный.
  Гипотеза остаётся непроверенной. Следующий шаг: точная цепочка product-validator
  (свежий стенд → M11 enroll → auth-provision → верный пароль дважды) как минимальный
  различающий фактор против 3/3-бисекта.
  **Точная цепочка (job-add73210) уточнила причину:** отказ наступает на ПЕРВОМ верном пароле
  в release-интерактивном пути M3 (PCR6 extend сразу после M3-BOOT-INPUT; QEMU/CRB не доставил
  ответ swtpm RC=0), 3/3, независимо от правильности пароля. Диагностический `auth-login
  --preserve` на том же provisioned-состоянии успешен (PCR6-extend проходит). Цепочка без M11
  enroll на release-входе не сравнима (M2 HB-NVR-04 до M3). Различающий фактор — release-
  интерактивный путь M3 (ввод через PS/2), а не enroll/reset/число стартов. Направление:
  доставка завершения запроса QEMU tpm-crb ↔ swtpm chardev; правка вне продукта. Прежний вывод
  «Q2 = гонка, не продукт» уточняется: продукт корректен, но дефект стенда имеет детерминированную
  точку (release-путь M3), что требует стенд-ремонта до приёмки U12.
  **TIS не устраняет гонку (job-64962bfa):** серия 3+3 с восстановлением из q2A-provisioned:
  TIS/верный 2 TPM-04, 1 RETRY, 0 OK; добор 9: 4 TPM-04, 5 RETRY, 0 OK. CRB 9: 2 TPM-04, 7 RETRY,
  0 OK. Замедленный ввод (350 мс/клавиша): TIS 4/4 invalid-secret без TPM-04, CRB 2 TPM-04
  + 2 invalid-secret → темп PS/2 не объясняет invalid-secret. Второй факт: `M3-BOOT-RETRY
  (invalid-secret)` на ВЕРНОМ пароле в release-пути, хотя диагностический вход на том же снимке
  даёт AUTH-OK role=user, а офлайн-PBKDF2 подтверждает releaseSecret=release-secret.txt (M3-пароль
  им не является). Причина расхождения в release-пути ввода/верификатора не установлена без
  инструментации. Остаток: причина invalid-secret и надёжность цепочек; политика
  терминальности — владельцу. Правка stand.py откачена, дерево чистое.
  **invalid-secret установлен (job-eea8b01):** ввод в M3 побайтно верен (M3-DBG-CRED FNV =
  USER_PASSWORD для роли user, ADMIN_PASSWORD для admin; дропа/подмены нет). Верификатор
  детерминирован (role=user, 600000 итераций), но сохранённый в снимке q2A-provisioned верификатор
  не равен PBKDF2 ни одного известного кандидата (user/admin/release/исторические из git) ни с одной
  солью. Verify-only проба diag-сборкой на том же снимке: AUTH-FAIL HB-AUTH-01 → расхождение НЕ
  release-специфично. Прежняя запись «diag auth-login на том же снимке: AUTH-OK» не воспроизвелась
  (вероятно, Provision шёл в том же прогоне). Причина: устаревший/чужой верификатор в снимке стенда,
  не дефект продукта/harness. После reset+provision release-логин: M3-BOOT-OK → HB-INIT-READY 2/3
  (третий — гонка HB-TPM-04). Снимок q2A-provisioned перепровижинить/отбросить. Остаётся только
  гонка TPM-04 (отдельная) и политика терминальности.
  **U12 принят product-validator (job-7055d050): ok:true, class:none** на чистой цепочке:
  верный пароль → M3-BOOT-OK → HB-INIT-READY 2/2; неверный → ОС не грузится 4/4 (3 M3-BOOT-RETRY,
  1 HB-TPM-04 из средовой гонки QEMU/swtpm, терминальное поведение). Остаток (не блокирующий):
  гонка TPM средовая и может задеть верный пароль; политика терминальности при ошибке TPM —
  решение владельца. Открыты также T-SB-6 и HB-SB-01.
  **Depex M7 (job-73c70f1a): усиление невозможно без архитектурного решения.** Протокол
  gHbSecureStoreProtocolGuid ставится M10 в обеих конфигурациях (M10SecureStoreDxe.cpp:84).
  С Depex release проходит живьём (HB-E2E-OK, JOURNAL-OK state=Consistent, HB-HALT ×0,
  двухпроходная сборка HB-PACK-OK/BUILD-OK). В diag Depex ломает M7: self-test M10 в конце
  вызывает store.Lock() (M10SelfTest.cpp:96), и M7 стартует после закрытия хранилища →
  HB-HALT 0x86 HB-TPM-01. Варианты требуют правки другого модуля (порядок diag-теста,
  release-only Depex, сознательный skip M7 в diag) — решение владельца/архитектуры.
  Правки не внесены, дерево чистое.
  **HB-SB-01 (job-b5bdd073): не завершено — исчерпан бюджет задания (timedOut).** WIP воркера
  (PkDrop diag-app + DSC/FDF/harness/stand) без вердикта: сохранён вне репозитория в
  $B/tmp/pkdrop-wip (tracked.patch, pkdrop-untracked.tgz), дерево возвращено к гейтнутому HEAD.
  Подход сменён на суженный: отдельно «применить WIP, проверить, собрать, host», затем отдельный
  короткий live-прогон сценария.
  **HB-SB-01 закрыт гейтом (job-e4c4cd54, implementation-critic ok:true, class:none), коммит 4f93129.**
  PkDrop удаляет PK/KEK/db/dbx/dbt через DeleteSecureBootVariables (VSS, time-based auth),
  `HB-PKDROP-DONE ok=1 setup=1 secure=0 custom=0`, ASSERT Platform.c(995) отсутствует, VSS
  валиден (основной прогон штатно распарсил хранилище), повторное зачисление работает,
  PcdAllowVariablePolicyEnforcementDisable только в diag, host TEST-OK.
  **Остаток T-SB-6:** после удаления PK при фазе «завершено» M11 останавливает HB-SB-01 раньше,
  чем M2 вернул бы HB-NVR-04; docs/architecture.md ожидает HB-NVR-04, раздел M11 — останов
  HB-SB-01. Конфликт первоисточников — решение архитектуры/владельца.
  **Человекочитаемые коды ошибок закрыты гейтом (job-b4ccc49e, ok:true), коммит c9232a0.**
  Один владелец таблицы: HbManifestLib/HbErrors.cpp + контракт Include/HbErrorText.h
  (HbErrorTextByCode: неизвестный код → нейтральный текст с кодом, NULL безопасен). Все точки
  остановов печатают HB-REASON code=… text=… перед неизменным HB-HALT; дубли switch удалены,
  мёртвый JournalBoot.hpp удалён. Host TEST-OK (новый тест lookup), release/diag BUILD-OK,
  live: тексты на HB-TPM-01/HB-HW-01/HB-SEC-02/HB-AUTH-02, штатная загрузка HB-E2E-OK phase=bds.
  **T-SB-6 трассирован (scout job-3ffbd065): конфликт ВНУТРИ docs/architecture.md**, диплом и
  requirements.md модуль отказа не предписывают (только общие свойства PK/SetupMode/NVRAM).
  M11-раздел (104/147/295) требует останов при Completed+SetupMode=1; M2-раздел (149) и T-SB-6 (340)
  требуют HB-NVR-04 (POST 0x85) от M2 и событие в журнале/PCR6/Event Log. M11 halt 0x8C делает
  HB-NVR-04 недостижимым и T-SB-6 невыполнимым. Владелец NVRAM-политики по архитектуре — M2.
  Предложение: M11 при Completed+SetupMode=1 передаёт решение M2 (EnrollPlan{}), обновить host-тест
  CompletedWithSetupModeHalts и M11-абзац архитектуры. Требует решения владельца (конфликт источников).
  **Арбитраж Codex по поручению владельца («попроси кодекс выбрать мои решения»): Q1 → A, T-SB-6 → C.**
  Q1 (ошибка TPM на входе): оставить терминальный отказ HB-TPM-04 (post 0x84) — PCR Extend
  неидемпотентен, при потере ответа согласованность PCR6 и журнала не гарантируется, повтор её не
  устраняет; надёжность стенда ниже целостности цепочки доверия; поправить п.3 брифа U12 и тесты,
  гонку QEMU/swtpm чинить отдельно. T-SB-6: оставить ранний останов M11 HB-SB-01 (0x8C), но ПЕРЕД
  ним зарегистрировать нарушение в журнале, PCR6 и TCG Event Log (общий механизм журналирования,
  проверить его доступность в DXE на этапе M11); поправить разделы M11/M2 архитектуры и сценарий
  T-SB-6; при ошибке измерения сохранять терминальный HB-TPM-04.
  **Depex M7 решён гейтом (job-48014e2f, ok:true), коммит после 8337436:** PcdM7SecureStoreDepex
  (FixedAtBuild VOID*, 16 байт) в [Depex]; release = gHbSecureStoreProtocolGuid, diag
  (HB_DIAG_BUILD) = gEfiTcg2ProtocolGuid. Вариант (a) невозможен (Lock необратим), (a') менял смысл
  m10-lock-reboot. Проверено: host TEST-OK; release BUILD-OK + live BDS/JOURNAL-OK/HB-HALT 0
  (M7 после M10); diag BUILD-OK + live M10-SELFTEST/LOCK OK/HB-HALT 0; m10-lock-reboot M10-REBOOT-OK.
  **Повторная приёмка финального продукта (job-687e766c): product-validator ok:true, class:none**
  после PkDrop/human-errors/Depex: верный пароль → M3-BOOT-OK role=user → HB-INIT-READY →
  HB-BOOT-OBSERVED boot; неверный → ОС не грузится (одна попытка попала в средовую гонку TPM-04,
  терминальный отказ по архитектуре, не доказанный дефект); без ролей → HB-AUTH-02 halt 0x8D;
  host TEST-OK, release+diag BUILD-OK. Остаток не блокирующий: надёжность при гонке TPM и
  политика терминальности — владельцу.
  **Admin-fallback live (job-887f96d3): не завершено** — исчерпан бюджет задания (timedOut),
  результата нет; дерево чистое, процессов не осталось. Поведение остаётся подтверждённым
  только host-тестами; живой прогон не выполнен (серия блокировочных прогонов + средовая гонка
  TPM-04 делают его дорогим). Повтор того же подхода не начинается (правило 85 п.6).
  **Живой сценарий блокировки закрыт (после правки ожиданий, гейт ok:true):** harness
  auth-lockout-reboot прошёл все стадии: lock (12-я ошибка → AUTH-LOCKOUT code=HB-AUTH-04
  role=user), blocked (вход в блокировке отвергнут), unlock (администратор → AUTH-UNLOCK-OK),
  restored (вход пользователя → AUTH-OK role=user), финал AUTH-LOCKOUT-REBOOT-OK; host TEST-OK.
  Предыдущее изменение human-errors добавило text= и ломало точное сравнение сценария;
  сверка переведена на re.match без ослабления (код и роль обязательны, негативные пробы отклоняют
  чужой код/роль). Admin-fallback по блокировке подтверждён живьём.
  **Автоматическое переключение на администратора подтверждено живьём (сценарий auth-admin-fallback,
  гейт ok:true):** после блокировки пользователя приглашение M3 становится role=admin БЕЗ Tab,
  пароль администратора принимается → M3-BOOT-OK role=admin → HB-INIT-READY →
  AUTH-ADMIN-FALLBACK-OK role=admin init=ready; host TEST-OK.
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
- **Критик на subq-savant (решение оператора 21.12):** ошибка 429 до 10:18 MSK;
  временная замена — subq-savant-1.4-free. Ре-проверка UNIT-3 (дефекты 128→64 и
  сохранённые логи точки B) — **ok:true** (21.12, свежий инстанс).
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

- [Защищённый выпуск q35](firmware.md#защищённый-выпуск-для-q35) — M3/M10, M11, M7, Linux и состояние хоста.

- [Локальный демонстрационный стенд](firmware.md#локальный-демонстрационный-стенд) — развёртывание через deploy.sh.

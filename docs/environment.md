# Окружение запуска и сборки

Окружение, на котором проверяется изделие: эмулятор платформы с прошивкой OVMF (UEFI + Secure Boot),
эмулятор TPM 2.0 и образ системного диска. Здесь — реальные версии с этой машины и команда,
воспроизводящая наблюдённый запуск.

## Эмулятор

Выбран QEMU/KVM + OVMF + swtpm (живой запуск проверен). VirtualBox отклонён: изделие — это OvmfPkgX64
под QEMU, на VirtualBox его не запустить (с 7.0.0 у него есть и TPM 1.2/2.0, и Secure Boot EFI);
на этой машине он не установлен и не требуется.

Пакеты (Arch Linux, `pacman -Q`):

| пакет | версия | назначение |
| --- | --- | --- |
| `qemu-desktop` (база `qemu-base`) | 11.1.4-1 | эмулятор q35, OVMF |
| `libseccomp` | 2.6.2-1 | локальный фильтр системных вызовов QEMU |
| `edk2-ovmf` | 202611-1 | прошивка OVMF (`OVMF_CODE.secboot.4m.fd`, `OVMF_VARS.4m.fd`) |
| `swtpm` | 0.10.2 | эмулятор TPM 2.0 (Unix socket + канал управления) |
| `edk2-shell` | 202611-1 | UEFI Shell как диагностическая среда (отдельный пакет) |
| `python` | 3.14.10 | скрипты проверки |

`/dev/kvm` присутствует, права `0666`; аппаратная виртуализация используется (`-enable-kvm`).

Для испытаний изделия при подготовке swtpm активируют только банк SHA-256. Прошивка проверяет маску без изменения банков. Дымовой тест окружения этот профиль не подтверждает.

## Команда запуска

ВМ: q35, 1 ГиБ ОЗУ, OVMF с Secure Boot, TPM через swtpm (без системного диска — проверяется путь прошивки до BDS).

```bash
swtpm socket --tpm2 --tpmstate dir=<work>/tpm --ctrl type=unixio,path=<work>/tpm/swtpm.sock \
  --log file=<work>/swtpm.log,level=20 &
python3 -I tools/emulator/qemu_epoll.py -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd \
  -drive if=pflash,format=raw,file=<work>/OVMF_VARS.4m.fd \
  -chardev socket,id=chrtpm,path=<work>/tpm/swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
  -display none -vga std -net none -monitor none -serial none \
  -qmp unix:<work>/qmp.sock,server=on,wait=off \
  -debugcon file:<work>/debug.log -global isa-debugcon.iobase=0x402
```

swtpm принимает TPM-трафик на тот же unixio-канал, что и управление (`--ctrl`); вариант с отдельным
`--server`-каналом в версии 0.10.2-2.1 подвешивает QEMU (проверено: QMP не отвечает, TPM-команд 0).
Оба файла прошивки лежат в `/usr/share/edk2/x64/` (пакет `edk2-ovmf` дополнительно дублирует их в
`/usr/share/edk2-ovmf/x64/`). Снимок консоли — `screendump` по QMP в `<work>/console.ppm`.

Итог проверки: в журнале `swtpm.log` появляются команды прошивки (первая — TPM2_ReadClock `0x181`,
затем TPM2_Startup `0x144`); снимок консоли (`screendump` по QMP) содержит экран BdsDxe
(«No bootable option or device was found», 1280x800).

Дымовой тест — `python3 tools/emulator/smoke.py` (`EMU-OK startup=0x144 screen=bds …`). Снимки
делаются по QMP до выполнения условия, без фиксированной задержки, но различить кадры нужно правильно:
до инициализации дисплея QEMU показывает заглушку 640x480, затем идёт заставка TianoCore на чёрном фоне
1280x800, и только потом BdsDxe дописывает свои строки сверху экрана. Поэтому тест ждёт кадр,
отличный от заглушки по размеру, с не-чёрными пикселями в верхней четверти; заставка (пиксели только
по центру) и заглушка условию не удовлетворяют.

Стенд не проверяет Secure Boot: `OVMF_VARS.4m.fd` — пустое хранилище переменных (ключей нет,
`SetupMode=1`, подпись не проверяется), в штатном образе прошивки нет отладочных сообщений SEC,
поэтому `debug.log` тестом не читается. Для T-SB-1…7 и T-BOOT-1…7 нужны прошивка выпуска с ключами
и диагностическая сборка.

## Системный диск

- загрузочный раздел ESP (FAT32), на нём UKI с EFI Stub;
- UKI собирается `ukify` (`systemd-ukify`), подписывается `sbsign`/`sbsigntools`
  (ключ организации — в db; см. `docs/architecture.md`) — на машине пока не установлены;
- ядро — своя сборка (Lockdown, IMA), а не хостовое: в хостовом ядре IMA выключен;
- initramfs с политикой IMA (`docs/architecture.md#os`).

## Состояние этой машины

- `pacman -Qu` — пусто (система обновлена);
- `systemctl is-active docker` — `active`;
- дерево EDK II для сверки ссылок: клон `edk2-stable202608`
  (`git clone --depth 1 --branch edk2-stable202608 https://github.com/tianocore/edk2.git <dir>`),
  HEAD `2970e5699ba6267f3384ffab20f96647578aebc8`; реестр — `docs/reference/edk2-stable202608-anchors.json`,
  проверка — `python3 tools/edk2/check_anchors.py <dir> docs/reference/edk2-stable202608-anchors.json docs/*.md AGENTS.md`.

## Окружение сборки

Чего требует инструментарий выпуска и что есть на машине (`pacman -Q`, 2026-12-05):

| инструмент | назначение | на машине |
| --- | --- | --- |
| `nasm` | обязателен для сборки OVMF | нет (в репозитории 3.02-1.1) |
| GCC toolchain | сборка EDK II | 16.2.1 |
| `git` | клон дерева EDK II | 2.56.1-1.1 |
| `systemd-ukify` (`ukify`) | сборка UKI | нет (в репозитории 262.2-1) |
| `sbsigntools` (`sbsign`) | подпись UKI | нет (в репозитории 0.9.5-5) |
| `efitools` | подпись ключей Secure Boot | 1.9.2-8.1 |
| инструменты сборки ядра | своя сборка ядра (Lockdown, IMA) | не проверялось |

Сборка изделия на этой машине пока невозможна: нет `nasm`. Ставить — при начале реализации.

## Повторяемость

Всё перечисленное проверяется командами из `AGENTS.md` (раздел «Инструменты и проверки»); дымовой тест
останавливает QEMU и swtpm при любом исходе и не оставляет процессов.

## Условия испытаний выпуска

Хост защищает SEC, состояние swtpm и сведения о принятом выпуске вне снимков ВМ. На время сеанса системный образ с ESP доступен только для чтения. Изменяемые данные размещаются отдельно. Сведения о пакетах выше относятся к исходному стенду. Дымовой тест не подтверждает работу защитных механизмов изделия.

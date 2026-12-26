#!/usr/bin/env python3
"""Стенд изделия: QEMU/KVM q35 + swtpm 2.0 + QMP.

usage:
  harness.py --boot --diag --expect bds [--profile hardened] [--timeout S]
  harness.py --pcr-dump --debugcon <файл debug.log>

Запускает собранную прошивку (build.py) под swtpm, снимает экран через QMP,
ведёт debugcon и при любом исходе останавливает QEMU/swtpm. Рабочий каталог
сохраняется как evidence (BUILD_ROOT/run/<профиль>).

Контракт стенда:
  --diag          отдельный тестовый образ HB_DIAG_CODE.fd, снимок консоли при BDS;
"""

import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

import config
import scenarios
from observations import BOOT_FAULT_HALTS, FAULT_HALTS, check_pcr, pcr_frames, wait_marker
from qmp import screendump, send_keys
from stand import (Stand, disk_with_changed_disk_guid, disk_with_extra_esp_file, disk_without_uki,
                   disk_with_tampered_uki, drop_secure_boot_keys, disk_with_foreign_signature, disk_without_signature)

SCREEN_TIMEOUT = 90.0


def wait_kernel(stand, timeout, debug_start):
    """После M3 ждём старт Linux в serial или явный останов в debugcon."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for line in stand.debugcon_text().splitlines(keepends=True)[debug_start:]:
            if line.endswith("\n") and line.startswith("HB-HALT "):
                return line.rstrip("\r\n")
        if stand.serial_log.exists():
            serial = stand.serial_log.read_text(encoding="utf8", errors="replace")
            for line in serial.splitlines(keepends=True):
                if "HB-OS-HALT" in line:
                    raise RuntimeError(line.strip())
                if line.endswith("\n") and re.match(r"^HB-INIT-READY rootfs=ext4 lockdown=integrity ima=enforce pcr10=", line):
                    return line.rstrip("\r\n")
        if stand.qemu.poll() is not None:
            raise RuntimeError("QEMU завершился до запуска ядра или HB-HALT")
        status = stand.status()
        if not status.get("running"):
            raise RuntimeError(f"ВМ остановлена до загрузки Linux: {status}")
        time.sleep(0.2)
    raise RuntimeError(f"после успешного входа за {timeout} с не наблюдалось старта ядра или HB-HALT")


UKI_VARIANTS = {
    "uki-unsigned": disk_without_signature,
    "uki-foreign": disk_with_foreign_signature,
    "uki-tamper": disk_with_tampered_uki,
}

DISK_VARIANTS = {
    **UKI_VARIANTS,
    "esp-extra": disk_with_extra_esp_file,
    "esp-missing-uki": disk_without_uki,
    "disk-guid-change": disk_with_changed_disk_guid,
}


def validate_boot(parser, args):
    """Отсеять конфликтующие проверки до изменения диска, TPM или переменных."""
    faults = [name for name in BOOT_FAULT_HALTS if getattr(args, name.replace("-", "_"))]
    if len(faults) + bool(args.inject) + args.no_tpm > 1:
        parser.error("за один запуск допустима только одна неисправность")
    fault = faults[0] if faults else None
    if fault or args.inject or args.no_tpm:
        if (not args.boot or args.script or args.crash_during_write or args.expect == "bds"
                or args.pcr is not None or args.recompute_eventlog or args.pcr_dump or args.send_key is not None):
            parser.error("неисправность требует отдельного запуска --boot с ожиданием останова")
        if args.pcr_banks != "sha256":
            parser.error("неисправность несовместима с изменением банков TPM через --pcr-banks")
        if fault and args.expect != "halt":
            parser.error(f"--{fault} требует --expect halt")
        if fault in DISK_VARIANTS and not args.disk:
            parser.error(f"--{fault} требует --disk")
        if fault == "drop-pk" and not args.preserve:
            parser.error("--drop-pk требует --preserve")
        if (fault in UKI_VARIANTS) != (args.boot_password is not None):
            parser.error("среди неисправностей только проверки UKI требуют и допускают --boot-password")
        args.expect = "halt"
    if args.boot_password is not None:
        if (not args.boot or args.script or args.crash_during_write or args.send_key is not None
                or args.pcr is not None or args.recompute_eventlog or args.pcr_dump):
            parser.error("--boot-password требует отдельного запуска --boot")
        if args.expect == "halt" and args.boot_expect not in (None, "halt"):
            parser.error("--expect halt несовместим с ожиданием boot или retry")
        args.boot_expect = args.boot_expect or ("halt" if args.expect == "halt" else "boot")
    elif args.boot_role != "user" or args.boot_expect is not None:
        parser.error("--boot-role и --boot-expect требуют --boot-password")
    return fault


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=sorted(config.PROFILES), default="hardened")
    parser.add_argument("--boot", action="store_true", help="запустить ВМ")
    parser.add_argument("--expect", choices=("bds", "halt"), help="ожидаемая фаза")
    parser.add_argument("--timeout", type=float, default=SCREEN_TIMEOUT)
    parser.add_argument("--send-key", metavar="KEYS", help="клавиши через QMP после достижения фазы")
    parser.add_argument("--boot-password", metavar="PASSWORD",
                        help="ввести пароль в предзагрузочное приглашение M3 и дождаться итога")
    parser.add_argument("--boot-expect", choices=("boot", "retry", "halt"),
                        help="ожидаемый итог --boot-password (halt при --expect halt, иначе boot)")
    parser.add_argument("--boot-role", choices=("user", "admin"), default="user",
                        help="роль входа: admin посылает Tab в приглашении M3 (по умолчанию user)")
    parser.add_argument("--debugcon", nargs="?", const="-", metavar="FILE",
                        help="вывести debugcon (из файла или текущего прогона)")
    parser.add_argument("--pcr-dump", action="store_true", help="разобрать кадры HB-PCR из debugcon")
    parser.add_argument("--diag", action="store_true", help="диагностическая сборка (маркеры self-test)")
    parser.add_argument("--script", choices=("m10-selftest", "m10-lock-reboot", "journal-append",
                                             "auth-login", "auth-provision", "auth-reset",
                                             "auth-change", "auth-unlock", "auth-end-session",
                                             "auth-lockout-reboot", "auth-admin-fallback",
                                             "auth-keyboard", "auth-keyboard-reset"),
                        help="сценарий стенда")
    parser.add_argument("--keys", help="пароль/секрет или несколько попыток через '|'")
    parser.add_argument("--release-secret", help="секрет выпуска, вводимый в прошивку")
    parser.add_argument("--user-password", help="пароль пользователя для первичной настройки")
    parser.add_argument("--admin-password", help="пароль администратора для первичной настройки")
    parser.add_argument("--role", choices=("user", "admin"), help="роль входа")
    parser.add_argument("--target", choices=("user", "admin"), help="роль для смены пароля")
    parser.add_argument("--no-tpm", action="store_true", help="запустить ВМ без эмулятора TPM")
    parser.add_argument("--crash-during-write", action="store_true",
                        help="оборвать питание посреди записи M10 и проверить поколение после перезапуска")
    parser.add_argument("--pcr-banks", default="sha256",
                        help="активные банки swtpm при подготовке (по умолчанию sha256)")
    parser.add_argument("--pcr", metavar="LIST",
                        help="сверить PCR (например 0,2,4,7) с независимым пересчётом TCG Event Log")
    parser.add_argument("--recompute-eventlog", action="store_true",
                        help="пересчитать PCR из кадров HB-EVT и сравнить с фактическими")
    parser.add_argument("--inject",
                        choices=tuple(FAULT_HALTS),
                        help="диагностическая инъекция отказа TCG2 либо моделирование S3 в SEC")
    parser.add_argument("--code", metavar="FILE",
                        help="кодовая часть pflash из приватной копии (по умолчанию собранная прошивка)")
    parser.add_argument("--disk", metavar="FILE",
                        help="образ GPT-диска выпуска, подключается readonly (по умолчанию диск не подключается)")
    parser.add_argument("--esp-extra", action="store_true",
                        help="отрицательная проверка M5: копия диска в tmp с лишним файлом на ESP "
                             "(требует --disk и --expect halt; ожидается HB-BOOT-04)")
    parser.add_argument("--esp-missing-uki", action="store_true",
                        help="отрицательная проверка M5: копия диска в tmp без UKI "
                             "(требует --disk и --expect halt; ожидается HB-BOOT-05)")
    parser.add_argument("--uki-unsigned", action="store_true", help="T-BOOT-1, UKI без подписи")
    parser.add_argument("--uki-foreign", action="store_true", help="T-BOOT-2, UKI с чужой подписью")
    parser.add_argument("--uki-tamper", action="store_true",
                        help="отрицательная проверка M6: копия диска в tmp с изменённым UKI "
                             "(требует --disk и --expect halt; ожидается HB-BOOT-02)")
    parser.add_argument("--disk-guid-change", action="store_true",
                        help="отрицательная проверка M9: копия диска в tmp с чужим DiskGUID обеих "
                             "копий GPT (требует --disk и --expect halt; ожидается HB-HW-02)")
    parser.add_argument("--pci-extra", action="store_true",
                        help="отрицательная проверка M9: лишнее PCI-устройство "
                             "(требует --expect halt; ожидается HB-HW-01)")
    parser.add_argument("--preserve", action="store_true",
                        help="повторный старт на сохранённых TPM и образе переменных прошлого прогона")
    parser.add_argument("--drop-pk", action="store_true",
                        help="перед повторным стартом удалить ключи Secure Boot через переменные "
                             "сервисы диагностической сборки (требует --preserve, --expect halt "
                             "и собранный --diag; ожидается HB-SB-01)")
    args = parser.parse_args(argv)

    fault = validate_boot(parser, args)
    if fault in DISK_VARIANTS:
        try:
            args.disk = DISK_VARIANTS[fault](Path(args.disk))
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"HB-E2E-FAIL {fault} {error}")
            return 1
    if args.drop_pk:
        try:
            drop_secure_boot_keys(args.profile, args.timeout, args.disk)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            print(f"HB-SCRIPT-FAIL drop-pk {error}")
            return 1

    if args.code is None and (args.diag or args.script or args.crash_during_write):
        args.code = config.diagnostic_code(args.profile)
    if args.inject == "tpm-extra-bank":
        args.pcr_banks = "sha256,sha1"
    elif args.inject == "tpm-inactive-sha256":
        args.pcr_banks = "sha1"

    if args.crash_during_write or args.script:
        try:
            return scenarios.run(args)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            print(f"HB-SCRIPT-FAIL {args.script or 'crash-during-write'} {error}")
            return 1

    if not args.boot and args.debugcon is None and not args.pcr_dump:
        parser.print_help()
        return 2

    if not args.boot:
        if args.debugcon not in (None, "-"):
            text = Path(args.debugcon).read_text(encoding="utf8", errors="replace")
        else:
            text = ""
        if args.pcr_dump:
            frames = pcr_frames(text)
            if not frames:
                print("HB-E2E-FAIL нет кадров HB-PCR в debugcon")
                return 1
            for index in sorted(frames):
                print(f"PCR {index}={frames[index]}")
        else:
            print(text, end="")
        return 0

    try:
        with Stand(args.profile, pcr_banks=args.pcr_banks, no_tpm=args.no_tpm, inject=args.inject,
                   code=args.code, disk=args.disk, preserve=args.preserve,
                   pci_extra=args.pci_extra) as stand:
            if not args.expect and not (args.pcr or args.recompute_eventlog):
                args.expect = "bds"
            # При вводе пароля ожидание останова откладывается: до входа его
            # не будет, halt наступает уже после отправки пароля.
            if args.expect and not (args.expect == "halt" and args.boot_password is not None):
                stand.wait_phase(args.expect, args.timeout, fault)
            if args.pcr or args.recompute_eventlog:
                return check_pcr(stand, args.pcr or "0,2,4,5,7", args.timeout)
            if args.boot_password is not None:
                import keyboard
                wait_marker(stand, r"^M3-BOOT-INPUT", args.timeout)
                if args.boot_role == "admin":
                    # Tab под Lockdown переключает роль; ждём приглашение admin.
                    start = stand.debugcon_text().count("\n")
                    keyboard.press(stand, "tab")
                    wait_marker(stand, r"^M3-BOOT-INPUT role=admin$", args.timeout, start)
                start = stand.debugcon_text().count("\n")
                keyboard.submit(stand, args.boot_password)
                line, _ = wait_marker(
                    stand, r"^(?:M3-BOOT-OK |M3-BOOT-REFUSED|HB-HALT |M3-BOOT-RETRY)",
                    args.timeout, start)
                print(line)
                if line.startswith("M3-BOOT-OK"):
                    if args.boot_role == "admin":
                        keyboard.boot_from_admin(stand, args.timeout, start)
                    # Готовность подтверждает подписанный init после перехода на ext4.
                    # Таймаут или выход QEMU не являются подтверждением останова.
                    line = wait_kernel(stand, args.timeout, start)
                    print(line)
                elif fault in UKI_VARIANTS:
                    raise RuntimeError("проверка UKI не дошла до успешного входа M3")
                observed = ("boot" if line.startswith("HB-INIT-READY") else
                            "retry" if line.startswith("M3-BOOT-RETRY") else "halt")
                print(f"HB-BOOT-OBSERVED {observed}")
                if observed != args.boot_expect:
                    print(f"HB-BOOT-FAIL ожидалось {args.boot_expect}, получено {observed}")
                    return 1
                if args.boot_expect == "halt":
                    stand.wait_phase("halt", args.timeout, fault)
            if args.send_key:
                send_keys(stand.sock, args.send_key)
                time.sleep(1.0)
                screendump(stand.sock, stand.console)
            if args.pcr_dump:
                wait_marker(stand, r"HB-TCG-SELFTEST (OK|FAIL)", args.timeout)
                frames = pcr_frames(stand.debugcon_text())
                if not frames:
                    raise RuntimeError("нет показаний PCR в debugcon")
                for index in sorted(frames):
                    print(f"PCR {index}={frames[index]}")
            phase = args.expect or "boot"
            print(f"HB-E2E-OK phase={phase} debugcon={stand.debug_log} console={stand.console}")
            return 0
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"HB-E2E-FAIL {error}")
        work = config.run_dir(args.profile)
        for name in ("swtpm.err", "qemu.err"):
            path = work / name
            if path.exists():
                tail = path.read_text(errors="replace")[-300:].strip()
                if tail:
                    print(f"HB-DIAG {name}: {tail}")
        debug = work / "debug.log"
        if debug.exists():
            lines = debug.read_text(errors="replace").splitlines()[-10:]
            for line in lines:
                print(f"HB-DIAG debugcon: {line}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

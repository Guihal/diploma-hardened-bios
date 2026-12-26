"""Приёмка на одноразовых VARS и TPM. Рабочие учётные записи не используются."""
import argparse
from pathlib import Path
import tempfile
import shutil
import subprocess
import time

import config
import keyboard
import release
import tcg_acceptance
from harness import DISK_VARIANTS, UKI_VARIANTS, wait_kernel
from observations import BOOT_FAULT_HALTS, HALT_LINE, wait_marker
from qmp import qmp_command, screendump
from stand import Stand

USER = "acceptance-user-01"
ADMIN = "acceptance-admin-02"


class Console:
    def __init__(self, stand, timeout):
        self.stand = stand
        self.timeout = timeout
        self.started = time.monotonic()
        self.start = 0

    def expect(self, marker):
        line, _ = wait_marker(self.stand, "^M3-" + marker + "$", self.timeout, self.start)
        lines = self.stand.debugcon_text().splitlines()
        self.start = lines.index(line, self.start) + 1
        print(f"{time.monotonic() - self.started:.1f}s {line}", flush=True)

    def send(self, value):
        keyboard.submit(self.stand, value)

    def key(self, key):
        keyboard.press(self.stand, key)

    def setup(self, secret):
        self.expect("SETUP-INPUT role=release")
        self.send("invalid-release-01")
        self.expect("SETUP-RETRY .*")
        self.expect("SETUP-INPUT role=release")
        for role, value in (("user", secret), ("admin", USER)):
            self.send(value)
            self.expect("SETUP-INPUT role=" + role)
        self.send(ADMIN)
        self.expect("SETUP-OK")
        self.expect("BOOT-INPUT role=user")

    def login(self, role, password):
        if role == "admin":
            self.key("tab")
            self.expect("BOOT-INPUT role=admin")
        self.send(password)
        self.expect("BOOT-OK role=" + role)
        if role == "admin":
            self.expect("ADMIN-MENU")

    def linux(self):
        outcome = wait_kernel(self.stand, self.timeout, self.start)
        if not outcome.startswith("HB-INIT-READY"):
            raise RuntimeError(outcome)
        if "M5-BOOT-SEAL export=1 lock=1" not in self.stand.debugcon_text():
            raise RuntimeError("Нет подтверждения экспорта и закрытия TPM")
        print(outcome, flush=True)

    def capture(self, path, journal):
        # Меню занимает верхние 12 строк. Заполненная страница журнала доходит до низа.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            screendump(self.stand.sock, path)
            pixels = path.read_bytes().split(b"\n", 3)[3]
            half = len(pixels) // 2
            bottom = half - pixels[half:].count(0)
            top = half - pixels[:half].count(0)
            if top > 3000 and (bottom > 3000 if journal else bottom < 1000):
                return
            time.sleep(0.25)
        raise RuntimeError(f"Не появился ожидаемый экран {path.name}")

    def read_journal(self, directory):
        self.send("1")
        self.capture(directory / "journal.ppm", True)
        self.send("q")
        self.capture(directory / "return.ppm", False)

    def administer(self):
        self.login("admin", ADMIN)
        self.key("1")
        self.expect("ADMIN-RESULT status=success")
        self.expect("ADMIN-MENU")
        for key, role, value in (("2", "user", USER), ("3", "admin", ADMIN)):
            self.key(key)
            self.expect("CHANGE-INPUT role=" + role)
            self.send("short")
            self.expect("ADMIN-RESULT status=length-violation")
            self.expect("ADMIN-MENU")
            self.key(key)
            self.expect("CHANGE-INPUT role=" + role)
            self.send(value + "-new")
            self.expect("ADMIN-RESULT status=success")
            self.expect("ADMIN-MENU")
        self.key("esc")
        self.expect("ADMIN-LOGOUT")
        self.expect("BOOT-INPUT role=user")


def check_password_events(variables):
    reader = config.BUILD_ROOT / "apps/hb-journal"
    report = subprocess.run([reader, "--varstore", variables], check=True, capture_output=True,
                            text=True, timeout=20).stdout.splitlines()
    for target in ("пользователя", "администратора"):
        for action, level, result in (("Отказ в смене", "высокий", 1), ("Смена", "низкий", 0)):
            name = f"{action} пароля {target} |"
            fields = f"{level} субъект=2 результат={result} права=1"
            if not any(name in line and fields in line for line in report):
                raise RuntimeError(f"В журнале отсутствует {name} {fields}")
    print("HB-PASSWORD-EVENTS-OK", flush=True)


def rejected_boot(seed, fault, timeout):
    with tempfile.TemporaryDirectory(dir=seed.parent) as tmp:
        work = Path(tmp) / "copy"
        shutil.copytree(seed, work)
        disk = DISK_VARIANTS[fault](release.DISK) if fault in DISK_VARIANTS else release.DISK
        with Stand("hardened", preserve=True, work=work, disk=disk, pci_extra=fault == "pci-extra") as vm:
            ui = Console(vm, timeout)
            if fault in UKI_VARIANTS:
                ui.expect("BOOT-INPUT role=user")
                ui.login("user", USER)
            line, match = wait_marker(vm, HALT_LINE, timeout, ui.start)
            if (int(match[1], 16), match[2], match[3]) != BOOT_FAULT_HALTS[fault]:
                raise RuntimeError(f"{fault}: неожиданный останов {line}")
            if fault not in UKI_VARIANTS and "M3-BOOT-INPUT" in vm.debugcon_text():
                raise RuntimeError(f"{fault}: открыт ввод пароля")
            if fault in UKI_VARIANTS:
                message = "Дайджест UKI" if fault == "uki-tamper" else "Secure Boot не подтвердил подпись UKI"
                if f"HB-REASON code=HB-BOOT-02 text={message}" not in vm.debugcon_text():
                    raise RuntimeError(f"{fault}: неверное объяснение причины останова")
            print(f"{fault} {line}", flush=True)


def close_window(stand):
    # При закрытии окна последний query-status может совпасть с разрывом QMP.
    if "return" not in qmp_command(stand.sock, {"execute": "quit"}) or stand.wait_exit() != 0:
        raise RuntimeError("Ошибка завершения QEMU")


def check_epoll(pid):
    # Опрос QMP может скрыть зависание TPM. Проверяем и сам выбор fdmon (Q2).
    targets = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            targets.add(str(fd.readlink()))
        except FileNotFoundError:
            continue  # QEMU успел закрыть временный дескриптор
    if "anon_inode:[io_uring]" in targets or "anon_inode:[eventpoll]" not in targets:
        raise RuntimeError("QEMU не перешёл на профиль epoll без io_uring")
    print("HB-QEMU-EPOLL-OK")


def run(directory, timeout, faults):
    if not release.SECRET_FILE.is_file():
        raise ValueError("Нет секрета выпуска")
    secret = release.SECRET_FILE.read_text().strip()
    for case in ("setup", "admin", "user", "reset"):
        if case == "admin" and faults:
            for fault in (*DISK_VARIANTS, "pci-extra"):
                rejected_boot(directory / "vm", fault, timeout)
        stand = Stand("hardened", preserve=case != "setup", disk=release.DISK, work=directory / "vm")
        with stand:
            ui = Console(stand, timeout)
            if case == "setup":
                check_epoll(stand.qemu.pid)
                ui.setup(secret)
                continue
            ui.expect("BOOT-INPUT role=user")
            if case == "reset":
                ui.key("f9")
                ui.expect("RESET-INPUT role=release")
                ui.send(secret)
                ui.expect("RESET-OK")
                ui.expect("SETUP-INPUT role=release")
                close_window(stand)
                continue
            if case == "admin":
                ui.administer()
                ui.login("admin", ADMIN + "-new")
                ui.key("ret")
            else:
                ui.send(USER)
                ui.expect("BOOT-RETRY .*")
                ui.expect("BOOT-INPUT role=user")
                ui.login("user", USER + "-new")
            ui.linux()
            tcg_acceptance.verify(stand, directory / (case + ".tcg"))
            if case == "admin":
                check_password_events(stand.work / "HB_VARS.fd")
            ui.capture(directory / (case + ".ppm"), False)
            if case == "user":
                ui.read_journal(directory)
            for log in ("debug.log", "serial.log", "HB_VARS.fd", "swtpm.log"):
                shutil.copyfile(stand.work / log, directory / f"{case}-{log}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=360)
    parser.add_argument("--output", type=Path, help="новый приватный каталог результатов")
    parser.add_argument("--faults", action="store_true", help="проверить отказы M9, M5 и M6 на копиях")
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(mode=0o700)
        run(args.output.resolve(), args.timeout, args.faults)
    else:
        with tempfile.TemporaryDirectory(dir=config.BUILD_ROOT) as tmp:
            run(Path(tmp), args.timeout, args.faults)
    print("HB-ACCEPTANCE-OK")

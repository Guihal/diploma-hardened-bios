#!/usr/bin/env python3
"""Стенд изделия: QEMU/KVM q35 + swtpm 2.0 + QMP.

usage:
  harness.py --boot --expect bds [--profile hardened] [--timeout S]
  harness.py --boot --expect bds --send-key esc
  harness.py --pcr-dump --debugcon <файл debug.log>

Запускает собранную прошивку (build.py) под swtpm, снимает экран через QMP,
ведёт debugcon и при любом исходе останавливает QEMU/swtpm. Рабочий каталог
сохраняется как evidence (BUILD_ROOT/run/<профиль>).

Контракт стенда:
  --boot          запуск ВМ и ожидание фазы (--expect bds|halt);
  --send-key      отправка клавиш через QMP после достижения фазы;
  --screendump    снимок консоли (по умолчанию сохраняется всегда);
  --debugcon      вывод журнала диагностического порта;
  --pcr-dump      разбор кадров HB-PCR из debugcon (диагностическая сборка).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import config

MIN_TEXT_PIXELS = 500
SCREEN_TIMEOUT = 90.0
QCODE = {
    **{chr(c): chr(c) for c in range(ord("a"), ord("z") + 1)},
    **{str(d): str(d) for d in range(10)},
    " ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal",
    "esc": "esc", "enter": "ret", "backspace": "backspace", "tab": "tab",
    "up": "up", "down": "down", "left": "left", "right": "right",
    "f1": "f1", "f2": "f2", "f3": "f3", "f4": "f4", "f5": "f5", "f6": "f6",
    "f7": "f7", "f8": "f8", "f9": "f9", "f10": "f10", "f11": "f11", "f12": "f12",
}


def _wait_socket(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError(f"не появился сокет {path}")


def _recv_line(sock):
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.decode("utf8", "replace")


def qmp_connect(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            sock = socket.socket(socket.AF_UNIX)
            sock.settimeout(2)
            sock.connect(str(path))
            if "QMP" in _recv_line(sock):
                return sock
            sock.close()
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("QMP-сокет не появился")


def qmp_command(sock, payload, timeout=10.0):
    sock.sendall((json.dumps(payload) + "\n").encode())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            answer = json.loads(_recv_line(sock))
        except ValueError:
            continue
        if "return" in answer or "error" in answer:
            return answer
    raise RuntimeError(f"нет ответа QMP на {payload['execute']}")


def screendump(sock, path):
    answer = qmp_command(sock, {"execute": "screendump", "arguments": {"filename": str(path)}})
    if "error" in answer:
        raise RuntimeError(f"screendump: {answer['error']}")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError("снимок консоли не записан")


def frame_signature(path):
    """(ширина, высота, не-чёрные пиксели в верхней четверти кадра)."""
    header = path.read_bytes().split(b"\n", 3)
    width, height = (int(value) for value in header[1].split())
    body = header[3]
    lit = sum(1 for index in range(0, width * (height // 4) * 3, 3)
              if body[index] or body[index + 1] or body[index + 2])
    return width, height, lit


def wait_screen(sock, path, timeout, idle):
    """Ждёт экран BdsDxe: его строки идут сверху, заставка TianoCore — по центру."""
    deadline = time.monotonic() + timeout
    signature = idle
    while time.monotonic() < deadline:
        screendump(sock, path)
        signature = frame_signature(path)
        if signature[:2] != idle[:2] and signature[2] >= MIN_TEXT_PIXELS:
            return signature
        time.sleep(0.2)
    raise RuntimeError(
        f"фаза bds не достигнута за {timeout} с: кадр {signature[0]}x{signature[1]}, "
        f"{signature[2]} не-чёрных пикселей в верхней четверти (нужно {MIN_TEXT_PIXELS})")


def send_keys(sock, keys):
    qcodes = []
    for char in keys:
        name = QCODE.get(char.lower() if len(char) == 1 else char)
        if name is None:
            raise RuntimeError(f"неизвестная клавиша: {char!r}")
        qcodes.append({"type": "qcode", "data": name})
    answer = qmp_command(sock, {"execute": "send-key", "arguments": {"keys": qcodes}})
    if "error" in answer:
        raise RuntimeError(f"send-key: {answer['error']}")


class Stand:
    """Запуск swtpm и QEMU с гарантированной остановкой обоих процессов."""

    def __init__(self, profile, preserve=False, pcr_banks="sha256", no_tpm=False, inject=None, code=None):
        self.profile = profile
        self.preserve = preserve
        self.pcr_banks = pcr_banks
        self.no_tpm = no_tpm
        self.inject = inject
        self.code = code
        self.work = config.run_dir(profile)
        self.tpm_dir = self.work / "tpm"
        self.debug_log = self.work / "debug.log"
        self.console = self.work / "console.ppm"
        self.qemu = None
        self.swtpm = None
        self.sock = None

    def __enter__(self):
        code = Path(self.code) if self.code else config.firmware_code(self.profile)
        if not code.exists():
            raise RuntimeError(f"нет прошивки: {code} (сначала tools/hb/build.py)")
        if self.preserve and (self.work / "HB_VARS.fd").exists() and self.tpm_dir.is_dir():
            # Повторный старт после обрыва: TPM и образ переменных сохраняются.
            for name in ("debug.log", "console.ppm", "qemu.err", "swtpm.err", "swtpm.log"):
                (self.work / name).unlink(missing_ok=True)
        else:
            shutil.rmtree(self.work, ignore_errors=True)
            self.work.mkdir(parents=True, exist_ok=True)
            self.tpm_dir.mkdir(parents=True, exist_ok=True)
            # Подготовка swtpm: для испытаний изделия активен только банк SHA-256
            # (docs/environment.md). Прошивка маску проверяет, но не меняет.
            prepared = subprocess.run(
                ["swtpm_setup", "--tpm2", "--tpmstate", str(self.tpm_dir), "--pcr-banks", self.pcr_banks],
                capture_output=True, text=True)
            if prepared.returncode != 0:
                raise RuntimeError(f"swtpm_setup: {prepared.stderr.strip() or prepared.stdout.strip()}")
            shutil.copyfile(config.variables(self.profile), self.work / "HB_VARS.fd")
        self.qemu_err = open(self.work / "qemu.err", "w")
        self.swtpm_err = open(self.work / "swtpm.err", "w")
        if not self.no_tpm:
            self.swtpm = subprocess.Popen(
                ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.tpm_dir}",
                 "--ctrl", f"type=unixio,path={self.tpm_dir / 'swtpm.sock'}",
                 "--log", f"file={self.work / 'swtpm.log'},level=20"],
                stdout=self.swtpm_err, stderr=self.swtpm_err)
            _wait_socket(self.tpm_dir / "swtpm.sock", 10)
        qemu = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-m", "1024", "-smp", "2",
                "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,file={self.work / 'HB_VARS.fd'}"]
        if not self.no_tpm:
            qemu += ["-chardev", f"socket,id=chrtpm,path={self.tpm_dir / 'swtpm.sock'}",
                     "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0"]
        if self.inject and self.inject.startswith("tcg-"):
            # Инъекция читается доработанными Tcg2Pei/Tcg2Dxe только в диагностической сборке.
            qemu += ["-fw_cfg", f"name=opt/hb/tcg-fault,string={self.inject}"]
        if self.inject == "sec-s3":
            # Пауза до первого исполнения: CMOS выставляется через QMP, затем запуск.
            qemu += ["-S"]
        qemu += ["-display", "none", "-vga", "std", "-net", "none", "-monitor", "none", "-serial", "none",
                 "-qmp", f"unix:{self.work / 'qmp.sock'},server=on,wait=off",
                 "-debugcon", f"file:{self.debug_log}", "-global", "isa-debugcon.iobase=0x402"]
        self.qemu = subprocess.Popen(qemu, stdout=self.qemu_err, stderr=self.qemu_err)
        self.sock = qmp_connect(self.work / "qmp.sock", 15)
        qmp_command(self.sock, {"execute": "qmp_capabilities"})
        if self.inject == "sec-s3":
            # Смоделировать S3: CMOS 0x0F = 0xFE — тот же вход, что видит IsS3Resume().
            for command in ("o /b 0x70 0x0f", "o /b 0x71 0xfe"):
                answer = qmp_command(
                    self.sock,
                    {"execute": "human-monitor-command", "arguments": {"command-line": command}})
                if "error" in answer:
                    raise RuntimeError(f"HMP {command}: {answer['error']}")
            qmp_command(self.sock, {"execute": "cont"})
        return self

    def __exit__(self, *exc):
        if self.sock is not None:
            self.sock.close()
        for process in (self.qemu, self.swtpm):
            if process is None:
                continue
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        self.qemu_err.close()
        self.swtpm_err.close()
        return False

    def wait_phase(self, phase, timeout):
        if phase == "bds":
            screendump(self.sock, self.console)
            idle = frame_signature(self.console)
            wait_screen(self.sock, self.console, timeout, idle)
            return
        if phase == "halt":
            # Останов доказывается строкой HB-HALT и отсутствием дальнейшего вывода.
            line, _ = wait_marker(self, r"HB-HALT post=0x[0-9a-f]+ code=HB-[A-Z]+-\d+", timeout)
            print(line.strip())
            time.sleep(2.0)
            if self.debugcon_text().count("HB-HALT") != 1:
                raise RuntimeError("после останова появился повторный HB-HALT")
            return
        raise RuntimeError(f"неизвестная фаза {phase!r}")

    def debugcon_text(self):
        if not self.debug_log.exists():
            return ""
        return self.debug_log.read_text(encoding="utf8", errors="replace")


def pcr_frames(text):
    """Кадры диагностической сборки: `HB-PCR <index> <hex digest>`."""
    frames = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "HB-PCR" and parts[1].isdigit():
            frames[int(parts[1])] = parts[2].lower()
    return frames


def wait_marker(stand, pattern, timeout):
    """Ждёт строку debugcon по регулярному выражению; возвращает (строку, match)."""
    regex = re.compile(pattern)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for line in stand.debugcon_text().splitlines():
            match = regex.search(line)
            if match:
                return line, match
        time.sleep(0.2)
    raise RuntimeError(f"маркер {pattern!r} не появился за {timeout} с в debugcon")


def script_selftest(profile, pcr_banks, timeout):
    """M10 self-test: запись и перечитывание диагностического индекса."""
    with Stand(profile, pcr_banks=pcr_banks) as stand:
        line, _ = wait_marker(stand, r"M10-SELFTEST OK index=0x[0-9a-fA-F]+ size=\d+ generation=\d+", timeout)
        print(line)
        print(f"M10-SCRIPT-OK script=m10-selftest debugcon={stand.debug_log}")
        return 0


def script_journal_append(profile, pcr_banks, timeout, code=None):
    """M7: запись события в журнал, сверка окна и измерение в PCR 6."""
    with Stand(profile, pcr_banks=pcr_banks, code=code) as stand:
        line, _ = wait_marker(stand, r"JOURNAL-OK seq=\d+ head=[0-9a-fA-F]+ state=\w+", timeout)
        print(line)
        print(f"JOURNAL-SCRIPT-OK script=journal-append debugcon={stand.debug_log}")
        return 0


def script_crash(profile, pcr_banks, timeout):
    """Обрыв питания посреди записи: после перезапуска принимается только старое
    либо только новое поколение, смеси нет."""
    with Stand(profile, pcr_banks=pcr_banks) as stand:
        _, match = wait_marker(stand, r"M10-WRITE-BEGIN generation=(\d+)", timeout)
        target = int(match.group(1))
        qmp_command(stand.sock, {"execute": "quit"})
        time.sleep(0.5)
    with Stand(profile, preserve=True) as stand:
        _, match = wait_marker(stand, r"M10-SELFTEST BEGIN index=0x[0-9a-fA-F]+ generation=(\d+)", timeout)
        recovered = int(match.group(1))
        if recovered not in (target - 1, target):
            print(f"M10-CRASH-FAIL recovered={recovered} expected={target - 1} или {target}")
            return 1
        wait_marker(stand, r"M10-SELFTEST OK", timeout)
        state = "new" if recovered == target else "old"
        print(f"M10-CRASH-OK generation={recovered} state={state}")
        return 0


def script_lock_reboot(profile, pcr_banks, timeout):
    """Две загрузки: Lock() в первой, повторное открытие хранилища во второй."""
    with Stand(profile, pcr_banks=pcr_banks) as stand:
        wait_marker(stand, r"M10-LOCK OK", timeout)
        qmp_command(stand.sock, {"execute": "quit"})
        time.sleep(0.5)
    with Stand(profile, preserve=True) as stand:
        try:
            line, _ = wait_marker(stand, r"M10-SELFTEST OK", timeout)
        except RuntimeError as error:
            print(f"M10-REBOOT-FAIL {error}")
            return 1
        print(f"M10-REBOOT-OK {line.strip()}")
        return 0


def check_pcr(stand, indices_text, timeout):
    """Сверить фактические PCR с независимым пересчётом по кадрам HB-EVT."""
    wanted = [int(part) for part in indices_text.split(",") if part.strip()]
    wait_marker(stand, r"HB-TCG-SELFTEST (OK|FAIL)", timeout)
    text = stand.debugcon_text()
    events = []
    actual = {}
    for raw in text.splitlines():
        match = re.match(r"HB-EVT pcr=(\d+) type=0x([0-9a-fA-F]+) sha256=([0-9a-fA-F]{64})", raw)
        if match and not actual:
            events.append((int(match.group(1)), int(match.group(2), 16), bytes.fromhex(match.group(3))))
        match = re.match(r"HB-PCRA index=(\d+) actual=([0-9a-fA-F]{64}) recomputed=([0-9a-fA-F]{64}) match=(\d)", raw)
        if match:
            actual[int(match.group(1))] = (match.group(2).lower(), match.group(4) == "1")
    if not actual:
        print("PCR-MISMATCH нет кадров HB-PCRA")
        return 1

    pcr = {index: bytes(32) for index in wanted}
    for index, event_type, digest in events:
        if index in pcr and event_type != 3:  # EV_NO_ACTION не расширяет PCR
            pcr[index] = hashlib.sha256(pcr[index] + digest).digest()

    ok = True
    for index in wanted:
        if index not in actual:
            print(f"PCR-MISMATCH index={index} нет фактического значения")
            ok = False
            continue
        actual_hex, self_match = actual[index]
        match = actual_hex == pcr[index].hex()
        print(f"PCR index={index} actual={actual_hex} recomputed={pcr[index].hex()} match={int(match)}")
        ok = ok and match and self_match
    print("PCR-MATCH" if ok else "PCR-MISMATCH")
    return 0 if ok else 1


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=sorted(config.PROFILES), default="hardened")
    parser.add_argument("--boot", action="store_true", help="запустить ВМ")
    parser.add_argument("--expect", choices=("bds", "halt"), help="ожидаемая фаза")
    parser.add_argument("--timeout", type=float, default=SCREEN_TIMEOUT)
    parser.add_argument("--send-key", metavar="KEYS", help="клавиши через QMP после достижения фазы")
    parser.add_argument("--debugcon", nargs="?", const="-", metavar="FILE",
                        help="вывести debugcon (из файла или текущего прогона)")
    parser.add_argument("--pcr-dump", action="store_true", help="разобрать кадры HB-PCR из debugcon")
    parser.add_argument("--diag", action="store_true", help="диагностическая сборка (маркеры self-test)")
    parser.add_argument("--script", choices=("m10-selftest", "m10-lock-reboot", "journal-append"),
                        help="сценарий стенда")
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
                        choices=("tcg-hob-oom", "tcg-dxe-hob-import", "tcg-eventlog-full", "tcg-final-events",
                                 "tcg-exit-measure", "tpm-extra-bank", "tpm-inactive-sha256", "sec-s3"),
                        help="диагностическая инъекция отказа TCG2 либо моделирование S3 в SEC")
    parser.add_argument("--code", metavar="FILE",
                        help="кодовая часть pflash из приватной копии (по умолчанию собранная прошивка)")
    args = parser.parse_args(argv)

    if args.inject == "tpm-extra-bank":
        args.pcr_banks = "sha256,sha1"
    elif args.inject == "tpm-inactive-sha256":
        args.pcr_banks = "sha1"

    if args.crash_during_write:
        try:
            return script_crash(args.profile, args.pcr_banks, args.timeout)
        except (OSError, RuntimeError, ValueError) as error:
            print(f"M10-CRASH-FAIL {error}")
            return 1
    if args.script == "journal-append":
        try:
            return script_journal_append(args.profile, args.pcr_banks, args.timeout, code=args.code)
        except (OSError, RuntimeError, ValueError) as error:
            print(f"JOURNAL-SCRIPT-FAIL {error}")
            return 1
    if args.script == "m10-lock-reboot":
        try:
            return script_lock_reboot(args.profile, args.pcr_banks, args.timeout)
        except (OSError, RuntimeError, ValueError) as error:
            print(f"M10-REBOOT-FAIL {error}")
            return 1
    if args.script:
        try:
            return script_selftest(args.profile, args.pcr_banks, args.timeout)
        except (OSError, RuntimeError, ValueError) as error:
            print(f"M10-SCRIPT-FAIL {error}")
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
                   code=args.code) as stand:
            if args.expect:
                stand.wait_phase(args.expect, args.timeout)
            if args.pcr or args.recompute_eventlog:
                return check_pcr(stand, args.pcr or "0,2,4,5,7", args.timeout)
            if args.send_key:
                send_keys(stand.sock, args.send_key)
                time.sleep(1.0)
                screendump(stand.sock, stand.console)
            if args.pcr_dump:
                frames = pcr_frames(stand.debugcon_text())
                for index in sorted(frames):
                    print(f"PCR {index}={frames[index]}")
            phase = args.expect or "boot"
            print(f"HB-E2E-OK phase={phase} debugcon={stand.debug_log} console={stand.console}")
            return 0
    except (OSError, RuntimeError, ValueError) as error:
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

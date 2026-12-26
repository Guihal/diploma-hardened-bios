#!/usr/bin/env python3
"""Дымовой тест эмулятора: q35 + OVMF (Secure Boot) + swtpm -> TPM2_Startup и экран BdsDxe.

usage: smoke.py [workdir]  -> `EMU-OK …`, exit 0; при любой ошибке — причина и exit 1.
workdir — только существующий каталог; без аргумента создаётся временная папка.
QEMU и swtpm останавливаются при любом исходе (finally); workdir, созданный скриптом, удаляется.
"""

import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STARTUP_CC = 0x144
MIN_TEXT_PIXELS = 500
STARTUP_TIMEOUT = 60.0
SCREEN_TIMEOUT = 30.0
OVMF_DIRS = ("/usr/share/edk2/x64", "/usr/share/edk2-ovmf/x64")


def check_prerequisites():
    missing = [name for name in ("qemu-system-x86_64", "swtpm") if shutil.which(name) is None]
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        missing.append("/dev/kvm")
    ovmf = next((Path(directory) / "OVMF_CODE.secboot.4m.fd" for directory in OVMF_DIRS
                 if (Path(directory) / "OVMF_CODE.secboot.4m.fd").exists()), None)
    if ovmf is None:
        missing.append("OVMF_CODE.secboot.4m.fd")
    return missing, ovmf


def wait_socket(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError(f"не появился сокет {path}")


def read_startup_cc(log_path, deadline):
    pattern = r"SWTPM_IO_Read:[^\n]*\n\s*([0-9A-Fa-f ]+)"
    while time.monotonic() < deadline:
        for line in re.findall(pattern, log_path.read_text(encoding="utf8", errors="replace")):
            raw = bytes.fromhex("".join(line.split()))
            if len(raw) >= 10 and int.from_bytes(raw[6:10], "big") == STARTUP_CC:
                return
        time.sleep(0.25)
    raise RuntimeError("TPM2_Startup (0x144) не получен от прошивки")


def recv_line(sock):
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
            if "QMP" in recv_line(sock):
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
            answer = json.loads(recv_line(sock))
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
    """Возвращает (ширина, высота, не-чёрные пиксели в верхней четверти кадра)."""
    header = path.read_bytes().split(b"\n", 3)
    width, height = (int(value) for value in header[1].split())
    body = header[3]
    lit = sum(1 for index in range(0, width * (height // 4) * 3, 3)
              if body[index] or body[index + 1] or body[index + 2])
    return width, height, lit


def wait_screen(sock, path, timeout, idle):
    """Ждёт экран BdsDxe: его сообщения выводятся с верхней строки, заставка прошивки — по центру.

    Отличия от заглушки QEMU (`idle`) недостаточно: за заглушкой следует заставка TianoCore.
    """
    deadline = time.monotonic() + timeout
    signature = idle
    while time.monotonic() < deadline:
        screendump(sock, path)
        signature = frame_signature(path)
        if signature[:2] != idle[:2] and signature[2] >= MIN_TEXT_PIXELS:
            return signature[2]
        time.sleep(0.2)
    raise RuntimeError(f"экран BdsDxe не показан за {timeout} с: "
                       f"кадр {signature[0]}x{signature[1]}, {signature[2]} не-чёрных пикселей в верхней четверти, "
                       f"нужно {MIN_TEXT_PIXELS}")


def stop(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def main(argv):
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(argv) > 2:
        sys.exit(__doc__)
    given = Path(argv[1]).resolve() if len(argv) == 2 else None
    if given is not None and not given.is_dir():
        sys.exit(f"нет такого рабочего каталога: {given}\n\n{__doc__}")
    work = given or Path(tempfile.mkdtemp(prefix="emu-smoke-"))
    missing, ovmf = check_prerequisites()
    if missing:
        print(f"EMU-FAIL нет предусловий: {', '.join(missing)}")
        if given is None:
            shutil.rmtree(work, ignore_errors=True)
        return 1
    tpm_dir = work / "tpm"
    tpm_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path(ovmf).parent / "OVMF_VARS.4m.fd", work / "OVMF_VARS.4m.fd")
    swtpm_log = work / "swtpm.log"
    # файлы диагностики закрываются при любом выходе из main, включая исключение между open и try
    with contextlib.ExitStack() as files:
        qemu_err = files.enter_context(open(work / "qemu.err", "w"))
        swtpm_err = files.enter_context(open(work / "swtpm.err", "w"))
        return run_vm(work, tpm_dir, swtpm_log, ovmf, qemu_err, swtpm_err, given)


def run_vm(work, tpm_dir, swtpm_log, ovmf, qemu_err, swtpm_err, given):
    """Запуск swtpm и QEMU; останавливает оба процесса при любом исходе."""
    qemu = None
    sock = None
    swtpm = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}",
         "--ctrl", f"type=unixio,path={tpm_dir / 'swtpm.sock'}",
         "--log", f"file={swtpm_log},level=20"],
        stdout=swtpm_err, stderr=swtpm_err,
    )
    try:
        wait_socket(tpm_dir / "swtpm.sock", 10)
        qemu = subprocess.Popen(
            [sys.executable, "-I", str(Path(__file__).with_name("qemu_epoll.py")),
             "-machine", "q35,accel=kvm", "-cpu", "host", "-m", "1024", "-smp", "2",
             "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
             "-drive", f"if=pflash,format=raw,file={work / 'OVMF_VARS.4m.fd'}",
             "-chardev", f"socket,id=chrtpm,path={tpm_dir / 'swtpm.sock'}",
             "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0",
             "-display", "none", "-vga", "std", "-net", "none", "-monitor", "none", "-serial", "none",
             "-qmp", f"unix:{work / 'qmp.sock'},server=on,wait=off",
             "-debugcon", f"file:{work / 'debug.log'}", "-global", "isa-debugcon.iobase=0x402"],
            stdout=qemu_err, stderr=qemu_err,
        )
        sock = qmp_connect(work / "qmp.sock", 15)
        qmp_command(sock, {"execute": "qmp_capabilities"})
        screendump(sock, work / "console.ppm")
        idle = frame_signature(work / "console.ppm")
        read_startup_cc(swtpm_log, time.monotonic() + STARTUP_TIMEOUT)
        text_pixels = wait_screen(sock, work / "console.ppm", SCREEN_TIMEOUT, idle)
        print(f"EMU-OK startup=0x{STARTUP_CC:03x} screen=bds text_pixels={text_pixels}")
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print(f"EMU-FAIL {error}")
        print(f"EMU-DIAG swtpm rc={swtpm.poll()} qemu rc={qemu.poll() if qemu else 'not started'}")
        for name in ("swtpm.err", "qemu.err"):
            tail = (work / name).read_text()[-300:].strip()
            if tail:
                print(f"EMU-DIAG {name}: {tail}")
        return 1
    finally:
        if sock is not None:
            sock.close()
        stop(qemu)
        stop(swtpm)
        if given is None:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

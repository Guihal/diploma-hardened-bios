"""Жизненный цикл изолированной пары QEMU и swtpm."""
from contextlib import ExitStack
import fcntl
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
import tempfile
import zlib
from pathlib import Path

import config
import diagnostic
from qmp import VGA_ARGS, check_romfiles, qmp_connect, qmp_command
from observations import SECTION_FAULTS, wait_marker, wait_phase


def _wait_socket(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError(f"не появился сокет {path}")


def _die_with_parent():
    """Потомок не переживает аварийно завершённый harness (SIGKILL, timeout).

    Без этого брошенный прогон оставляет swtpm и QEMU: следующий прогон
    подключается к чужому TPM, два владельца перемешивают команды и TPM
    уходит в failure mode (наблюдаемый HB-TPM-04 на PCR 6).
    """
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
    except OSError:
        pass
    if os.getppid() == 1:
        os._exit(0)


def _terminate(process, timeout):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=timeout)


# ESP выпуска начинается с LBA 2048 (disk-digests.json); сектор 512 байт.
_ESP_OFFSET = 2048 * 512
_SECTOR_SIZE = 512


def _inject_copy(source, name):
    """Копия образа диска в tmp для отрицательной проверки; релизный образ не меняется."""
    work = config.BUILD_ROOT / "run" / "inject"
    work.mkdir(parents=True, exist_ok=True)
    target = work / name
    shutil.copyfile(source, target)
    return target


def disk_with_extra_esp_file(source):
    """Копия образа диска в tmp с лишним файлом на ESP.

    Отрицательная проверка M5: файл вне разрешающего перечня манифеста обязан
    дать HB-BOOT-04 (post 0x88). Релизный образ диска не меняется: правится копия.
    """
    if shutil.which("mcopy") is None:
        raise RuntimeError("mcopy (mtools) не установлен")
    target = _inject_copy(source, "hb-disk-esp-extra.raw")
    extra = target.parent / "EXTRA.TXT"
    extra.write_bytes(b"file outside the ESP allow list\n")
    subprocess.run(
        ["mcopy", "-i", f"{target}@@{_ESP_OFFSET}", str(extra), "::/EXTRA.TXT"],
        check=True, capture_output=True, timeout=60)
    return target


# Путь UKI в разрешающем перечне манифеста (release.py, uki.path).
_UKI_PATH = "/EFI/Linux/hb-linux.efi"


def disk_without_uki(source):
    """Копия образа диска в tmp без UKI на ESP.

    Отрицательная проверка M5: отсутствие обязательного UKI даёт HB-BOOT-05
    (архитектура M5: «Отсутствие UKI ... без перехода к другой опции»).
    """
    if shutil.which("mdel") is None:
        raise RuntimeError("mdel (mtools) не установлен")
    target = _inject_copy(source, "hb-disk-no-uki.raw")
    subprocess.run(["mdel", "-i", f"{target}@@{_ESP_OFFSET}", f"::{_UKI_PATH}"],
                   check=True, capture_output=True, timeout=60)
    return target


def disk_with_tampered_uki(source):
    """Копия образа диска в tmp с изменённым содержимым UKI.

    Отрицательная проверка M6/T-BOOT-3: состав ESP тот же (имя и размер
    файла), но дайджест UKI не совпадает с манифестом → HB-BOOT-02 (post 0x8A).
    Портится PE CheckSum (e_lfanew + 88): он вне Authenticode-хеша, поэтому
    подпись остаётся валидной и образ проходит DxeImageVerification, а
    несовпадение дайджеста с манифестом ловит именно M6.
    """
    return _uki_variant(source, "tamper", _change_checksum)


def _uki_variant(source, name, transform):
    target = _inject_copy(source, f"hb-disk-{name}-uki.raw")
    esp = f"{target}@@{_ESP_OFFSET}"
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        image = Path(tmp) / "image.efi"
        with image.open("wb") as stream:
            subprocess.run(["mtype", "-i", esp, f"::{_UKI_PATH}"], check=True, stdout=stream, timeout=60)
        size = image.stat().st_size
        transform(image)
        # M5 проверяет размер до Security2. Дополняем только неподписанный образ.
        if image.stat().st_size != size:
            raise RuntimeError(f"Изменён размер UKI в сценарии {name}")
        subprocess.run(["mcopy", "-o", "-i", esp, image, f"::{_UKI_PATH}"], check=True, timeout=60)
    return target


def _remove_signature(image):
    size = image.stat().st_size
    subprocess.run(["sbattach", "--remove", image], check=True, timeout=60)
    with image.open("ab") as stream:
        stream.truncate(size)


def _foreign_signature(image):
    # Одноразовый сертификат той же длины, отсутствующий в db.
    key, cert = image.with_suffix(".key"), image.with_suffix(".pem")
    unsigned = image.with_suffix(".unsigned")
    image.rename(unsigned)
    subprocess.run(["sbattach", "--remove", unsigned], check=True, timeout=60)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650",
                    "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=HB XX"],
                   check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run(["sbsign", "--key", key, "--cert", cert, "--output", image, unsigned],
                   check=True, timeout=60)
    subprocess.run(["sbverify", "--cert", cert, image], check=True, timeout=60)


def disk_without_signature(source):
    return _uki_variant(source, "unsigned", _remove_signature)


def disk_with_foreign_signature(source):
    return _uki_variant(source, "foreign", _foreign_signature)


def _change_checksum(tampered):
    data = bytearray(tampered.read_bytes())
    if len(data) < 0x40:
        raise RuntimeError("UKI слишком мал")
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    checksum = e_lfanew + 88
    if checksum + 4 > len(data):
        raise RuntimeError("PE CheckSum вне образа UKI")
    value = int.from_bytes(data[checksum:checksum + 4], "little")
    data[checksum:checksum + 4] = ((value + 1) & 0xFFFFFFFF).to_bytes(4, "little")
    tampered.write_bytes(data)



def _rewrite_gpt_header(stream, lba, disk_guid):
    stream.seek(lba * _SECTOR_SIZE)
    header = bytearray(stream.read(_SECTOR_SIZE))
    if header[:8] != b"EFI PART":
        raise RuntimeError(f"нет заголовка GPT в LBA {lba}")
    header[56:72] = disk_guid
    header_size = struct.unpack_from("<I", header, 12)[0]
    if header_size < 92 or header_size > _SECTOR_SIZE:
        raise RuntimeError(f"размер заголовка GPT {header_size}")
    header[16:20] = b"\0\0\0\0"
    crc = zlib.crc32(bytes(header[:header_size])) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, crc)
    stream.seek(lba * _SECTOR_SIZE)
    stream.write(header)


def disk_with_changed_disk_guid(source):
    """Копия образа диска в tmp с изменённым DiskGUID обеих копий GPT.

    Отрицательная проверка M9 (T-HW-2): DiskGUID заголовка GPT LBA1 не совпадает
    с манифестом при неизменном PCI-профиле → HB-HW-02, первым реагирует M9.
    CRC заголовков пересчитан, иначе до сравнения не дошло бы.
    """
    target = _inject_copy(source, "hb-disk-changed-guid.raw")
    with open(target, "r+b") as stream:
        stream.seek(_SECTOR_SIZE)
        original = stream.read(_SECTOR_SIZE)[56:72]
        changed = bytes([original[0] ^ 0xFF]) + original[1:]
        stream.seek(0, 2)
        last_lba = stream.tell() // _SECTOR_SIZE - 1
        for lba in (1, last_lba):
            _rewrite_gpt_header(stream, lba, changed)
    return target


def drop_secure_boot_keys(profile, timeout, disk=None):
    """Удалить ключи Secure Boot штатным путём через переменные сервисы.

    Отрицательная проверка M11 (HB-SB-01): TPM хранит фазу «завершено», а NVRAM
    возвращается к образу первого включения. Удаление выполняет диагностический
    драйвер PkDropDxe: Custom Mode + DeleteSecureBootVariables() (time-based
    auth-оболочка и SetVariable), затем Custom Mode выключается. Байты Variable
    Store не правятся, поэтому хранилище остаётся VSS-валидным.

    Запуск идёт на сохранённых TPM и образе переменных прошлого прогона
    (--preserve); после кадра HB-PKDROP-DONE стенд останавливается, обновлённый
    образ переменных остаётся для основного прогона.
    """
    work = config.run_dir(profile)
    if not (work / "HB_VARS.fd").is_file() or not (work / "tpm").is_dir():
        raise RuntimeError("--drop-pk требует сохранённых VARS и TPM прошлого прогона (--preserve)")
    code = config.diagnostic_code(profile)
    if not code.exists():
        raise RuntimeError(f"нет диагностической сборки: {code} (сначала tools/hb/build.py --diag)")
    with Stand(profile, preserve=True, code=code, disk=disk,
               fw_cfg={"opt/hb/pk-drop": "1"}) as stand:
        line, _ = wait_marker(stand, r"^HB-PKDROP-DONE ", timeout)
    fields = dict(re.findall(r"(ok|setup|secure|custom)=(\d+)", line))
    if fields.get("ok") != "1" or fields.get("setup") != "1" or fields.get("secure") != "0":
        raise RuntimeError(f"удаление ключей Secure Boot не удалось: {line}")
    return line



def require_idle_tpm(directory):
    """Проверить владельца до очистки стенда. Чужие процессы никогда не останавливаем."""
    target = directory.resolve()
    for process in Path("/proc").glob("[0-9]*"):
        try:
            if (process / "comm").read_bytes().rstrip() != b"swtpm":
                continue
            args = (process / "cmdline").read_bytes().split(b"\0")
            for flag, value in zip(args, args[1:]):
                if flag != b"--tpmstate" or not value.startswith(b"dir="):
                    continue
                path = Path(os.fsdecode(value[4:].split(b",", 1)[0]))
                if not path.is_absolute():
                    path = process / "cwd" / path
                if path.resolve() == target:
                    raise RuntimeError(f"Состояние TPM занято swtpm PID {process.name}: {target}")
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue  # Процесс успел завершиться либо его аргументы недоступны этому пользователю.


def prepare_tpm(directory, banks="sha256"):
    """Создать TPM только для новой установки или одноразового испытания."""
    directory.mkdir(parents=True, exist_ok=False)
    prepared = subprocess.run(
        ["swtpm_setup", "--tpm2", "--tpmstate", str(directory), "--pcr-banks", banks],
        capture_output=True, text=True, timeout=30)
    if prepared.returncode != 0:
        raise RuntimeError(f"swtpm_setup: {prepared.stderr.strip() or prepared.stdout.strip()}")


class Stand:
    """Запуск swtpm и QEMU с гарантированной остановкой обоих процессов."""

    def __init__(self, profile, preserve=False, pcr_banks="sha256", no_tpm=False, inject=None, code=None,
                 fw_cfg=None, disk=None, pci_extra=False, *, work=None, variables=None, display="none",
                 tpm_dir=None, trace_tpm=True):
        self.profile = profile
        self.preserve = preserve
        self.pcr_banks = pcr_banks
        self.no_tpm = no_tpm
        self.inject = inject
        self.code = code
        self.fw_cfg = fw_cfg or {}
        self.disk = Path(disk) if disk else None
        self.pci_extra = pci_extra
        self.work = work or config.run_dir(profile)
        self.variables = variables or config.variables(profile)
        self.display = display
        if tpm_dir is not None and not preserve:
            raise ValueError("Внешний TPM допустим только с сохранением состояния")
        self.tpm_dir = tpm_dir or self.work / "tpm"
        self.trace_tpm = trace_tpm
        self.runtime = None
        self.control = self.tpm_dir / "swtpm.sock"
        self.qmp_path = self.work / "qmp.sock"
        self.debug_log = self.work / "debug.log"
        self.serial_log = self.work / "serial.log"
        self.console = self.work / "console.ppm"
        self.qemu = None
        self.swtpm = None
        self.sock = None
        self.lock = None

    def __enter__(self):
        try:
            return self._start()
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def _start(self):
        self._acquire_lock()
        require_idle_tpm(self.tpm_dir)
        code = Path(self.code) if self.code else config.firmware_code(self.profile)
        if not code.exists():
            raise RuntimeError(f"нет прошивки: {code} (сначала tools/hb/build.py)")
        if self.preserve:
            if not (self.work / "HB_VARS.fd").is_file() or not self.tpm_dir.is_dir():
                raise RuntimeError("для повторной загрузки нужны сохранённые VARS и TPM")
            # Повторный старт после обрыва: TPM и образ переменных сохраняются.
            for name in ("debug.log", "serial.log", "console.ppm", "qemu.err", "swtpm.err", "swtpm.log"):
                (self.work / name).unlink(missing_ok=True)
        else:
            shutil.rmtree(self.work, ignore_errors=True)
            self.work.mkdir(parents=True, exist_ok=True)
            prepare_tpm(self.tpm_dir, self.pcr_banks)
            shutil.copyfile(self.variables, self.work / "HB_VARS.fd")
        # sockaddr_un.sun_path в Linux вмещает 107 байт пути и завершающий нуль.
        if max(len(os.fsencode(p)) for p in (self.control, self.qmp_path)) > 107:
            self.runtime = tempfile.TemporaryDirectory(prefix="hb-", dir="/tmp")
            self.control = Path(self.runtime.name) / "swtpm.sock"
            self.qmp_path = Path(self.runtime.name) / "qmp.sock"
        self.qemu_err = open(self.work / "qemu.err", "w")
        self.swtpm_err = open(self.work / "swtpm.err", "w")
        if not self.no_tpm:
            trace = ["--log", f"file={self.work / 'swtpm.log'},level=5"] if self.trace_tpm else []
            self.swtpm = subprocess.Popen(
                ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.tpm_dir}",
                 "--ctrl", f"type=unixio,path={self.control}",
                 *trace],
                stdout=self.swtpm_err, stderr=self.swtpm_err,
                preexec_fn=_die_with_parent)
            _wait_socket(self.control, 10)
        if self.inject in SECTION_FAULTS:
            code = diagnostic.corrupt_section(self.profile, code, self.work, self.inject)
        launcher = config.ROOT / "tools/emulator/qemu_epoll.py"
        qemu = [sys.executable, "-I", str(launcher), "-machine", "q35,accel=kvm", "-cpu", "host", "-m", "1024", "-smp", "2",
                "-global", "ICH9-LPC.disable_s3=1",
                "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,file={self.work / 'HB_VARS.fd'}"]
        if self.disk is not None:
            if not self.disk.is_file():
                raise RuntimeError(f"нет образа диска: {self.disk}")
            # DERIVED (docs/architecture.md, M5/M6): ESP защищён хостом от записи
            # на время работы ВМ, поэтому диск подключён readonly=on. Гость только
            # читает GPT/ESP; запись в образ исключена и на стороне стенда.
            qemu += ["-drive", f"if=virtio,format=raw,readonly=on,file={self.disk}"]
        if self.pci_extra:
            # Отрицательная проверка M9 (T-HW-1): лишнее PCI-устройство с тем же
            # корневым мостом меняет мультимножество инвентаря → HB-HW-01.
            # romfile= сохраняет условие check_romfiles (option ROM отсутствуют).
            qemu += ["-device", "virtio-rng-pci,romfile="]
        if not self.no_tpm:
            qemu += ["-chardev", f"socket,id=chrtpm,path={self.control}",
                     "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0"]
        if self.inject and self.inject.startswith("tcg-"):
            # Инъекция читается доработанными Tcg2Pei/Tcg2Dxe только в диагностической сборке.
            qemu += ["-fw_cfg", f"name=opt/hb/tcg-fault,string={self.inject}"]
        for name, value in self.fw_cfg.items():
            qemu += ["-fw_cfg", f"name={name},string={value}"]
        # До первого исполнения проверяем фактические устройства, включая ROM по умолчанию.
        qemu += ["-S"]
        qemu += ["-display", self.display, *VGA_ARGS, "-net", "none", "-monitor", "none", "-serial", f"file:{self.work / 'serial.log'}",
                 "-qmp", f"unix:{self.qmp_path},server=on,wait=off",
                 "-debugcon", f"file:{self.debug_log}", "-global", "isa-debugcon.iobase=0x402"]
        self.qemu = subprocess.Popen(qemu, stdout=self.qemu_err, stderr=self.qemu_err,
                                     preexec_fn=_die_with_parent)
        try:
            self.sock = qmp_connect(self.qmp_path, 15)
        except (OSError, RuntimeError) as error:
            with (self.work / "qemu.err").open("rb") as stream:
                reason = stream.readline(512).decode(errors="replace").strip()
            if reason.startswith("HB-QEMU:"):
                raise RuntimeError(reason) from error
            raise
        qmp_command(self.sock, {"execute": "qmp_capabilities"})
        tree = qmp_command(self.sock, {"execute": "human-monitor-command",
                                      "arguments": {"command-line": "info qtree"}})
        check_romfiles(tree.get("return", ""))
        if self.inject == "sec-s3":
            # Смоделировать S3: CMOS 0x0F = 0xFE — тот же вход, что видит IsS3Resume().
            for command in ("o /b 0x70 0x0f", "o /b 0x71 0xfe"):
                answer = qmp_command(
                    self.sock,
                    {"execute": "human-monitor-command", "arguments": {"command-line": command}})
                if "error" in answer:
                    raise RuntimeError(f"HMP {command}: {answer['error']}")
        if "return" not in qmp_command(self.sock, {"execute": "cont"}):
            raise RuntimeError("QMP не возобновил исполнение")
        return self

    def status(self):
        # Опрос QMP продолжается и после входа. Никогда не повторяем TPM-команды
        # при задержке виртуального устройства (.ledger/firmware.md, Q2).
        reply = qmp_command(self.sock, {"execute": "query-status"})
        if "return" not in reply:
            raise RuntimeError(f"query-status: {reply.get('error')}")
        return reply["return"]

    def wait_exit(self):
        """Обслуживаем QMP, пока пользователь работает с окном QEMU."""
        while self.qemu.poll() is None:
            try:
                self.status()
            except (OSError, RuntimeError) as error:
                # При закрытии окна сокет может закрыться раньше процесса.
                try:
                    return self.qemu.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    raise RuntimeError(f"Потеряна связь с QEMU: {error}") from error
            time.sleep(0.2)
        return self.qemu.returncode

    def __exit__(self, *exc):
        # Сокет QMP может закрыться во время последнего query-status.
        # Даже при ошибке закрытия освобождаем процессы и блокировку (.ledger/firmware.md).
        with ExitStack() as cleanup:
            if self.lock is not None:
                cleanup.callback(self.lock.close)
                self.lock = None
            for name in ("qemu_err", "swtpm_err"):
                stream = getattr(self, name, None)
                if stream is not None:
                    cleanup.callback(stream.close)
            if self.runtime is not None:
                cleanup.callback(self.runtime.cleanup)
            cleanup.callback(self._stop_tpm)
            cleanup.callback(_terminate, self.qemu, 10)
            if self.sock is not None:
                try:
                    self.sock.close()
                except (BrokenPipeError, ConnectionResetError):
                    if self.qemu is None or self.qemu.poll() != 0:
                        raise
        return False

    def _acquire_lock(self):
        """Один стенд на профиль: параллельные прогоны делят TPM и портят его."""
        path = self.work.parent / f"{self.work.name}.stand.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = path.open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.lock.close()
            self.lock = None
            raise RuntimeError(f"стенд {self.profile} уже используется другим процессом ({path})")

    def _stop_tpm(self):
        if self.swtpm is None:
            return
        ioctl = shutil.which("swtpm_ioctl")
        control = self.control
        if ioctl and control.exists():
            # Штатное завершение сохраняет согласованное состояние; SIGTERM -
            # запасной путь, если swtpm уже не отвечает.
            try:
                subprocess.run([ioctl, "--unix", str(control), "-s"],
                               capture_output=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                pass
        try:
            self.swtpm.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate(self.swtpm, 10)

    def wait_phase(self, phase, timeout, boot_fault=None):
        return wait_phase(self, phase, timeout, boot_fault)

    def debugcon_text(self):
        if not self.debug_log.exists():
            return ""
        return self.debug_log.read_text(encoding="utf8", errors="replace")

"""Жизненный цикл изолированной пары QEMU и swtpm."""
import fcntl
import os
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

import config
import diagnostic
from qmp import VGA_ARGS, check_romfiles, qmp_connect, qmp_command
from observations import SECTION_FAULTS, wait_phase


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
    if shutil.which("mcopy") is None or shutil.which("mtype") is None:
        raise RuntimeError("mcopy/mtype (mtools) не установлен")
    target = _inject_copy(source, "hb-disk-tampered-uki.raw")
    tampered = target.parent / "hb-linux-tampered.efi"
    with open(tampered, "wb") as out:
        subprocess.run(["mtype", "-i", f"{target}@@{_ESP_OFFSET}", f"::{_UKI_PATH}"],
                       check=True, stdout=out, timeout=60)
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
    subprocess.run(["mcopy", "-o", "-i", f"{target}@@{_ESP_OFFSET}", str(tampered),
                    f"::{_UKI_PATH}"], check=True, capture_output=True, timeout=60)
    tampered.unlink()
    return target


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


# gEfiAuthenticatedVariableGuid (MdeModulePkg.dec) и gEfiGlobalVariableGuid.
_AUTH_VARIABLE_STORE = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le
_GLOBAL_VARIABLE = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
_VARIABLE_DATA = 0x55AA
_VARIABLE_DELETED = 0xFD
_AUTH_VARIABLE_HEADER = 60  # AUTHENTICATED_VARIABLE_HEADER без имени


def variables_without_pk(path):
    """Пометить PK удалённым в образе переменных (откат NVRAM к первому включению).

    Отрицательная проверка M11 (T-SB-6): TPM хранит фазу «завершено», а NVRAM
    снова в SetupMode (PK нет) → M11 обязан остановиться с HB-SB-01. Записи
    журнала и остальные переменные не меняются, поэтому M7 сверяется штатно.
    Формат — EDK2 authenticated variable store (MdeModulePkg/Include/Guid/
    VariableFormat.h), заголовок каждой записи AUTHENTICATED_VARIABLE_HEADER.
    """
    data = bytearray(Path(path).read_bytes())
    base = data.find(_AUTH_VARIABLE_STORE)
    if base < 0:
        raise RuntimeError(f"в {path} нет хранилища аутентифицированных переменных")
    size, = struct.unpack_from("<I", data, base + 16)
    offset = base + 28  # VARIABLE_STORE_HEADER
    end = base + size
    while offset + _AUTH_VARIABLE_HEADER <= end:
        start_id, = struct.unpack_from("<H", data, offset)
        if start_id != _VARIABLE_DATA:
            break
        name_size, data_size = struct.unpack_from("<II", data, offset + 36)
        vendor = bytes(data[offset + 44:offset + 60])
        name = bytes(data[offset + _AUTH_VARIABLE_HEADER:offset + _AUTH_VARIABLE_HEADER + name_size])
        if name == "PK".encode("utf-16-le") + b"\0\0" and vendor == _GLOBAL_VARIABLE:
            data[offset + 2] = _VARIABLE_DELETED
            Path(path).write_bytes(data)
            return
        offset = (offset + _AUTH_VARIABLE_HEADER + name_size + data_size + 3) & ~3
    raise RuntimeError(f"в {path} не найдена переменная PK")


class Stand:
    """Запуск swtpm и QEMU с гарантированной остановкой обоих процессов."""

    def __init__(self, profile, preserve=False, pcr_banks="sha256", no_tpm=False, inject=None, code=None,
                 fw_cfg=None, disk=None, pci_extra=False):
        self.profile = profile
        self.preserve = preserve
        self.pcr_banks = pcr_banks
        self.no_tpm = no_tpm
        self.inject = inject
        self.code = code
        self.fw_cfg = fw_cfg or {}
        self.disk = Path(disk) if disk else None
        self.pci_extra = pci_extra
        self.work = config.run_dir(profile)
        self.tpm_dir = self.work / "tpm"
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
        code = Path(self.code) if self.code else config.firmware_code(self.profile)
        if not code.exists():
            raise RuntimeError(f"нет прошивки: {code} (сначала tools/hb/build.py)")
        if self.preserve:
            if not (self.work / "HB_VARS.fd").is_file() or not self.tpm_dir.is_dir():
                raise RuntimeError("для повторной загрузки нужны сохранённые VARS и TPM")
            # Повторный старт после обрыва: TPM и образ переменных сохраняются.
            for name in ("debug.log", "serial.log", "console.ppm", "qemu.err", "swtpm.err", "swtpm.log"):
                (self.work / name).unlink(missing_ok=True)
            self._reap_stale_tpm()
        else:
            self._reap_stale_tpm()
            shutil.rmtree(self.work, ignore_errors=True)
            self.work.mkdir(parents=True, exist_ok=True)
            self.tpm_dir.mkdir(parents=True, exist_ok=True)
            # Подготовка swtpm: для испытаний изделия активен только банк SHA-256
            # (docs/environment.md). Прошивка маску проверяет, но не меняет.
            prepared = subprocess.run(
                ["swtpm_setup", "--tpm2", "--tpmstate", str(self.tpm_dir), "--pcr-banks", self.pcr_banks],
                capture_output=True, text=True, timeout=30)
            if prepared.returncode != 0:
                raise RuntimeError(f"swtpm_setup: {prepared.stderr.strip() or prepared.stdout.strip()}")
            shutil.copyfile(config.variables(self.profile), self.work / "HB_VARS.fd")
        self.qemu_err = open(self.work / "qemu.err", "w")
        self.swtpm_err = open(self.work / "swtpm.err", "w")
        if not self.no_tpm:
            self.swtpm = subprocess.Popen(
                ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.tpm_dir}",
                 "--ctrl", f"type=unixio,path={self.tpm_dir / 'swtpm.sock'}",
                 "--log", f"file={self.work / 'swtpm.log'},level=5"],
                stdout=self.swtpm_err, stderr=self.swtpm_err,
                preexec_fn=_die_with_parent)
            _wait_socket(self.tpm_dir / "swtpm.sock", 10)
        if self.inject in SECTION_FAULTS:
            code = diagnostic.corrupt_section(self.profile, code, self.work, self.inject)
        qemu = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-m", "1024", "-smp", "2",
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
            qemu += ["-chardev", f"socket,id=chrtpm,path={self.tpm_dir / 'swtpm.sock'}",
                     "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0"]
        if self.inject and self.inject.startswith("tcg-"):
            # Инъекция читается доработанными Tcg2Pei/Tcg2Dxe только в диагностической сборке.
            qemu += ["-fw_cfg", f"name=opt/hb/tcg-fault,string={self.inject}"]
        for name, value in self.fw_cfg.items():
            qemu += ["-fw_cfg", f"name={name},string={value}"]
        # До первого исполнения проверяем фактические устройства, включая ROM по умолчанию.
        qemu += ["-S"]
        qemu += ["-display", "none", *VGA_ARGS, "-net", "none", "-monitor", "none", "-serial", f"file:{self.work / 'serial.log'}",
                 "-qmp", f"unix:{self.work / 'qmp.sock'},server=on,wait=off",
                 "-debugcon", f"file:{self.debug_log}", "-global", "isa-debugcon.iobase=0x402"]
        self.qemu = subprocess.Popen(qemu, stdout=self.qemu_err, stderr=self.qemu_err,
                                     preexec_fn=_die_with_parent)
        self.sock = qmp_connect(self.work / "qmp.sock", 15)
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

    def __exit__(self, *exc):
        if self.sock is not None:
            self.sock.close()
        _terminate(self.qemu, 10)
        self._stop_tpm()
        for name in ("qemu_err", "swtpm_err"):
            stream = getattr(self, name, None)
            if stream is not None:
                stream.close()
        if self.lock is not None:
            self.lock.close()
            self.lock = None
        return False

    def _acquire_lock(self):
        """Один стенд на профиль: параллельные прогоны делят TPM и портят его."""
        path = config.BUILD_ROOT / "run" / f"{self.profile}.stand.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = path.open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.lock.close()
            self.lock = None
            raise RuntimeError(f"стенд {self.profile} уже используется другим процессом ({path})")

    def _reap_stale_tpm(self):
        """Убить брошенный swtpm этого стенда: иначе два QEMU делят один TPM."""
        marker = f"--tpmstate dir={self.tpm_dir}"
        try:
            found = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True)
        except FileNotFoundError:
            return
        pids = [int(value) for value in found.stdout.split() if value.strip()]
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 5
        while pids and time.monotonic() < deadline:
            pids = [pid for pid in pids if Path(f"/proc/{pid}").exists()]
            time.sleep(0.1)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def _stop_tpm(self):
        if self.swtpm is None:
            return
        ioctl = shutil.which("swtpm_ioctl")
        control = self.tpm_dir / "swtpm.sock"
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

    def wait_phase(self, phase, timeout):
        return wait_phase(self, phase, timeout)

    def debugcon_text(self):
        if not self.debug_log.exists():
            return ""
        return self.debug_log.read_text(encoding="utf8", errors="replace")

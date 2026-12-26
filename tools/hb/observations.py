"""Ожидание событий прошивки, разбор кадров и сверка PCR."""
import hashlib
import re
import time

from qmp import wait_screen


# Останов на более ранней стадии не подтверждает сценарий (.ledger/firmware.md).
BANK_HALT = (0x83, "HB-TPM-03", "TPM PCR bank mask")
SECTION_FAULTS = {
    name: (0x80, "HB-SEC-01", "fvmain")
    for name in ("sec-fvmain-byte", "sec-guid-mismatch", "sec-bad-length", "sec-dup-section")
}
SECTION_FAULTS["sec-manifest-missing"] = (0x80, "HB-SEC-02", "manifest")
FAULT_HALTS = {
    "tpm-extra-bank": BANK_HALT,
    "tpm-inactive-sha256": BANK_HALT,
    **SECTION_FAULTS,
    "sec-s3": (0x80, "HB-SEC-03", "s3-resume"),
    "tcg-hob-oom": (0x84, "HB-TPM-04", "TCG2 event HOB alloc"),
    "tcg-dxe-hob-import": (0x84, "HB-TPM-04", "TCG event HOB import"),
    "tcg-eventlog-full": (0x84, "HB-TPM-04", "TCG event log full"),
    "tcg-final-events": (0x84, "HB-TPM-04", "Final events table"),
    "tcg-exit-measure": (0x84, "HB-TPM-04", "ExitBootServices invocation not measured"),
}
BOOT_FAULT_HALTS = {
    "esp-extra": (0x88, "HB-BOOT-04", "esp-contents"),
    "esp-missing-uki": (0x88, "HB-BOOT-05", "esp-contents"),
    "uki-unsigned": (0x8A, "HB-BOOT-02", "uki-signature"),
    "uki-foreign": (0x8A, "HB-BOOT-02", "uki-signature"),
    "uki-tamper": (0x8A, "HB-BOOT-02", "uki-digest"),
    "pci-extra": (0x8B, "HB-HW-01", "pci"),
    "disk-guid-change": (0x8B, "HB-HW-02", "disk"),
    "drop-pk": (0x8C, "HB-SB-01", "sb-violation"),
}
HALT_LINE = re.compile(r"^HB-HALT post=0x([0-9a-fA-F]{2}) code=(HB-[A-Z]+-\d+) reason=(.+)")

PCR_FRAME = re.compile(
    r"HB-PCRA index=(\d+) actual=([0-9a-fA-F]{64}) recomputed=([0-9a-fA-F]{64}) match=([01])")


def pcr_frames(text):
    """Фактические значения из TcgFaults, без подстановки пересчитанных."""
    frames = {}
    for line in text.splitlines():
        match = PCR_FRAME.fullmatch(line)
        if match:
            frames[int(match[1])] = match[2].lower()
        elif legacy := re.fullmatch(r"HB-PCR (\d+) ([0-9a-fA-F]{64})", line):
            frames[int(legacy[1])] = legacy[2].lower()
    return frames


def wait_marker(stand, pattern, timeout, start_line=0):
    """Ждёт строку debugcon по регулярному выражению; возвращает (строку, match)."""
    regex = re.compile(pattern)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for raw in stand.debugcon_text().splitlines(keepends=True)[start_line:]:
            if not raw.endswith("\n"):
                continue
            line = raw.rstrip("\r\n")
            match = regex.search(line)
            if match:
                return line, match
            if line.startswith("HB-HALT"):
                raise RuntimeError(f"преждевременный останов: {line}")
        if stand.qemu.poll() is not None:
            raise RuntimeError("QEMU завершился до ожидаемого события")
        status = stand.status()
        if not status.get("running"):
            raise RuntimeError(f"ВМ остановлена до ожидаемого события: {status}")
        time.sleep(0.2)
    raise RuntimeError(f"маркер {pattern!r} не появился за {timeout} с в debugcon")


def check_pcr(stand, indices_text, timeout):
    """Сверить фактические PCR с независимым пересчётом по кадрам HB-EVT."""
    wanted = [int(part) for part in indices_text.split(",") if part.strip()]
    if not wanted:
        raise ValueError("пустой список PCR")
    line, result = wait_marker(stand, r"HB-TCG-SELFTEST (OK|FAIL)", timeout)
    if result[1] != "OK":
        raise RuntimeError(line)
    text = stand.debugcon_text()
    events = []
    actual = {}
    for raw in text.splitlines():
        match = re.match(r"HB-EVT pcr=(\d+) type=0x([0-9a-fA-F]+) sha256=([0-9a-fA-F]{64})", raw)
        if match and not actual:
            events.append((int(match.group(1)), int(match.group(2), 16), bytes.fromhex(match.group(3))))
        match = PCR_FRAME.fullmatch(raw)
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


def wait_phase(stand, phase, timeout, boot_fault=None):
    if phase == "bds":
        # Кадр сам по себе не подтверждает переход из DXE в BDS.
        deadline = time.monotonic() + timeout
        wait_marker(stand, r"^\[Bds\] Entry\.\.\.$", timeout)
        wait_screen(stand.sock, stand.console, deadline - time.monotonic())
        return
    if phase == "halt":
        line, match = wait_marker(stand, HALT_LINE, timeout)
        actual = (int(match[1], 16), match[2], match[3])
        expected = BOOT_FAULT_HALTS[boot_fault] if boot_fault else FAULT_HALTS.get(stand.inject)
        if expected and actual != expected:
            raise RuntimeError(f"{boot_fault or stand.inject}: ожидалось {expected}, получено {line}")
        if stand.no_tpm and actual != (0x81, "HB-TPM-01", "TPM2 instance required"):
            raise RuntimeError(f"без TPM ожидался HB-TPM-01, получено {line}")
        time.sleep(2.0)
        log = stand.debugcon_text()
        if stand.qemu.poll() is not None or log.count("HB-HALT") != 1 or log.splitlines()[-1] != line:
            raise RuntimeError("ВМ завершилась или вывод продолжился после HB-HALT")
        print(line)
        return actual
    raise RuntimeError(f"неизвестная фаза {phase!r}")

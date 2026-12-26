"""T-JRN-4 на стенде q35. Читаем основной журнал EDK II после загрузки Linux."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import tempfile

from qmp import qmp_command

LOG_SIZE = 65536  # SecurityPkg PcdTcgLogAreaMinLen
EVENT = struct.Struct("<IIIH32sI")  # один банк SHA-256


def _snapshot(stand, target, address, size):
    args = {"val": address, "size": size, "filename": str(target)}
    answer = qmp_command(stand.sock, {"execute": "pmemsave", "arguments": args})
    if "return" not in answer or target.stat().st_size != size:
        raise RuntimeError(f"pmemsave: {answer}")
    return target.read_bytes()


def _log(stand):
    # Адрес выделенных страниц меняется между сборками. Ищем от верхней
    # границы памяти стенда. Снимки остаются только в приватном временном каталоге.
    chunk = 32 << 20
    with tempfile.TemporaryDirectory(dir=stand.work) as tmp:
        target = Path(tmp) / "ram"
        for address in range((1024 << 20) - chunk, -1, -chunk):
            block = _snapshot(stand, target, address, chunk)
            for offset in range(0, chunk, 4096):
                if block[offset + 32:offset + 48] == b"Spec ID Event03\0":
                    return _snapshot(stand, target, address + offset, LOG_SIZE)
    raise RuntimeError("Не найден TCG Event Log")


def _tag(data, digest):
    if len(data) < 8:
        raise ValueError("Нет TCG_PCClientTaggedEvent")
    tag, size = struct.unpack_from("<4sI", data)
    if size != len(data) - 8:
        raise ValueError(f"Неверная длина EV_EVENT_TAG {size}, доступно {len(data) - 8}")
    if tag == b"HBJR":
        if size != 256 or data[8:12] != b"HBJS" or sha256(data[8:]).digest() != digest:
            raise ValueError("Слот журнала не соответствует измерению PCR 6")
    elif tag not in (b"HBMF", b"HBIV") or size:
        raise ValueError("Неизвестная метка или открытые данные платформы")
    return tag


def replay(log):
    pos = 32 + struct.unpack_from("<I", log, 28)[0]
    pcr = bytes(32)
    tags = []
    while pos < len(log) and log[pos:pos + 4] != b"\xff" * 4:
        index, kind, count, algorithm, digest, size = EVENT.unpack_from(log, pos)
        pos += EVENT.size
        if index > 23 or count != 1 or algorithm != 11 or pos + size > len(log):
            raise ValueError(f"Некорректная запись TCG у смещения {pos - EVENT.size}")
        if index == 6 and kind != 3:  # EV_NO_ACTION не расширяет PCR
            if kind == 6:  # EV_EVENT_TAG
                tags.append(_tag(log[pos:pos + size], digest))
            pcr = sha256(pcr + digest).digest()
        pos += size
    if [tag for tag in tags if tag != b"HBJR"] != [b"HBMF", b"HBIV"] or b"HBJR" not in tags:
        raise ValueError("Неполный набор измерений платформы и журнала")
    return pos, pcr.hex(), tags.count(b"HBJR")


def verify(stand, output):
    log = _log(stand)
    size, digest, slots = replay(log)
    reads = re.findall(rb"HB-PCR6 sha256=([a-fA-F0-9]{64})\s*$", stand.serial_log.read_bytes(), re.M)
    if not reads or reads[-1].decode().lower() != digest:
        raise RuntimeError("PCR 6 из TCG Event Log не подтверждён Linux")
    output.write_bytes(log[:size])
    print(f"HB-TCG-OK slots={slots} pcr6={digest}", flush=True)

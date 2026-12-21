"""Манифест стенда для испытаний SEC и M3. Данные диска и ключей — фикстуры, только для --diag."""

import base64
import hashlib
import subprocess
from uuid import UUID

import config
import digest

# Заведомо публичные данные тестового профиля, не полномочия настоящего выпуска.
RELEASE_SECRET = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
MAIN_FILE = "9E21FD93-9C72-4c15-8C4B-E77F1DB2D792"
MANIFEST_FILE = "14AC3B7D-909E-4F26-B3A1-C8E5D2F60748"


def release_verifier():
    salt = bytes(range(16))
    return salt + hashlib.pbkdf2_hmac("sha256", RELEASE_SECRET.encode(), salt, config.PBKDF2_ITERATIONS, 32)


def guided_section(fv, compact):
    # Берём именно выход GenSec с заголовком, как LocateFvMainSection в M1.
    sections = list((fv / "Ffs").glob(f"{MAIN_FILE}*/{MAIN_FILE}*.guided"))
    if len(sections) != 1:
        raise ValueError(f"ожидалась одна GUIDED-секция, найдено {len(sections)}")
    section = sections[0].read_bytes()
    if not section or compact.count(section) != 1:
        raise ValueError("GUIDED-секция не совпадает с текущим FVMAIN_COMPACT")
    return section


def _duplicate_section(image, start, section, limit):
    # Вторая секция находится в том же FFS. Первая остаётся неизменной,
    # поэтому один лишь хеш первой секции не обнаружит подмену.
    header = start - 24
    size = int.from_bytes(image[header + 20:header + 23], "little")
    if image[header + 18:header + 20] != b"\x0b\x00" or size != len(section) + 24:
        raise ValueError("ожидался FV_IMAGE с обычным заголовком без контрольной суммы тела")
    end = start + len(section)
    second = (end + 3) & ~3
    new_end = second + len(section)
    if new_end > limit or any(byte != 0xff for byte in image[end:new_end]):
        raise ValueError("нет места для второй GUIDED-секции")
    image[end:second] = bytes(second - end)
    image[second:new_end] = section
    image[header + 20:header + 23] = (new_end - header).to_bytes(3, "little")
    # Сумма заголовка FFS исключает State и IntegrityCheck.Checksum.File.
    image[header + 16] = (-sum(image[header:header + 16]) - sum(image[header + 18:header + 23])) & 255


def corrupt_section(profile, code, work, fault):
    """Инъекция только в приватной копии pflash данного запуска."""
    fv = config.build_dir(profile) / "FV"
    image = bytearray(code.read_bytes())
    compact = (fv / "FVMAIN_COMPACT.Fv").read_bytes()
    if not image.startswith(compact):
        raise ValueError("образ не соответствует текущему FVMAIN_COMPACT")
    section = guided_section(fv, compact)
    start = compact.index(section)
    if start < 24 or len(section) < 128 or int.from_bytes(section[:3], "little") != len(section):
        raise ValueError("неожиданный формат GUIDED-секции")
    if fault == "sec-fvmain-byte":
        image[start + len(section) // 2] ^= 1
    elif fault == "sec-guid-mismatch":
        image[start + 4] ^= 1
    elif fault == "sec-bad-length":
        image[start:start + 3] = (len(section) + 1).to_bytes(3, "little")
    elif fault == "sec-dup-section":
        _duplicate_section(image, start, section, len(compact))
    elif fault == "sec-manifest-missing":
        # Заменяем ровно один FREEFORM на FFS_PAD того же размера.
        guid = UUID(MANIFEST_FILE).bytes_le
        if image.count(guid, len(compact)) != 1:
            raise ValueError("нет единственного файла манифеста")
        offset = image.index(guid, len(compact))
        size = int.from_bytes(image[offset + 20:offset + 23], "little")
        if image[offset + 18] != 2 or not 24 < size <= len(image) - offset:
            raise ValueError("нарушена разметка FREEFORM")
        image[offset:offset + 16] = bytes(16)
        image[offset + 18] = 0xf0
        image[offset + 16] = -sum(image[offset + 18:offset + 23]) & 255
        image[offset + 24:offset + size] = bytes([255]) * (size - 24)
    else:
        raise ValueError(f"неизвестный отказ SEC: {fault}")
    target = work / "fault.fd"
    target.write_bytes(image)
    return target


def section_digests(fv, compact):
    section = guided_section(fv, compact)
    return digest.digest_triple(section)


def initial_manifest(tool, work, target):
    inputs = work / "inputs"
    inputs.write_bytes(bytes(32 + 64 + 32) + release_verifier())
    subprocess.run([tool, "diag", target, inputs], check=True, timeout=30)

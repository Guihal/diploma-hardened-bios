#!/usr/bin/env python3
"""Приватная копия прошивки для живых испытаний M1 PlatformSec (U8).

Собирает диагностический образ: находит SEC FV и GUIDED-секцию FVMAIN_COMPACT
в собранной прошивке, считает три дайджеста секции независимым инструментом
(rhash), вставляет в свободное место SEC FV настоящий манифест выпуска
(формат HbManifestLib) и при необходимости вносит одно искажение.

Это испытательный стенд, а не инструмент выпуска: манифест выпуска строит U13.
Все действия — только над указанной копией; исходный файл не меняется.

usage:
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-ok.fd
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-none.fd --manifest none
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-byte.fd --corrupt fvmain-byte
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-digest.fd --corrupt manifest-digest
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-guid.fd --corrupt guided-guid
  sec_fixture.py --code HB_CODE.fd --out /tmp/sec-len.fd --corrupt bad-length

Искажения:
  fvmain-byte     последний байт GUIDED-секции (меняется проверяемый том)
  manifest-digest первый байт SHA-256 в манифесте (T-INT-5)
  guided-guid     последний байт SectionDefinitionGuid (T-INT-7)
  bad-length      SECTION_SIZE на 0x100 больше файла (T-INT-7)

SPDX-License-Identifier: BSD-2-Clause-Patent
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

FV_SIGNATURE = 0x4856465F
FV_HEADER_SIZE = 56
FFS_HEADER_SIZE = 24
FFS_LARGE_ATTRIBUTE = 0x01
SECTION_GUIDED = 0x02
SECTION_RAW = 0x19
FILE_FREEFORM = 0x02
FILE_FV_IMAGE = 0x0B

FV_MAIN_FILE_GUID = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
GUIDED_SECTION_GUID = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
SEC_MAIN_FILE_GUID = bytes.fromhex("f6ce1cdf01f3634a9661fc6030dcc880")
MANIFEST_FILE_GUID = bytes.fromhex("14ac3b7d909e4f26b3a1c8e5d2f60748")

# Смещения DigestTriple внутри манифеста (ManifestHeader фиксирован 112 байт).
MANIFEST_SHA256_OFFSET = 112
MANIFEST_SHA512_OFFSET = 112 + 32
MANIFEST_STREEBOG_OFFSET = 112 + 32 + 64


def align(value, boundary):
    return (value + boundary - 1) & ~(boundary - 1)


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u24(data, offset):
    return data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16)


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def write_u24(data, offset, value):
    data[offset] = value & 0xFF
    data[offset + 1] = (value >> 8) & 0xFF
    data[offset + 2] = (value >> 16) & 0xFF


def write_u32(data, offset, value):
    struct.pack_into("<I", data, offset, value)


def find_firmware_volumes(image):
    """Все FV образа: (base, length, header_length), где заголовок согласован."""
    volumes = []
    offset = 0
    while offset + FV_HEADER_SIZE <= len(image):
        if u32(image, offset + 40) == FV_SIGNATURE:
            length = u64(image, offset + 32)
            header = u16(image, offset + 48)
            if (header >= FV_HEADER_SIZE and length >= header
                    and offset + length <= len(image)):
                volumes.append((offset, length, header))
        offset += 8
    return volumes


def iter_files(image, base, length, header_length):
    """FFS-файлы FV: (offset, header_size, file_size, type, guid)."""
    offset = header_length
    while offset + FFS_HEADER_SIZE <= length:
        header = image[base + offset:base + offset + FFS_HEADER_SIZE]
        if all(byte == 0xFF for byte in header):
            return
        attributes = header[19]
        if attributes & FFS_LARGE_ATTRIBUTE:
            if offset + 32 > length:
                raise RuntimeError("обрезанный FFS-заголовок2")
            file_size = u64(image, base + offset + 24)
            header_size = 32
        else:
            file_size = u24(image, base + offset + 20)
            header_size = FFS_HEADER_SIZE
        if file_size < header_size or offset + file_size > length:
            raise RuntimeError(f"неверный размер FFS-файла {file_size} по смещению {offset}")
        yield offset, header_size, file_size, header[18], bytes(header[0:16])
        offset = align(offset + file_size, 8)


def iter_sections(image, start, size):
    """Секции FFS-файла: (offset, header_size, section_size, type)."""
    offset = 0
    while offset + 4 <= size:
        header = image[start + offset:start + offset + 4]
        if all(byte == 0xFF for byte in header):
            return
        section_size = u24(image, start + offset)
        section_type = header[3]
        header_size = 4
        if section_size == 0xFFFFFF:
            section_size = u32(image, start + offset + 4)
            header_size = 8
        if section_size < header_size or offset + section_size > size:
            raise RuntimeError(f"неверная длина секции {section_size} по смещению {offset}")
        yield offset, header_size, section_size, section_type
        offset = align(offset + section_size, 4)


def locate_sec_fv(image):
    for base, length, header in find_firmware_volumes(image):
        for file_offset, header_size, file_size, file_type, guid in iter_files(image, base, length, header):
            if guid == SEC_MAIN_FILE_GUID:
                return base, length, header
    raise RuntimeError("SEC FV с SecMain не найден")


def locate_fvmain_section(image):
    for base, length, header in find_firmware_volumes(image):
        for file_offset, header_size, file_size, file_type, guid in iter_files(image, base, length, header):
            if file_type != FILE_FV_IMAGE or guid != FV_MAIN_FILE_GUID:
                continue
            data_start = base + file_offset + header_size
            data_size = file_size - header_size
            for section_offset, section_header, section_size, section_type in iter_sections(
                    image, data_start, data_size):
                if section_type != SECTION_GUIDED:
                    continue
                guid_start = data_start + section_offset + section_header
                if image[guid_start:guid_start + 16] != GUIDED_SECTION_GUID:
                    continue
                return data_start + section_offset, section_size
    raise RuntimeError("GUIDED-секция FVMAIN_COMPACT не найдена")


def rhash_digests(data):
    """Три дайджеста независимым инструментом rhash."""
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(data)
        path = handle.name
    try:
        result = {}
        for name, option in (("sha256", "--sha256"), ("sha512", "--sha512"),
                             ("streebog256", "--gost12-256")):
            completed = subprocess.run(["rhash", option, path], capture_output=True, text=True, check=True)
            result[name] = bytes.fromhex(completed.stdout.split()[0])
        return result
    finally:
        os.unlink(path)


def build_manifest(manifest_tool, digests, workdir):
    path = workdir / "manifest.bin"
    subprocess.run([str(manifest_tool), "create", str(path)], check=True,
                   stdout=subprocess.DEVNULL)
    data = bytearray(path.read_bytes())
    data[MANIFEST_SHA256_OFFSET:MANIFEST_SHA256_OFFSET + 32] = digests["sha256"]
    data[MANIFEST_SHA512_OFFSET:MANIFEST_SHA512_OFFSET + 64] = digests["sha512"]
    data[MANIFEST_STREEBOG_OFFSET:MANIFEST_STREEBOG_OFFSET + 32] = digests["streebog256"]
    return bytes(data)


def find_free_offset(image, sec_fv, needed):
    """Первое 8-выровненное место SEC FV, где помещается needed байт свободных."""
    base, length, header = sec_fv
    region = bytes(image[base + header:base + length])
    pattern = b"\xFF" * needed
    search = 0
    while True:
        index = region.find(pattern, search)
        if index < 0:
            raise RuntimeError("в SEC FV нет места для манифеста")
        aligned = align(index, 8)
        if aligned + needed <= len(region) and region[aligned:aligned + needed] == pattern:
            return header + aligned
        search = index + 1


def make_file_header(guid, file_type, file_size):
    header = bytearray(FFS_HEADER_SIZE)
    header[0:16] = guid
    header[18] = file_type
    write_u24(header, 20, file_size)
    header[23] = 0xF8
    return header


def insert_manifest(image, sec_fv, manifest):
    """Вставить FREEFORM-файл с RAW-секцией манифеста в свободное место SEC FV.

    Свободное место ищется как промежуток между файлами, а если его нет —
    отрезается от большого pad-файла (его тело и так заполнено 0xFF):
    вставленный файл занимает начало pad, остаток pad сохраняет конец FV.
    """
    base, length, header = sec_fv
    payload = bytearray(4 + len(manifest))
    write_u24(payload, 0, len(payload))
    payload[3] = SECTION_RAW
    payload[4:] = manifest

    file_size = FFS_HEADER_SIZE + len(payload)
    needed = align(file_size, 8)
    files = list(iter_files(image, base, length, header))

    start = None
    previous_end = header
    for file_offset, header_size, size, file_type, guid in files:
        if file_offset - previous_end >= needed:
            start = previous_end
            break
        previous_end = align(file_offset + size, 8)
    if start is None and length - previous_end >= needed:
        start = previous_end
    if start is None:
        for file_offset, header_size, size, file_type, guid in files:
            if file_type == 0xF0 and size >= needed + FFS_HEADER_SIZE:
                start = file_offset
                rest = size - needed
                image[base + file_offset + needed:base + file_offset + needed + FFS_HEADER_SIZE] = \
                    make_file_header(b"\xFF" * 16, 0xF0, rest)
                break
    if start is None:
        raise RuntimeError("в SEC FV нет места для манифеста")

    image[base + start:base + start + FFS_HEADER_SIZE] = make_file_header(
        MANIFEST_FILE_GUID, FILE_FREEFORM, file_size)
    image[base + start + FFS_HEADER_SIZE:base + start + FFS_HEADER_SIZE + len(payload)] = payload
    return base + start + FFS_HEADER_SIZE + 4  # начало манифеста


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--code", required=True, help="исходная кодовая часть pflash (HB_CODE.fd)")
    parser.add_argument("--out", required=True, help="куда записать приватную копию")
    parser.add_argument("--manifest", choices=("correct", "none"), default="correct")
    parser.add_argument("--corrupt", choices=("none", "fvmain-byte", "manifest-digest", "guided-guid", "bad-length"),
                        default="none")
    parser.add_argument("--manifest-tool", help="путь к hb-manifest (по умолчанию собирается из apps/hb-manifest)")
    args = parser.parse_args(argv)

    image = bytearray(Path(args.code).read_bytes())
    sec_fv = locate_sec_fv(image)
    section_offset, section_size = locate_fvmain_section(image)
    section = bytes(image[section_offset:section_offset + section_size])

    manifest_start = None
    if args.manifest == "correct":
        digests = rhash_digests(section)
        if args.manifest_tool:
            manifest_tool = Path(args.manifest_tool)
        else:
            root = Path(__file__).resolve().parents[4]
            manifest_tool = Path(os.environ.get("HB_BUILD_ROOT", Path.home() / ".pi-rust/native/tmp/hb-build")) / "apps/hb-manifest/hb-manifest"
            if not manifest_tool.exists():
                subprocess.run([str(root / "apps/hb-manifest/build.sh")], check=True)
        with tempfile.TemporaryDirectory() as temp:
            manifest = build_manifest(manifest_tool, digests, Path(temp))
        manifest_start = insert_manifest(image, sec_fv, manifest)
        print(f"SEC-FIXTURE manifest={manifest_start} section={section_offset} size={section_size}")
        print("SEC-FIXTURE digests " + " ".join(f"{name}={value.hex()}" for name, value in digests.items()))
    else:
        print(f"SEC-FIXTURE manifest=none section={section_offset} size={section_size}")

    if args.corrupt == "fvmain-byte":
        image[section_offset + section_size - 1] ^= 0x01
    elif args.corrupt == "manifest-digest":
        if manifest_start is None:
            raise SystemExit("--corrupt manifest-digest требует --manifest correct")
        image[manifest_start + MANIFEST_SHA256_OFFSET] ^= 0x01
    elif args.corrupt == "guided-guid":
        common = 8 if u24(image, section_offset) == 0xFFFFFF else 4
        image[section_offset + common + 15] ^= 0xFF
    elif args.corrupt == "bad-length":
        current = u24(image, section_offset)
        write_u24(image, section_offset, current + 0x100)

    Path(args.out).write_bytes(image)
    print(f"SEC-FIXTURE wrote {args.out} corrupt={args.corrupt}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

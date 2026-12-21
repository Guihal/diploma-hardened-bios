# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
import subprocess
import tempfile

from fv_reader import FFS_HEADER_SIZE, align, iter_files, write_u24

SECTION_RAW = 0x19
FILE_FREEFORM = 0x02
MANIFEST_FILE_GUID = bytes.fromhex("14ac3b7d909e4f26b3a1c8e5d2f60748")

# Смещения DigestTriple внутри манифеста (ManifestHeader фиксирован 112 байт).
MANIFEST_SHA256_OFFSET = 112
MANIFEST_SHA512_OFFSET = 112 + 32
MANIFEST_STREEBOG_OFFSET = 112 + 32 + 64


def rhash_digests(data):
    """Три дайджеста независимым инструментом rhash."""
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(data)
        path = handle.name
    try:
        result = {}
        for name, option in (("sha256", "--sha256"), ("sha512", "--sha512"),
                             ("streebog256", "--gost12-256")):
            completed = subprocess.run(["rhash", option, path], capture_output=True, text=True, check=True, timeout=30)
            result[name] = bytes.fromhex(completed.stdout.split()[0])
        return result
    finally:
        os.unlink(path)


def build_manifest(manifest_tool, digests, workdir):
    path = workdir / "manifest.bin"
    subprocess.run([str(manifest_tool), "create", str(path)], check=True,
                   stdout=subprocess.DEVNULL, timeout=30)
    data = bytearray(path.read_bytes())
    data[MANIFEST_SHA256_OFFSET:MANIFEST_SHA256_OFFSET + 32] = digests["sha256"]
    data[MANIFEST_SHA512_OFFSET:MANIFEST_SHA512_OFFSET + 64] = digests["sha512"]
    data[MANIFEST_STREEBOG_OFFSET:MANIFEST_STREEBOG_OFFSET + 32] = digests["streebog256"]
    return bytes(data)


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

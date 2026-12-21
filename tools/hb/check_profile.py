#!/usr/bin/env python3
"""Разбор отчёта сборки: профиль изделия (T-BLD-1).

Проверяет собранный DXEFV и платформенные файлы:
  * в DXEFV нет модулей, исключённых политикой сборки (config.EXCLUDED_MODULES);
  * romfile пуст: в FDF нет legacy option ROM (EfiRom / binary PE32), то есть QEMU
    нечего подключать как romfile устройств; стенд не передаёт romfile=.

usage: check_profile.py [--profile hardened]  -> `PROFILE-OK …` / `PROFILE-FAIL …`
"""

import argparse
import re
import struct
import sys
from pathlib import Path

import config

FFS_HEADER_SIZE = 24
FV_SIGNATURE = b"_FVH"
FILE_ERASED = 0xFF


def ffs_files(fv_path):
    """(смещение, длина, GUID) каждого FFS-файла тома в порядке следования.

    Один обход на всех потребителей: check_profile сверяет GUID, release.py
    снимает диапазоны DXEFV для карты манифеста.
    """
    data = fv_path.read_bytes()
    if len(data) < 0x48 or data[40:44] != FV_SIGNATURE:
        raise ValueError(f"{fv_path}: не FV (нет сигнатуры _FVH)")
    header_length = struct.unpack_from("<H", data, 0x30)[0]
    ext_offset = struct.unpack_from("<H", data, 0x34)[0]
    start = header_length
    if ext_offset:
        ext_size = struct.unpack_from("<I", data, ext_offset + 16)[0]
        start = max(start, ext_offset + ext_size)
    fv_length = struct.unpack_from("<Q", data, 0x20)[0]
    files = []
    offset = (start + 7) & ~7
    while offset + FFS_HEADER_SIZE <= min(fv_length, len(data)):
        name = data[offset:offset + 16]
        if name[0] == FILE_ERASED:
            break
        size = int.from_bytes(data[offset + 20:offset + 23], "little")
        if size < FFS_HEADER_SIZE:
            raise ValueError(f"{fv_path}: нулевой размер FFS на смещении {offset}")
        files.append((offset, size, name.hex()))
        offset = (offset + size + 7) & ~7
    return files


def _ffs_guids(fv_path):
    """GUID всех FFS-файлов тома в порядке следования."""
    return [guid for _offset, _size, guid in ffs_files(fv_path)]


def _inf_guid(inf_path):
    text = Path(inf_path).read_text(encoding="utf8", errors="replace")
    match = re.search(r"^\s*FILE_GUID\s*=\s*([0-9A-Fa-f-]{36})", text, re.MULTILINE)
    return match.group(1).lower() if match else None


def _guid_bytes(guid_text):
    parts = [int(part, 16) for part in guid_text.split("-")]
    # EFI_GUID на диске: Data1/Data2/Data3 little-endian, Data4 как есть.
    data4 = bytes.fromhex(guid_text.split("-")[3] + guid_text.split("-")[4])
    return struct.pack("<IHH", parts[0], parts[1], parts[2]) + data4


def _excluded_present(guids, profile):
    present = []
    for module in config.EXCLUDED_MODULES:
        inf = config.edk2_workspace(profile) / module
        guid = _inf_guid(inf) if inf.exists() else None
        if guid is None:
            present.append(f"{module} (INF не найден: {inf})")
        elif _guid_bytes(guid).hex() in guids:
            present.append(module)
    return present


def _romfile_problems():
    problems = []
    fdf = (config.ROOT / "HardenedBiosPkg" / "Platform" / "HardenedPlatform.fdf").read_text(encoding="utf8")
    for number, line in enumerate(fdf.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if ("EfiRom" in stripped or re.search(r"\.rom\b", stripped)
                or re.search(r"SECTION\s+PE32\s*=\s*\S+\.(efi|bin|rom)", stripped)):
            problems.append(f"FDF:{number}: legacy option ROM: {stripped}")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=sorted(config.PROFILES), default="hardened")
    args = parser.parse_args(argv)

    fv_path = config.build_dir(args.profile) / "FV" / "DXEFV.Fv"
    if not fv_path.exists():
        print(f"PROFILE-FAIL нет DXEFV: {fv_path} (сначала tools/hb/build.py)")
        return 1
    try:
        guids = _ffs_guids(fv_path)
    except (OSError, ValueError) as error:
        print(f"PROFILE-FAIL {error}")
        return 1

    problems = [f"в DXEFV есть исключённый модуль: {name}" for name in _excluded_present(guids, args.profile)]
    problems += _romfile_problems()
    if problems:
        for problem in problems:
            print(f"PROFILE-FAIL {problem}")
        return 1
    print(f"PROFILE-OK dxefv={fv_path.name} files={len(guids)} excluded=0 romfile=empty")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

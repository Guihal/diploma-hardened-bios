#!/usr/bin/env python3
"""Генератор входов выпуска U9: секрет выпуска, ключи Secure Boot и манифест.

usage:
  release.py secret       создать секрет выпуска (0600) и верификатор PBKDF2
  release.py keys         создать ключи PK/KEK/DB/DBT/DBX, ESL и .auth
  release.py manifest     собрать spec.json, initial.bin и проверить stage
  release.py all          ключи, Linux, диск, прошивка, манифест и итоговая привязка

Артефакты лежат в $HB_BUILD_ROOT/release (вне репозитория), секреты 0600 и
никогда не печатаются. UKI, GPT-образ и перечень ESP изготовляет отдельный шаг
выпуска (disk-digests.json); manifest требует их наличия и пишет реальные
дайджесты. Нулевые дайджесты точка A допустима только с --allow-incomplete у
hb-manifest.
"""

import argparse
import base64
import hashlib
import json
import os
import secrets as random
import subprocess
import sys
from pathlib import Path

import config
import diagnostic
import digest
import reference_inventory
from check_profile import FFS_ATTRIB_LARGE_FILE, FFS_HEADER_SIZE, ffs_files

RELEASE = config.BUILD_ROOT / "release"
MANIFEST = RELEASE / "manifest"
KEYS = RELEASE / "keys"
DISK = RELEASE / "disk" / "hb-disk.raw"
DISK_DIGESTS = RELEASE / "disk" / "disk-digests.json"
UKI = RELEASE / "uki" / "hb-linux.efi"
SECRET_FILE = MANIFEST / "release-secret.txt"
SALT_FILE = MANIFEST / "salt.bin"
VERIFIER_FILE = MANIFEST / "verifier.bin"
SPEC_FILE = MANIFEST / "spec.json"
INITIAL_FILE = MANIFEST / "initial.bin"
STAGED_FILE = MANIFEST / "staged.bin"

PBKDF2_ITERATIONS = config.PBKDF2_ITERATIONS
# kAuthPasswordMaxLength (HbAuthPolicyBounds.hpp): M3 отвергает пароль длиннее.
PASSWORD_MAX_LENGTH = 64
KEY_ROLES = ("PK", "KEK", "DB", "DBT", "DBX")

# Поля политики: те же имена, что в HbManifestFields.hpp (PolicyConstants).
POLICY = {
    "passwordMinLength": 15,
    "passwordMaxLength": PASSWORD_MAX_LENGTH,  # ValidateAuthPolicy: не больше kAuthPasswordMaxLength
    "pbkdf2Iterations": PBKDF2_ITERATIONS,
    "saltSize": 16,
    "verifierSize": 32,
    "lockoutBaseDelaySeconds": 30,
    "lockoutDelayCapSeconds": 3600,
    "lockoutUserBlockCount": 12,     # ValidateAuthPolicy: > 5 и <= 1000
    "journalSlotCount": 128,
    "journalSlotSize": 256,
    "espMaxEntries": 32,
    "dxeMaxRanges": 256,
}


def _write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
    path.chmod(0o600)


def _ensure_private(path, make):
    if not path.exists():
        _write_private(path, make())
    return path.read_bytes()


def secret_text():
    return _ensure_private(
        SECRET_FILE,
        lambda: base64.urlsafe_b64encode(random.token_bytes(32)).decode().rstrip("=").encode() + b"\n",
    ).decode().strip()


def salt():
    return _ensure_private(SALT_FILE, lambda: random.token_bytes(16))


def verifier():
    text = secret_text()
    salt_bytes = salt()
    value = hashlib.pbkdf2_hmac("sha256", text.encode("ascii"), salt_bytes, PBKDF2_ITERATIONS, 32)
    return salt_bytes + value


def cmd_secret(_args):
    value = verifier()
    _write_private(VERIFIER_FILE, value)
    print(f"HB-RELEASE-SECRET OK verifier={VERIFIER_FILE} salt={len(salt())} verifier=32")
    return 0


def _openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=120)


def cmd_keys(_args):
    KEYS.mkdir(parents=True, exist_ok=True)
    for role in KEY_ROLES:
        key = KEYS / f"{role}.key"
        pem = KEYS / f"{role}.pem"
        if not pem.exists():
            _openssl("req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650", "-nodes",
                     "-keyout", str(key), "-out", str(pem), "-subj", f"/CN=HB {role}")
            key.chmod(0o600)
        esl = KEYS / f"{role}.esl"
        if not esl.exists():
            subprocess.run(["cert-to-efi-sig-list", str(pem), str(esl)],
                           check=True, capture_output=True, timeout=60)
    # .auth: PK подписывает себя, KEK/DB/DBT/DBX подписывает PK или KEK.
    for role, signer in (("PK", "PK"), ("KEK", "PK"), ("DB", "KEK"), ("DBT", "KEK"), ("DBX", "KEK")):
        auth = KEYS / f"{role}.auth"
        # AuthService подписывает имя UTF-16 и GUID, включая регистр db/dbx/dbt.
        database = role.startswith("DB")
        variable = role.lower() if database else role
        guid = ("d719b2cb-3d3a-4596-a3bc-dad00e67656f" if database else
                "8be4df61-93ca-11d2-aa0d-00e098032b8c")
        subprocess.run(
            ["sign-efi-sig-list", "-g", guid, "-k", str(KEYS / f"{signer}.key"),
             "-c", str(KEYS / f"{signer}.pem"), variable, str(KEYS / f"{role}.esl"), str(auth)],
            check=True, capture_output=True, timeout=60)
    sizes = " ".join(f"{role.lower()}={len((KEYS / f'{role}.esl').read_bytes())}" for role in KEY_ROLES)
    print(f"HB-RELEASE-KEYS OK dir={KEYS} {sizes}")
    return 0


def _triple(data):
    value = digest.digest_triple(data)
    return {"sha256": value[:32].hex(), "sha512": value[32:96].hex(), "streebog256": value[96:].hex()}


def _triple_from_hex(text):
    # disk-digests.json хранит склейку SHA-256‖SHA-512‖Стрибог-256.
    raw = bytes.fromhex(text)
    if len(raw) != 128:
        raise ValueError(f"дайджест disk-digests.json: {len(raw)} байт вместо 128")
    return {"sha256": raw[:32].hex(), "sha512": raw[32:96].hex(), "streebog256": raw[96:].hex()}


def _attributes(text, is_directory):
    # Буквы mattrib: A archive, R read-only, H hidden, S system. Каталог несёт
    # EFI_FILE_DIRECTORY (0x10), которого mattrib не печатает.
    value = 0x10 if is_directory else 0
    for letter in text.split("::")[0]:
        value |= {"A": 0x20, "R": 0x01, "H": 0x02, "S": 0x04}.get(letter, 0)
    return value


def _esp_entries(document):
    entries = []
    for item in document["esp"]:
        path = item["path"].removeprefix("::")
        is_directory = item["kind"] == "dir"
        entries.append({
            "kind": "directory" if is_directory else "file",
            "path": path.rstrip("/") if is_directory else path,
            "attributes": _attributes(item.get("attrs", ""), is_directory),
            "digest": None if is_directory else _triple_from_hex(item["digests"]),
        })
    return entries


def _file(path):
    return path.read_bytes() if path.is_file() else None


def dxe_ranges(fv):
    if not fv.is_file():
        raise SystemExit(f"нет DXEFV: {fv} (сначала build.py --clean без --manifest)")
    data = fv.read_bytes()
    # M2 проверяет границы по FFS независимо от карты (.ledger/firmware.md).
    files = ffs_files(fv, data)
    if not files:
        raise ValueError("DXEFV без файлов")
    boundaries = [0, files[0][0]]
    for offset, size, _guid in files:
        # Выравнивание предыдущего файла входит в следующий заголовок
        # либо в хвост. Только тело даёт HB-DXE-02 (§2.3.1 главы 2).
        if offset != (boundaries[-1] + 7) & ~7 or ((offset + size + 7) & ~7) > len(data):
            raise ValueError(f"DXEFV: нарушена граница на {offset}")
        header_size = FFS_HEADER_SIZE + (8 if data[offset + 19] & FFS_ATTRIB_LARGE_FILE else 0)
        boundaries.append(offset + header_size)
        if size > header_size:
            boundaries.append(offset + size)
    if boundaries[-1] < len(data):
        boundaries.append(len(data))
    if len(boundaries) - 1 > POLICY["dxeMaxRanges"]:
        raise ValueError(f"DXEFV: карта из {len(boundaries) - 1} диапазонов не помещается в манифест")
    ranges = [{"offset": start, "length": end - start, "digest": _triple(data[start:end])}
              for start, end in zip(boundaries, boundaries[1:])]
    return ranges


def build_spec():
    uki = _file(UKI)
    disk = _file(DISK)
    if uki is None or disk is None:
        raise SystemExit(f"HB-RELEASE-MANIFEST FAIL: нет UKI ({UKI}) или GPT-образа ({DISK})")
    document = json.loads(DISK_DIGESTS.read_text(encoding="utf8"))

    # Диапазон GPT — из документа (LBA1..34, DERIVED: заголовок + записи + выравнивание).
    first = document["gpt"]["firstLba"]
    last = document["gpt"]["lastLba"]
    sector0 = _triple(disk[:512])
    gpt = _triple(disk[first * 512:(last + 1) * 512])
    if sector0 != _triple_from_hex(document["sector0"]["digests"]):
        raise SystemExit("HB-RELEASE-MANIFEST FAIL: sector0 диска не совпадает с disk-digests.json")
    if gpt != _triple_from_hex(document["gpt"]["digests"]):
        raise SystemExit(f"HB-RELEASE-MANIFEST FAIL: GPT LBA1..{last} не совпадает с disk-digests.json")

    esp = _esp_entries(document)
    uki_digest = _triple(uki)
    uki_path = "/EFI/Linux/hb-linux.efi"
    listed = [entry["digest"] for entry in esp if entry["kind"] == "file" and entry["path"] == uki_path]
    if listed != [uki_digest]:
        raise SystemExit("HB-RELEASE-MANIFEST FAIL: UKI не совпадает с записью ESP")

    verifier_value = verifier()
    return {
        "productName": "Hardened BIOS",
        "productVersion": "1.0.0",
        "releaseSecret": {
            "salt": verifier_value[:16].hex(),
            "verifier": verifier_value[16:].hex(),
        },
        "policy": POLICY,
        "keys": {role.lower(): (KEYS / f"{role}.esl").read_bytes().hex() for role in KEY_ROLES},
        "uki": {"path": uki_path, "digest": uki_digest},
        "disk": {"sector0": sector0, "gpt": gpt, "esp": esp},
        "inventory": {
            "pci": reference_inventory.pci_inventory(),
            "disks": [
                # DiskGUID из GPT-заголовка LBA1 (смещение 56) как на диске, mixed-endian.
                {**reference_inventory.DISK_CONTROLLER, "busKind": reference_inventory.DISK_BUS_KIND_VIRTIO,
                 "diskGuid": disk[512 + 56:512 + 72].hex()},
            ],
        },
        "dxeRanges": dxe_ranges(config.build_dir("hardened") / "FV" / "DXEFV.Fv"),
    }


def _hb_manifest():
    out = RELEASE / "tool"
    subprocess.run(["sh", config.ROOT / "apps/hb-manifest/build.sh", out], check=True, timeout=120)
    return out / "hb-manifest"


def cmd_manifest(_args):
    MANIFEST.mkdir(parents=True, exist_ok=True)
    spec = build_spec()
    SPEC_FILE.write_text(json.dumps(spec, indent=1) + "\n", encoding="utf8")
    tool = _hb_manifest()
    subprocess.run([tool, "release", SPEC_FILE, INITIAL_FILE], check=True, timeout=60)
    forbidden = MANIFEST / "stand-verifier"
    forbidden.write_bytes(diagnostic.release_verifier())
    subprocess.run([tool, "stage", INITIAL_FILE, forbidden, STAGED_FILE], check=True, timeout=60)
    if INITIAL_FILE.read_bytes() != STAGED_FILE.read_bytes():
        raise SystemExit("HB-RELEASE-MANIFEST FAIL: stage изменил манифест")
    print(f"HB-RELEASE-MANIFEST OK spec={SPEC_FILE} initial={INITIAL_FILE} dxe={len(spec['dxeRanges'])}")
    return 0


def cmd_all(args):
    # DXEFV известен только после сборки с тем же профилем. См. .ledger/firmware.md.
    cmd_secret(args)
    cmd_keys(args)
    jobs = ["--jobs", str(args.jobs)]
    images = ["--images-only"] if args.images_only else []
    if args.archive:
        images.extend(["--archive", args.archive])
    scripts = Path(__file__).resolve().parent
    subprocess.run([sys.executable, scripts / "linux.py", *jobs, *images], check=True, timeout=14400)
    build = [sys.executable, scripts / "build.py", *jobs]
    subprocess.run([*build, "--clean"], check=True, timeout=3600)
    cmd_manifest(args)
    subprocess.run([*build, "--manifest", STAGED_FILE], check=True, timeout=3600)
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("secret", "keys", "manifest", "all"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--images-only", action="store_true", help="использовать собранное ядро выпуска")
    args = parser.parse_args(argv)
    if not 1 <= args.jobs <= 64 or (args.images_only and args.archive):
        parser.error("Нужно от 1 до 64 потоков и не более одного источника ядра")
    commands = {"secret": cmd_secret, "keys": cmd_keys, "manifest": cmd_manifest}
    try:
        if args.command == "all":
            return cmd_all(args)
        return commands[args.command](args)
    except (FileNotFoundError, subprocess.CalledProcessError, ValueError) as error:
        print(f"HB-RELEASE-FAIL {args.command}: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

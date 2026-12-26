"""Подписанный комплект выпуска. Открытый ключ приходит только с доверенного хоста."""

import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

import config
from uuid import UUID
from check_profile import ffs_files
import diagnostic
import digest
import linux
import release

DESCRIPTION = "release.json"
SIGNATURE = "release.sig"
CODE = "HB_CODE.fd"
VARS = "HB_VARS.fd"
UPDATED = "updated.fd"
DISK = "hb-disk.raw"
UKI = "hb-linux.efi"
FILES = {
    CODE: config.firmware_code("hardened"), VARS: config.variables("hardened"),
    DISK: release.DISK, UKI: release.UKI, "kernel.config": linux.KERNEL / ".config",
    "DB.pem": release.KEYS / "DB.pem", "spec.json": release.SPEC_FILE,
}
MAX_BYTES = {DISK: 512 << 20, UKI: 64 << 20, CODE: 4 << 20}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES.get(path.name, 1 << 20),
            f"{path.name}: недопустимый файл или размер")


def contents(folder):
    names = {p.name for p in folder.iterdir()}
    payload = set(FILES)
    if UPDATED in names:
        payload.add(UPDATED)
    require(names == payload | {DESCRIPTION, SIGNATURE}, "Состав выпуска не совпадает с перечнем")
    return payload


def copy_files(source, dest):
    for name in (*contents(source), DESCRIPTION, SIGNATURE):
        check_file(source / name)
        shutil.copyfile(source / name, dest / name)
        (dest / name).chmod(0o400)


def command(*args):
    try:
        return subprocess.run(args, check=True, capture_output=True, timeout=120).stdout
    except subprocess.CalledProcessError as error:
        raise ValueError(f"{args[0]} {args[1]}: проверка или операция не выполнена") from error


def check_disk(folder, spec):
    disk = folder / DISK
    with disk.open("rb") as stream:
        sector, gpt = stream.read(512), stream.read(34 * 512)
    for name, data in (("sector0", sector), ("gpt", gpt)):
        require(release._triple(data) == spec["disk"][name], f"{DISK}: {name}")
    require(gpt[56:72].hex() == spec["inventory"]["disks"][0]["diskGuid"], f"{DISK}: DiskGUID")
    entries = release._esp_entries({"esp": linux.esp_entries(f"{disk}@@1048576")})
    require(entries == spec["disk"]["esp"], f"{DISK}: состав, атрибуты или содержимое ESP")
    uki = folder / UKI
    expected = spec["uki"]
    listed = [e["digest"] for e in entries if e["path"] == expected["path"] and e["kind"] == "file"]
    require(listed == [expected["digest"]] == [release._triple(uki.read_bytes())], f"{UKI}: дайджест")
    cert = folder / "DB.pem"
    der = command("openssl", "x509", "-in", cert, "-outform", "DER")
    require(der in bytes.fromhex(spec["keys"]["db"]), "DB.pem вне политики выпуска")
    command("sbverify", "--cert", cert, uki)


def ffs_payload(volume, name):
    targets = [(pos,size) for pos,size,guid in ffs_files(CODE,volume) if guid == UUID(name).bytes_le.hex()]
    require(len(targets)==1, f"{CODE}: неоднозначный FFS {name}")
    pos,size=targets[0]
    section=volume[pos+24:pos+size]
    require(len(section)>=4 and int.from_bytes(section[:3],"little")==len(section), f"{CODE}: размер секции")
    return section


def check_sec(folder, tool, work):
    # Проверяем связь spec → манифест SEC → GUIDED, а не только подпись файла.
    code = (folder / CODE).read_bytes()
    boundary = int.from_bytes(code[32:40],"little")
    section = ffs_payload(code[:boundary], diagnostic.MAIN_FILE)
    manifest = ffs_payload(code[boundary:], diagnostic.MANIFEST_FILE)
    require(section[3]==2 and manifest[3]==0x19, f"{CODE}: ожидались GUIDED и RAW")
    initial, staged, final = (work / name for name in ("initial", "staged", "final"))
    (work / "forbidden").write_bytes(diagnostic.release_verifier())
    (work / "hashes").write_bytes(digest.digest_triple(section))
    command(tool, "release", folder / "spec.json", initial)
    command(tool, "stage", initial, work / "forbidden", staged)
    command(tool, "bind", staged, work / "hashes", final)
    require(manifest[4:] == final.read_bytes(), f"{CODE}: манифест SEC не совпал")


def check_contents(folder):
    spec = json.loads((folder / "spec.json").read_bytes())
    linux.verify_config(folder / "kernel.config")
    check_disk(folder, spec)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        command("sh", config.ROOT / "apps/hb-manifest/build.sh", work)
        check_sec(folder, work / "hb-manifest", work)
    return spec


def authenticate_files(folder, public):
    with tempfile.TemporaryDirectory() as tmp:
        command("sh", config.ROOT / "apps/hb-verify/build.sh", tmp)
        result = subprocess.run([Path(tmp) / "hb-verify", folder, public],
                                capture_output=True, timeout=120, encoding="utf-8", errors="replace")
        require(result.returncode == 0, result.stderr.strip() or "Ошибка hb-verify")
        version, digest_hex = result.stdout.split()
    return int(version), digest_hex


def verify(folder, public):
    version, digest_hex = authenticate_files(folder, public)
    return version, digest_hex, check_contents(folder)


def sign(destination, private, version, updated_vars=None):
    require(0 < version < 2**63 and not destination.exists(),
            "Нужны положительная 64-битная знаковая версия и новый каталог")
    require(not private.stat().st_mode & 0o077, "Закройте доступ к ключу подписи для остальных пользователей")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        folder = Path(tmp) / "bundle"
        folder.mkdir(mode=0o700)
        files = FILES.copy()
        if updated_vars is not None:
            files[UPDATED] = updated_vars
        for name, source in files.items():
            shutil.copyfile(source, folder / name)
            check_file(folder / name)
        check_contents(folder)
        description = folder / DESCRIPTION
        data = {"version": version, "files": {name: sha(folder / name) for name in files}}
        description.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
        command("openssl", "dgst", "-sha256", "-sign", private, "-out", folder / SIGNATURE, description)
        folder.rename(destination)

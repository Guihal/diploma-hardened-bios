#!/usr/bin/env python3
"""После release.py keys собрать Linux, IMA, UKI и диск перед release.py manifest."""

import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import tempfile

import config
from digest import digest_triple

RELEASE = config.BUILD_ROOT / "release"
KEYS = RELEASE / "keys"
KERNEL = RELEASE / "kernel"
VERSION = "6.18.69"
SOURCE = KERNEL / f"linux-{VERSION}"
ARCHIVE_SHA256 = "c69bc4aeda5eb41d8b150b2a019b9fdddffb6286c772ff6631a88c1f42c93a04"
FRAGMENT = Path(__file__).with_name("kfragment.cfg")
INITRD = RELEASE / "initramfs/initramfs.cpio"
UKI = RELEASE / "uki/hb-linux.efi"
DISK = RELEASE / "disk/hb-disk.raw"
APPS = config.BUILD_ROOT / "apps"
OS_RELEASE = 'NAME="Hardened Linux"\nID=hb\nVERSION_ID=1\n'


def run(*args, timeout=180, **kwargs):
    return subprocess.run(args, timeout=timeout, check=True, **kwargs)


def output(*args, **kwargs):
    return run(*args, stdout=subprocess.PIPE, **kwargs).stdout


def ima_keys(work):
    ca = KEYS / "IMA-CA.pem"
    ca_key = KEYS / "IMA-CA.key"
    leaf = KEYS / "IMA.pem"
    key = KEYS / "IMA.key"
    if not ca.exists() and not ca_key.exists():
        run("openssl", "req", "-quiet", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650",
            "-nodes", "-keyout", ca_key, "-out", ca, "-subj", "/CN=HB IMA CA",
            "-addext", "subjectKeyIdentifier=hash", "-addext", "basicConstraints=critical,CA:TRUE")
    if not key.exists() and not leaf.exists():
        # Linux restrict_link_by_digsig допускает только конечный сертификат digitalSignature.
        ext = work / "extensions"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
        run("openssl", "req", "-quiet", "-new", "-nodes", "-newkey", "rsa:3072", "-keyout", key,
            "-out", work / "request", "-subj", "/CN=HB IMA files")
        run("openssl", "x509", "-req", "-in", work / "request", "-CA", ca, "-CAkey", ca_key,
            "-extfile", ext, "-sha256", "-days", "3650", "-out", leaf)
    run("openssl", "verify", "-CAfile", ca, leaf)
    if output("openssl", "pkey", "-in", key, "-pubout") != output("openssl", "x509", "-in", leaf, "-pubkey", "-noout"):
        raise ValueError("IMA.key не соответствует IMA.pem")


def verify_config(path):
    actual = set(path.read_text().splitlines())
    required = {s for s in FRAGMENT.read_text().splitlines() if s.startswith(("CONFIG_", "# CONFIG_"))}
    if missing := required - actual:
        raise ValueError(f"{path}: не выполнены требования {sorted(missing)}")


def kernel(args):
    if not SOURCE.exists():
        archive = args.archive or KERNEL / f"linux-{VERSION}.tar.xz"
        if not archive.exists() and not args.archive:
            run("curl", "--fail", "--location", "--proto", "=https", "-o", archive,
                f"https://cdn.kernel.org/pub/linux/kernel/v6.x/{archive.name}", timeout=900)
        with archive.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != ARCHIVE_SHA256:
                raise ValueError(f"Контрольная сумма Linux {VERSION}: {archive}")
        run("tar", "-xf", archive.resolve(), "-C", KERNEL, timeout=600)
    anchor = SOURCE / "certs/hb-ima.pem"
    ca = (KEYS / "IMA-CA.pem").read_bytes()
    if not anchor.exists() or anchor.read_bytes() != ca:
        anchor.write_bytes(ca)
    shutil.copyfile(FRAGMENT, KERNEL / FRAGMENT.name)
    with (KERNEL / "build.log").open("w") as log:
        for command in (["make", "x86_64_defconfig"],
                        ["scripts/kconfig/merge_config.sh", "-m", ".config", "../kfragment.cfg"],
                        ["make", "olddefconfig"], ["make", f"-j{args.jobs}", "bzImage", "modules"]):
            # tools/scripts/Makefile.include uses PWD without quoting it.
            run(*command, cwd=SOURCE, env=dict(os.environ, PWD=str(SOURCE)), stdout=log,
                stderr=subprocess.STDOUT, timeout=7200)
    shutil.copyfile(SOURCE / ".config", KERNEL / ".config")
    shutil.copyfile(SOURCE / "arch/x86/boot/bzImage", KERNEL / "bzImage")


def compile_apps(root, early, work):
    src = config.ROOT / "apps/hb-init"
    tls = config.EDK2_TREE / "CryptoPkg/Library/MbedTlsLib/mbedtls"
    for unit in ("sha256", "platform_util"):
        run("gcc", "-O2", "-ffunction-sections", "-I", tls / "include", "-c",
            tls / f"library/{unit}.c", "-o", work / f"{unit}.o")
    cxx = ["g++", "-std=c++20", "-Os", "-s", "-Wall", "-Wextra", "-Werror", "-static", "-Wl,--gc-sections"]
    run(*cxx, "-I", tls / "include", src / "init.cpp", *work.glob("*.o"), "-o", early / "init")
    run(*cxx, src / "root.cpp", "-o", root / "sbin/init")
    run("sh", config.ROOT / "apps/hb-journal/build.sh", APPS)
    shutil.copy(APPS / "hb-journal", root / "bin")


def font(early):
    data = gzip.decompress(Path("/usr/share/kbd/consolefonts/Cyr_a8x16.psfu.gz").read_bytes())
    if struct.unpack_from("<8I", data) != (0x864AB572, 0, 32, 1, 256, 16, 16, 8):
        raise ValueError("Нужен шрифт PSF2 Cyr_a8x16")
    glyphs = data[32:32 + 4096]
    (early / "font").write_bytes(b"".join(glyphs[i:i+16] + bytes(16) for i in range(0, 4096, 16)))
    table = data[32 + 4096:].split(b"\xff")
    (early / "unimap").write_bytes(b"".join(struct.pack("<HH", ord(c), i)
        for i, codes in enumerate(table) for c in codes.split(b"\xfe")[0].decode()))


def initramfs(early):
    font(early)
    der = output("openssl", "x509", "-in", KEYS / "IMA.pem", "-outform", "DER")
    (early / "ima.der").write_bytes(der)
    (early / "ima.sha256").write_bytes(hashlib.sha256(der).digest())
    spec = "".join(f"dir /{d} 0755 0 0\n" for d in ("dev", "proc", "sys", "root"))
    spec += "nod /dev/console 0600 0 0 c 5 1\n"
    for item in sorted(early.iterdir()):
        mode = "0755" if item.name == "init" else "0644"
        spec += f"file /{item.name} {item.name} {mode} 0 0\n"
    with INITRD.open("wb") as file:
        run(SOURCE / "usr/gen_init_cpio", "-", cwd=early, input=spec.encode(), stdout=file)


def sign_root(image, root, work):
    # Формат signature_v2_hdr из security/integrity/integrity.h, SHA256=4.
    skid = output("openssl", "x509", "-in", KEYS / "IMA.pem", "-noout", "-ext", "subjectKeyIdentifier")
    keyid = bytes.fromhex(skid.decode().splitlines()[1].replace(":", ""))[-4:]
    for item in root.rglob("*"):
        if not item.is_file():
            continue
        path = "/" + item.relative_to(root).as_posix()
        sig = output("openssl", "dgst", "-sha256", "-sign", KEYS / "IMA.key", item)
        value = struct.pack(">BBB4sH", 3, 2, 4, keyid, len(sig)) + sig
        (work / "xattr").write_bytes(value)
        # debugfs может вернуть код 0 после ошибки операции, поэтому читаем результат.
        for command in ("ea_set -f xattr", "ea_get -f result"):
            run("debugfs", "-w", "-R", f"{command} {path} security.ima", image, cwd=work)
        result = work / "result"
        if result.read_bytes() != value:
            raise ValueError(f"Ошибка записи security.ima: {path}")
        result.unlink()


def rootfs(root, work):
    (root / "etc/os-release").write_text(OS_RELEASE)
    (root / "etc/hostname").write_text("hardened-linux\n")
    for line in (SOURCE / "modules.order").read_text().splitlines():
        module = SOURCE / Path(line).with_suffix(".ko")
        target = root / "lib/modules" / module.name
        shutil.copyfile(module, target)
        run(SOURCE / "scripts/sign-file", "sha512", SOURCE / "certs/signing_key.pem",
            SOURCE / "certs/signing_key.x509", target)
    image = DISK.parent / "rootfs.img"
    run("mkfs.ext4", "-F", "-q", "-L", "HB_ROOT", "-d", root, image, "64M")
    sign_root(image, root, work)
    run("e2fsck", "-fn", image)
    return image


def uki(work):
    run("ukify", "build", "--linux", KERNEL / "bzImage", "--initrd", INITRD,
        "--cmdline", "ro console=tty0 console=ttyS0,115200 quiet", "--os-release", OS_RELEASE,
        "--output", work / "unsigned.efi")
    run("sbsign", "--key", KEYS / "DB.key", "--cert", KEYS / "DB.pem",
        "--output", UKI, work / "unsigned.efi")
    run("sbverify", "--cert", KEYS / "DB.pem", UKI)


def esp(work):
    image = work / "esp.img"
    run("mkfs.fat", "-F", "32", "-C", image, "65536")
    run("mmd", "-i", image, "::/EFI", "::/EFI/Linux", "::/loader")
    run("mcopy", "-i", image, UKI, "::/EFI/Linux/hb-linux.efi")
    seed = work / "random-seed"
    seed.write_bytes(secrets.token_bytes(32768))
    run("mcopy", "-i", image, seed, "::/loader/random-seed")
    run("mattrib", "-i", image, "+r", "::/loader/random-seed")
    return image


def esp_entries(image):
    entries = []
    for path in output("mdir", "-a", "-/", "-b", "-i", image, "::").decode().splitlines():
        attrs = output("mattrib", "-i", image, path.rstrip("/")).decode().strip()
        item = dict(path=path, kind="dir" if path.endswith("/") else "file", attrs=attrs)
        if item["kind"] == "file":
            data = output("mtype", "-i", image, path)
            item.update(size=len(data), digests=digest_triple(data).hex())
        entries.append(item)
    return entries


def disk(fat, ext4):
    with DISK.open("wb") as file:
        file.truncate(132 << 20)
    run("sfdisk", DISK, input=b"label: gpt\nstart=2048,size=64MiB,type=U\nsize=64MiB,type=L\n")
    table = json.loads(output("sfdisk", "-J", DISK))["partitiontable"]
    with DISK.open("r+b") as file:
        sector = file.read(512)
        gpt = file.read(34 * 512)
        for part, image in zip(table["partitions"], (fat, ext4), strict=True):
            if part["size"] * 512 != image.stat().st_size:
                raise ValueError(f"Неверный размер раздела: {image}")
            file.seek(part["start"] * 512)
            with image.open("rb") as src:
                shutil.copyfileobj(src, file)
    run("sfdisk", "--verify", DISK)
    document = dict(diskGuid=table["id"], sectorSize=512, partitions=table["partitions"],
                    sector0=dict(lba=0, size=512, digests=digest_triple(sector).hex()),
                    gpt=dict(firstLba=1, lastLba=34, size=len(gpt), digests=digest_triple(gpt).hex()),
                    esp=esp_entries(f"{DISK}@@1048576"))
    (DISK.parent / "disk-digests.json").write_text(json.dumps(document, indent=2) + "\n")


def build(args, work):
    for directory in (KERNEL, INITRD.parent, DISK.parent, UKI.parent):
        directory.mkdir(parents=True, exist_ok=True)
    ima_keys(work)
    if not args.images_only:
        kernel(args)
    verify_config(KERNEL / ".config")
    if (SOURCE / "certs/hb-ima.pem").read_bytes() != (KEYS / "IMA-CA.pem").read_bytes():
        raise ValueError("Ядро собрано с другим ключом IMA")
    root, early = work / "root", work / "early"
    early.mkdir()
    for name in ("bin", "dev", "sys", "proc", "etc", "sbin", "lib/modules"):
        (root / name).mkdir(parents=True)
    compile_apps(root, early, work)
    initramfs(early)
    uki(work)
    disk(esp(work), rootfs(root, work))
    print(f"HB-LINUX-OK disk={DISK} uki={UKI}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help=f"linux-{VERSION}.tar.xz")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--images-only", action="store_true", help="использовать собранное ядро этого выпуска")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64:
        parser.error("--jobs должен быть от 1 до 64")
    os.umask(0o077)
    RELEASE.mkdir(parents=True, exist_ok=True)
    with (RELEASE / ".linux.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=RELEASE) as tmp:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.environ["TMPDIR"] = tmp
        build(args, Path(tmp))


if __name__ == "__main__":
    main()

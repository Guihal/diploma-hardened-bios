"""T-INT-2/3, T-SB-8 и T-TPM-6. Временная сборка с M11 и инъекциями, вне дерева выпуска."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import config
import release
from acceptance import Console, USER
from observations import HALT_LINE, wait_marker
from qmp import wait_screen
from stand import Stand


def build(root, jobs):
    # Изолируем флаг инъекций от штатных build.py и product.py.
    src = root / "src"
    for folder in ("tools", "apps", "patches", "HardenedBiosPkg"):
        shutil.copytree(config.ROOT / folder, src / folder)
    stack = src / "HardenedBiosPkg/Platform/Components/TpmStack.dsc.inc"
    stack.write_text(stack.read_text().replace("[BuildOptions]", "[BuildOptions]\n  GCC:*_*_*_CC_FLAGS = -DHB_FAULT_TEST"))
    # Вставка исключительно в изолированное дерево. На BDS файловый кэш уже
    # сформирован. M2 должен проверить именно исходные байты DXE FV в памяти.
    module = src / "HardenedBiosPkg/Modules/M2DxeIntegrity/M2DxeIntegrityDxe.cpp"
    check = "  const hb::HbResult<void> dxeResult = hb::VerifyDxeFv(dxe);"
    code = module.read_text()
    if code.count(check) != 1:
        raise RuntimeError("Не найдена точка тестирования M2")
    probe = (src / "HardenedBiosPkg/Test/Smoke/DxeFault.inc").read_text()
    module.write_text(code.replace(check, probe + check))
    target = root / "release"
    (target / "keys").mkdir(parents=True)
    for role in release.KEY_ROLES:
        shutil.copyfile(release.KEYS / f"{role}.esl", target / "keys" / f"{role}.esl")
    for item in (release.DISK, release.DISK_DIGESTS, release.UKI):
        path = target / item.relative_to(release.RELEASE)
        path.parent.mkdir(exist_ok=True)
        shutil.copyfile(item, path)
    env = dict(os.environ, HB_BUILD_ROOT=str(root), HB_EDK2_TREE=str(config.EDK2_TREE))
    compile_args = ["build.py", "--jobs", str(jobs)]
    for args in (["release.py", "secret"], compile_args, ["release.py", "manifest"],
                 [*compile_args, "--manifest", str(target / "manifest/staged.bin")],
                 ["fault_acceptance.py", "--exercise"]):
        subprocess.run([sys.executable, *args], cwd=src / "tools/hb", env=env, check=True, timeout=3600)


def expect_halt(vm, code, reason):
    line, match = wait_marker(vm, HALT_LINE, 400, 0)
    if (match[2], match[3]) != (code, reason) or "HB-INIT-READY" in vm.serial_log.read_text(errors="replace"):
        raise RuntimeError(line)
    print(line, flush=True)


def exercise(root):
    with Stand("hardened", disk=release.DISK, work=root / "kek",
               fw_cfg={"opt/hb/tcg-fault": "sb-kek-write"}) as vm:
        expect_halt(vm, "HB-SB-01", "key-write")
        wait_screen(vm.sock, root / "failure.ppm", 15)
        log = vm.debugcon_text()
        marker = "M11: journal event=0x0406 PCR6 TCG-OK"
        verified = log.find("M2: DXE FV verified")
        if log.count(marker) != 1 or not 0 <= verified < log.find(marker) < log.find("HB-HALT "):
            raise RuntimeError("Отказ KEK должен регистрироваться один раз между проверкой DXE и остановом")
        print("KEK: DXE verified -> 0406 -> HB-SB-01", flush=True)
    seed = root / "seed"
    with Stand("hardened", disk=release.DISK, work=seed) as vm:
        Console(vm, 400).setup(release.secret_text())
    for fault, code in (("dxe-duplicate", "HB-DXE-01"), ("dxe-guid", "HB-DXE-01"), ("dxe-body", "HB-DXE-02")):
        work = root / fault
        shutil.copytree(seed, work)
        with Stand("hardened", disk=release.DISK, work=work, preserve=True,
                   fw_cfg={"opt/hb/tcg-fault": fault}) as vm:
            expect_halt(vm, code, "dxe-integrity")
            if f"M2-TEST {fault}" not in vm.debugcon_text():
                raise RuntimeError(f"Не подтверждена инъекция {fault}")
    for name, reason in (("main", "TCG event log full"), ("final", "Final events log full")):
        work = root / name
        shutil.copytree(seed, work)
        with Stand("hardened", disk=release.DISK, work=work, preserve=True,
                   inject=f"tcg-exit-{name}-full") as vm:
            ui = Console(vm, 400)
            ui.expect("BOOT-INPUT role=user")
            ui.login("user", USER)
            expect_halt(vm, "HB-TPM-04", reason)
            if "M5-BOOT-SEAL export=1 lock=1" not in vm.debugcon_text():
                raise RuntimeError("Останов произошёл до закрытия TPM")
    print("HB-FAULT-ACCEPTANCE-OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--exercise", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.exercise:
        exercise(config.BUILD_ROOT)
    else:
        with tempfile.TemporaryDirectory(dir=config.BUILD_ROOT) as tmp:
            build(Path(tmp), options.jobs)

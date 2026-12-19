#!/usr/bin/env python3
"""Host-тесты изделия (UnitTestFrameworkPkg).

usage:
  test.py --suite smoke        собрать и запустить дымовой host-тест
  test.py --suite all          все host-тесты пакетного DSC

Сборка идёт в том же рабочем дереве профиля, что и build.py (HardenedBiosPkg.dsc,
цель NOOPT). Успех = процесс теста вернул 0 и не сообщил о проваленных тестах.
"""

import argparse
import os
import subprocess
import sys

import build
import config

SUITES = {
    "smoke": ["SmokeHostTest"],
    "manifest": ["ManifestHostTest"],
    "crypto": ["CryptoHostTest"],
    "securestore": ["SecureStoreHostTest"],
    "sec": ["SecHostTest"],
    "journal": ["JournalHostTest"],
    "all": None,
}


def _host_binaries(edk2):
    root = edk2 / "Build" / "HardenedBiosPkg" / f"NOOPT_{config.TOOL_CHAIN}" / "X64"
    return [path for path in root.rglob("*") if path.is_file() and os.access(path, os.X_OK)
            and path.suffix == "" and path.read_bytes()[:4] == b"\x7fELF"]


def _run_host_tests(names, edk2):
    binaries = _host_binaries(edk2)
    if names is not None:
        binaries = [path for path in binaries if any(path.name.startswith(name) for name in names)]
    if not binaries:
        print("TEST-FAIL не найден исполняемый host-тест после сборки")
        return 1
    failed = 0
    for binary in binaries:
        print(f"run: {binary}")
        result = subprocess.run([str(binary)], capture_output=True, text=True, errors="replace")
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.returncode != 0 or "FAILED" in result.stdout:
            print(f"TEST-FAIL {binary.name} rc={result.returncode}")
            failed += 1
        else:
            print(f"TEST-PASS {binary.name}")
    return 1 if failed else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", choices=sorted(SUITES), default="smoke")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    args = parser.parse_args(argv)

    try:
        edk2 = build._prepare_workspace("hardened", False)
        build._apply_patches(edk2)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"TEST-FAIL подготовка: {error}")
        return 1

    if not (edk2 / "BaseTools" / "Source" / "C" / "bin" / "GenFw").exists():
        try:
            build._run(["make", "-C", "BaseTools", "-j", str(args.jobs)], cwd=edk2)
        except subprocess.CalledProcessError:
            print("TEST-FAIL BaseTools не собрались")
            return 1
    if not (edk2 / "Conf" / "tools_def.txt").exists():
        build._run(["bash", "-c", "source edksetup.sh BaseTools"], cwd=edk2)

    arguments = [
        sys.executable, "BaseTools/Source/Python/build/build.py",
        "-a", "X64", "-t", config.TOOL_CHAIN, "-b", "NOOPT",
        "-p", "HardenedBiosPkg/HardenedBiosPkg.dsc", "-n", str(args.jobs),
    ]
    log_path = config.BUILD_ROOT / "logs" / f"hosttest-{args.suite}.log"
    if build._run_build(edk2, arguments, log_path) != 0:
        print("TEST-FAIL сборка host-тестов")
        return 1
    code = _run_host_tests(SUITES[args.suite], edk2)
    if code == 0:
        print(f"TEST-OK suite={args.suite}")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

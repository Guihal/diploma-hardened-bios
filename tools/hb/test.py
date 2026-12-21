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

import edk_build
import config

SUITES = {
    "smoke": ["SmokeHostTest"],
    "manifest": ["ManifestHostTest"],
    "crypto": ["CryptoHostTest"],
    "securestore": ["SecureStoreHostTest"],
    "sec": ["SecHostTest"],
    "journal": ["JournalHostTest"],
    "dxeintegrity": ["DxeIntegrityHostTest"],
    "bootguard": ["BootGuardHostTest"],
    "m6imagegate": ["M6ImageGateHostTest"],
    "m9inventoryguard": ["M9InventoryGuardHostTest"],
    "m11keyenrolldxe": ["M11KeyEnrollDxeHostTest"],
    "lockout": ["LockoutHostTest"],
    "all": None,
}


def _run_host_tests(names, edk2):
    # Неполная сборка не должна превращать --suite all в успешный запуск одного теста.
    root = edk2 / "Build" / "HardenedBiosPkg" / f"NOOPT_{config.TOOL_CHAIN}" / "X64"
    if names is None:
        names = [name for suite in SUITES.values() if suite for name in suite]
    binaries = [root / name for name in names]
    missing = [path.name for path in binaries if not path.is_file() or not os.access(path, os.X_OK)]
    if not binaries or missing:
        print(f"TEST-FAIL отсутствуют исполняемые host-тесты: {missing}")
        return 1
    failed = 0
    for binary in binaries:
        print(f"run: {binary}")
        result = subprocess.run([str(binary)], capture_output=True, text=True, errors="replace")
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.returncode != 0 or "FAILED" in result.stdout or "FAILED" in result.stderr:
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
        edk2 = edk_build.prepare("hardened", args.jobs)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"TEST-FAIL подготовка: {error}")
        return 1

    arguments = [
        sys.executable, "BaseTools/Source/Python/build/build.py",
        "-a", "X64", "-t", config.TOOL_CHAIN, "-b", "NOOPT",
        "-p", "HardenedBiosPkg/HardenedBiosPkg.dsc", "-n", str(args.jobs),
    ]
    log_path = config.BUILD_ROOT / "logs" / f"hosttest-{args.suite}.log"
    if edk_build.run_build(edk2, arguments, log_path) != 0:
        print("TEST-FAIL сборка host-тестов")
        return 1
    code = _run_host_tests(SUITES[args.suite], edk2)
    if code == 0:
        print(f"TEST-OK suite={args.suite}")
    return code


if __name__ == "__main__":
    sys.exit(edk_build.exclusive(main, sys.argv[1:]))

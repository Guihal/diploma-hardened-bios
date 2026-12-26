#!/usr/bin/env python3
"""Сборка прошивки изделия из закреплённого дерева EDK II.

usage:
  build.py --profile hardened [--diag | --manifest FILE] [--clean] [--jobs N]

Одноразовое рабочее дерево профиля: копия закреплённого дерева EDK II
(BUILD_ROOT/workspace/<профиль>/edk2) + HardenedBiosPkg внутри неё. Дерево EDK II
не форкается: патчи из patches/edk2/ применяются к рабочей копии в фиксированном порядке.

Два прохода (--manifest/--diag): первый проход кладёт манифест первого прохода в
SECFV, затем дайджесты сжатого тома GUIDED-секции связываются в манифест, и второй
проход собирает итоговый pflash. FVMAIN_COMPACT между проходами обязан не меняться.

Артефакты: BUILD_ROOT/workspace/<профиль>/edk2/Build/<профиль>/<TARGET>_<TOOL_CHAIN>/FV/
  HB.fd       — итоговая прошивка (4 МиБ, unified pflash)
  HB_VARS.fd  — хранилище переменных того же профиля
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import config
import diagnostic
import edk_build
import release


def _build_arguments(profile, diag, jobs):
    settings = config.PROFILES[profile]
    arguments = [
        sys.executable, "BaseTools/Source/Python/build/build.py",
        "-a", "X64",
        "-t", config.TOOL_CHAIN,
        "-b", config.TARGET,
        "-p", settings["dsc"],
        "-n", str(jobs),
    ]
    for name, value in settings["defines"].items():
        arguments += ["-D", f"{name}={value}"]
    arguments += ["-D", f"HB_DIAG_BUILD={'TRUE' if diag else 'FALSE'}"]
    return arguments


def _verify_dxe_map(tool, slot, fv):
    # Стабильность сжатого тома не гарантирует актуальность переданной карты.
    # Читаем именно упакованный манифест через общий парсер M2.
    expected = json.loads(subprocess.check_output([tool, "dxe-map", slot], timeout=30))
    actual = release.dxe_ranges(fv / "DXEFV.Fv")
    if len(actual) != len(expected):
        raise ValueError(f"DXEFV содержит {len(actual)} диапазонов, в манифесте {len(expected)}")
    for index, (entry, reference) in enumerate(zip(actual, expected)):
        if entry != reference:
            raise ValueError(f"DXEFV не совпадает с манифестом в диапазоне {index}. "
                             "Повторите release.py manifest и сборку с --manifest")
    print(f"HB-DXE-MAP ranges={len(actual)}")


def _two_pass(args, edk2, arguments, log_path):
    # Один и тот же FDF и SOURCE_DATE_EPOCH. Вторая компоновка обязана
    # сохранить сжатый том целиком (глава 2, §2.3.1, .ledger/firmware.md).
    fv = config.build_dir(args.profile) / "FV"
    slot = edk2 / "HardenedBiosPkg/Platform/HbManifest.bin"
    code = config.diagnostic_code(args.profile) if args.diag else config.firmware_code(args.profile)
    with TemporaryDirectory(dir=edk2) as tmp:
        work = Path(tmp)
        tool = work / "hb-manifest"
        subprocess.run(["sh", config.ROOT / "apps/hb-manifest/build.sh", work], check=True, timeout=90)
        if args.diag:
            diagnostic.initial_manifest(tool, work, slot)
        else:
            forbidden = work / "stand-verifier"
            forbidden.write_bytes(diagnostic.release_verifier())
            subprocess.run([tool, "stage", str(args.manifest), str(forbidden), str(slot)],
                           check=True, timeout=30)
        initial = slot.read_bytes()
        if edk_build.run_build(edk2, arguments, log_path.with_suffix(".first.log")):
            return 1
        if not args.diag:
            _verify_dxe_map(tool, slot, fv)
        compact = (fv / "FVMAIN_COMPACT.Fv").read_bytes()
        if (fv / "SECFV.Fv").read_bytes().count(initial) != 1:
            raise ValueError("манифест первого прохода отсутствует или неоднозначен")
        digests = work / "digests"
        digests.write_bytes(diagnostic.section_digests(fv, compact))
        final = work / "final"
        subprocess.run([tool, "bind", str(slot), str(digests), str(final)], check=True, timeout=30)
        final.replace(slot)
        if edk_build.run_build(edk2, arguments, log_path):
            return 1
        sec = (fv / "SECFV.Fv").read_bytes()
        if compact != (fv / "FVMAIN_COMPACT.Fv").read_bytes():
            raise ValueError("FVMAIN_COMPACT изменился между проходами")
        if sec.count(slot.read_bytes()) != 1 or code.read_bytes() != compact + sec:
            raise ValueError("итоговый pflash не содержит ожидаемый SEC")
        print(f"HB-PACK-OK compact={len(compact)} manifest={slot.stat().st_size} code={code}")
        return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=sorted(config.PROFILES), default="hardened")
    parser.add_argument("--diag", action="store_true", help="диагностическая сборка (HB_DIAG_BUILD=TRUE)")
    parser.add_argument("--clean", action="store_true", help="пересоздать рабочее дерево профиля")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    parser.add_argument("--manifest", type=Path, help="манифест первого прохода из инструментария выпуска")
    args = parser.parse_args(argv)
    if args.diag and args.manifest:
        parser.error("манифест выпуска несовместим с диагностикой")

    try:
        edk2 = edk_build.prepare(args.profile, args.jobs, args.clean)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"BUILD-FAIL подготовка: {error}")
        return 1

    firmware = config.diagnostic(args.profile) if args.diag else config.firmware(args.profile)
    code_path = config.diagnostic_code(args.profile) if args.diag else config.firmware_code(args.profile)
    variables = config.variables(args.profile)
    log_path = config.BUILD_ROOT / "logs" / f"{args.profile}-{'diag' if args.diag else 'release'}.log"
    arguments = _build_arguments(args.profile, args.diag, args.jobs)
    packed = args.diag or args.manifest is not None
    arguments += ["-D", f"HB_HAS_MANIFEST={'TRUE' if packed else 'FALSE'}"]
    success = False
    try:
        for path in (firmware, code_path):
            path.unlink(missing_ok=True)
        if packed:
            status = _two_pass(args, edk2, arguments, log_path)
        else:
            status = edk_build.run_build(edk2, arguments, log_path)
        if status:
            return status
        if not all(path.is_file() for path in (firmware, code_path, variables)):
            raise ValueError("неполный набор артефактов")
        success = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"BUILD-FAIL {error}")
        return 1
    finally:
        if not success:
            for path in (firmware, code_path):
                path.unlink(missing_ok=True)
    print(f"BUILD-OK profile={args.profile} diag={int(args.diag)} firmware={firmware} vars={variables}")
    return 0


if __name__ == "__main__":
    sys.exit(edk_build.exclusive(main, sys.argv[1:]))

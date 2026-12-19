#!/usr/bin/env python3
"""Сборка прошивки изделия из закреплённого дерева EDK II.

usage:
  build.py --profile hardened [--diag] [--clean] [--jobs N]

Одноразовое рабочее дерево профиля: копия закреплённого дерева EDK II
(BUILD_ROOT/workspace/<профиль>/edk2) + HardenedBiosPkg внутри неё. Дерево EDK II
не форкается: патчи из patches/edk2/ применяются к рабочей копии в фиксированном порядке.

Артефакты: BUILD_ROOT/workspace/<профиль>/edk2/Build/<профиль>/<TARGET>_<TOOL_CHAIN>/FV/
  HB.fd       — итоговая прошивка (4 МиБ, unified pflash)
  HB_VARS.fd  — хранилище переменных того же профиля
"""

import argparse
import os
import shutil
import subprocess
import sys

import config


def _run(command, cwd, env=None):
    subprocess.run(command, cwd=str(cwd), env=env, check=True)


def _prepare_workspace(profile, clean):
    edk2 = config.edk2_workspace(profile)
    if clean:
        shutil.rmtree(config.workspace(profile), ignore_errors=True)
    if not edk2.is_dir():
        if not config.EDK2_TREE.is_dir():
            raise SystemExit(f"нет дерева EDK II: {config.EDK2_TREE} (сначала tools/hb/bootstrap.py)")
        config.workspace(profile).mkdir(parents=True, exist_ok=True)
        _run(["cp", "-a", "--reflink=auto", f"{config.EDK2_TREE}/.", str(edk2)], cwd=config.BUILD_ROOT)
        shutil.rmtree(edk2 / "Build", ignore_errors=True)
    package = edk2 / "HardenedBiosPkg"
    if package.exists():
        shutil.rmtree(package)
    shutil.copytree(config.ROOT / "HardenedBiosPkg", package)
    return edk2


def _apply_patches(edk2):
    applied = []
    for patch in sorted((config.ROOT / "patches" / "edk2").glob("*.patch")):
        reverse = subprocess.run(["git", "-C", str(edk2), "apply", "--reverse", "--check", str(patch)],
                                 capture_output=True, text=True)
        if reverse.returncode == 0:
            continue
        _run(["git", "apply", "--whitespace=nowarn", str(patch)], cwd=edk2)
        applied.append(patch.name)
    return applied


def _env(edk2):
    env = dict(os.environ)
    pythonpath = str(edk2 / "BaseTools" / "Source" / "Python")
    if env.get("PYTHONPATH"):
        pythonpath += os.pathsep + env["PYTHONPATH"]
    env.update({
        "WORKSPACE": str(edk2),
        "EDK_TOOLS_PATH": str(edk2 / "BaseTools"),
        "PACKAGES_PATH": str(edk2),
        "PYTHONPATH": pythonpath,
        "PATH": str(edk2 / "BaseTools" / "BinWrappers" / "PosixLike") + os.pathsep + env.get("PATH", ""),
    })
    return env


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


def _run_build(edk2, arguments, log_path):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"build: {' '.join(arguments)}")
    print(f"log:   {log_path}")
    env = _env(edk2)
    with open(log_path, "w", encoding="utf8") as log:
        process = subprocess.Popen(
            arguments, cwd=str(edk2), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        )
        tail = []
        for line in process.stdout:
            log.write(line)
            tail.append(line)
            if len(tail) > 60:
                tail.pop(0)
        code = process.wait()
    if code != 0:
        print("BUILD-FAIL последние строки журнала:")
        for line in tail:
            sys.stdout.write(line)
        return code
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=sorted(config.PROFILES), default="hardened")
    parser.add_argument("--diag", action="store_true", help="диагностическая сборка (HB_DIAG_BUILD=TRUE)")
    parser.add_argument("--clean", action="store_true", help="пересоздать рабочее дерево профиля")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    args = parser.parse_args(argv)

    try:
        edk2 = _prepare_workspace(args.profile, args.clean)
        applied = _apply_patches(edk2)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"BUILD-FAIL подготовка: {error}")
        return 1
    if applied:
        print("patches: " + ", ".join(applied))

    base_tools = edk2 / "BaseTools" / "Source" / "C" / "bin" / "GenFw"
    if not base_tools.exists():
        try:
            _run(["make", "-C", "BaseTools", "-j", str(args.jobs)], cwd=edk2)
        except subprocess.CalledProcessError:
            print("BUILD-FAIL BaseTools не собрались")
            return 1

    if not (edk2 / "Conf" / "tools_def.txt").exists():
        _run(["bash", "-c", "source edksetup.sh BaseTools"], cwd=edk2)

    log_path = config.BUILD_ROOT / "logs" / f"{args.profile}-{'diag' if args.diag else 'release'}.log"
    code = _run_build(edk2, _build_arguments(args.profile, args.diag, args.jobs), log_path)
    if code != 0:
        return code

    firmware = config.firmware(args.profile)
    variables = config.variables(args.profile)
    missing = [str(path) for path in (firmware, variables) if not path.exists()]
    if missing:
        print("BUILD-FAIL нет артефактов: " + ", ".join(missing))
        return 1
    print(f"BUILD-OK profile={args.profile} diag={int(args.diag)} firmware={firmware} vars={variables}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

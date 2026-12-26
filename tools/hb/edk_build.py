"""Общая подготовка EDK II и вызов BaseTools для прошивки и host-тестов."""
import fcntl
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


def _already_applied(edk2, patch):
    # Патчи могут пересекаться контекстом (0005 вставляет строки рядом с 0004,
    # 0006 — рядом с 0005): обычная обратная проверка тогда не находит
    # контекст, хотя патч применён. Проверка без контекста доказывает, что
    # добавленные строки на месте.
    for context in (None, "0"):
        command = ["git", "-C", str(edk2), "apply", "--reverse", "--check"]
        if context is not None:
            command.append(f"-C{context}")
        command.append(str(patch))
        if subprocess.run(command, capture_output=True, text=True).returncode == 0:
            return True
    # Обратная проверка может не пройти и с -C0, когда более поздний патч
    # изменил строки внутри хунка более раннего. Тогда судим по содержимому:
    # все добавленные строки каждого хунка уже присутствуют по порядку.
    return _added_lines_present(edk2, patch)


def _added_lines_present(edk2, patch):
    hunks = []
    current = None
    for line in patch.read_text(encoding="utf8").splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target.removeprefix("b/")
        elif line.startswith("@@") and current is not None:
            hunks.append((current, []))
        elif hunks and line.startswith("+") and not line.startswith("+++"):
            hunks[-1][1].append(line[1:])
    if not hunks:
        return False
    for path, added in hunks:
        if not added:
            return False
        file = edk2 / path
        if not file.is_file():
            return False
        content = file.read_text(encoding="utf8", errors="replace").splitlines()
        position = 0
        for line in added:
            try:
                position = content.index(line, position) + 1
            except ValueError:
                return False
    return True


def _apply_patches(edk2):
    applied = []
    for patch in sorted((config.ROOT / "patches" / "edk2").glob("*.patch")):
        if _already_applied(edk2, patch):
            continue
        _run(["git", "apply", "--whitespace=nowarn", str(patch)], cwd=edk2)
        applied.append(patch.name)
    return applied


def _env(edk2):
    env = dict(os.environ)
    # При параллельной линковке LTO системный tmpfs может закончиться.
    # Храним промежуточные файлы рядом со сборкой, сохраняя явный TMPDIR.
    if not env.get("TMPDIR"):
        scratch = config.BUILD_ROOT / "tmp"
        scratch.mkdir(mode=0o700, exist_ok=True)
        env["TMPDIR"] = str(scratch.resolve())
    # BaseTools иначе подставляет текущее время. Эпоха коммита EDK2_COMMIT.
    env.setdefault("SOURCE_DATE_EPOCH", "1786522436")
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


def run_build(edk2, arguments, log_path):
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


def prepare(profile, jobs, clean=False):
    edk2 = _prepare_workspace(profile, clean)
    applied = _apply_patches(edk2)
    if applied:
        print("patches: " + ", ".join(applied))
    if not (edk2 / "BaseTools/Source/C/bin/GenFw").exists():
        _run(["make", "-C", "BaseTools", "-j", str(jobs)], cwd=edk2)
    if not (edk2 / "Conf/tools_def.txt").exists():
        _run(["bash", "-c", "source edksetup.sh BaseTools"], cwd=edk2)
    return edk2

def exclusive(command, argv):
    # prepare заменяет HardenedBiosPkg целиком. Между проходами нельзя
    # запускать даже host-тесты в том же дереве (.ledger/firmware.md).
    config.BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    with (config.BUILD_ROOT / ".edk-build.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"BUILD-BUSY {config.BUILD_ROOT}: другая сборка или тесты", file=sys.stderr)
            return 1
        return command(argv)

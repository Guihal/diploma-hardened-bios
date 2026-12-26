"""Проверка первого запуска установщика на одноразовом состоянии. См. docs/run.md."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from installation import PERMANENT, RECORD


def invoke(command, marker, *, failure=False, env=None):
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
    response = result.stdout + result.stderr
    if (result.returncode != 0) != failure or marker not in response:
        raise RuntimeError(f"Неожиданный результат установки ({result.returncode}): {response}")
    print(response.strip(), flush=True)


def check(args, root):
    state = root / "machine"
    command = [sys.executable, Path(__file__).with_name("product.py"), "install", args.folder,
               "--public", args.public, "--state", state]
    (root / "swtpm_setup").symlink_to(shutil.which("false"))
    env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"])
    invoke(command, "swtpm_setup", failure=True, env=env)
    if any(state.iterdir()):
        raise RuntimeError("После сбоя первой установки осталось частичное состояние")
    invoke(command, "HB-INSTALL-OK")
    permanent = state / "tpm" / PERMANENT
    before = permanent.read_bytes()
    pointer = state / RECORD
    pointer.rename(root / RECORD)
    invoke(command, RECORD, failure=True)
    if permanent.read_bytes() != before or pointer.exists():
        raise RuntimeError("Установщик заменил TPM или восстановил указатель без разрешения")
    (root / RECORD).rename(pointer)
    invoke(command, "Отказ от отката", failure=True)
    print("HB-INSTALL-ACCEPTANCE-OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--public", type=Path, required=True)
    with tempfile.TemporaryDirectory() as work:
        check(parser.parse_args(), Path(work))

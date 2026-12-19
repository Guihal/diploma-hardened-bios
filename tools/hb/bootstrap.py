#!/usr/bin/env python3
"""Подготовка закреплённого дерева EDK II и проверка инструментов сборки.

usage:
  bootstrap.py --check                 проверить дерево и инструменты -> BOOTSTRAP-OK / BOOTSTRAP-FAIL
  bootstrap.py [--from <дерево>]        развернуть дерево на закреплённом коммите
  bootstrap.py --clean                 удалить развёрнутое дерево

Дерево edk2-stable202608 не форкается: разворачивается закреплённый коммит EDK2_COMMIT.
Без сети источником может быть локальное дерево на том же коммите (--from или HB_EDK2_MIRROR).
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

import config


def _git_head(tree):
    result = subprocess.run(
        ["git", "-C", str(tree), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def _missing_tools():
    return [name for name in config.REQUIRED_TOOLS if shutil.which(name) is None]


def _report(problems):
    if problems:
        print("BOOTSTRAP-FAIL " + "; ".join(problems))
        return 1
    print(f"BOOTSTRAP-OK edk2={config.EDK2_COMMIT[:12]} tree={config.EDK2_TREE} tools={len(config.REQUIRED_TOOLS)}")
    return 0


def check():
    problems = []
    if not config.EDK2_TREE.is_dir():
        problems.append(f"нет дерева EDK II: {config.EDK2_TREE}")
    else:
        head = _git_head(config.EDK2_TREE)
        if head != config.EDK2_COMMIT:
            problems.append(f"дерево EDK II на {head or '?'} вместо {config.EDK2_COMMIT}")
    missing = _missing_tools()
    if missing:
        problems.append("нет инструментов: " + ", ".join(missing))
    return _report(problems)


def _clone_from_local(source):
    source = Path(source).resolve()
    head = _git_head(source)
    if head != config.EDK2_COMMIT:
        raise RuntimeError(f"{source} на {head or '?'}, нужен {config.EDK2_COMMIT}")
    config.BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    # reflink-копия на btrfs дешева; Build/ источника содержит чужие артефакты и не переносится.
    subprocess.run(["cp", "-a", "--reflink=auto", f"{source}/.", str(config.EDK2_TREE)], check=True)
    shutil.rmtree(config.EDK2_TREE / "Build", ignore_errors=True)


def _clone_from_remote():
    config.BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", config.EDK2_TAG, config.EDK2_URL, str(config.EDK2_TREE)],
        check=True,
    )
    subprocess.run(["git", "-C", str(config.EDK2_TREE), "submodule", "update", "--init", "--depth", "1"], check=True)


def deploy(source):
    if config.EDK2_TREE.exists():
        head = _git_head(config.EDK2_TREE)
        if head == config.EDK2_COMMIT:
            print(f"BOOTSTRAP-OK дерево уже развёрнуто: {config.EDK2_TREE}")
            return 0
        print(f"дерево на {head or '?'} не совпадает с {config.EDK2_COMMIT}: пересоздаю")
        shutil.rmtree(config.EDK2_TREE)
    try:
        if source:
            _clone_from_local(source)
        else:
            _clone_from_remote()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(f"BOOTSTRAP-FAIL развёртывание не удалось: {error}")
        return 1
    return check()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="только проверить дерево и инструменты")
    parser.add_argument("--from", dest="source", metavar="TREE",
                        help="локальное дерево EDK II на закреплённом коммите",
                        default=os.environ.get("HB_EDK2_MIRROR"))
    parser.add_argument("--clean", action="store_true", help="удалить развёрнутое дерево")
    args = parser.parse_args(argv)
    if args.clean:
        shutil.rmtree(config.EDK2_TREE, ignore_errors=True)
        print(f"BOOTSTRAP-OK дерево удалено: {config.EDK2_TREE}")
        return 0
    if args.check:
        return check()
    return deploy(args.source)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

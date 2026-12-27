#!/usr/bin/env python3
"""Подписание, проверка, установка и запуск защищённой БСВВ."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

import bundle
import installation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("sign", "verify", "install", "run"):
        cmd = commands.add_parser(name)
        if name != "run":
            cmd.add_argument("folder", type=Path, help="каталог подписанного выпуска")
        if name == "sign":
            cmd.add_argument("--private", required=True, type=Path)
            cmd.add_argument("--version", required=True, type=int)
            cmd.add_argument("--updated-vars", type=Path, help="копия действующего VARS с обновлённой политикой")
        else:
            cmd.add_argument("--public", required=True, type=Path, help="доверенный открытый ключ хоста")
        if name in ("install", "run"):
            cmd.add_argument("--state", required=True, type=Path, help="приватный каталог хоста вне снимков ВМ")
        if name == "install":
            cmd.add_argument("--timeout", type=int, default=600, help="ожидание события пробной загрузки, с")
        if name == "run":
            cmd.add_argument("--check-only", action="store_true", help="проверить установленный выпуск без запуска ВМ")
            cmd.add_argument("--display", choices=("gtk", "sdl", "none"), default="gtk")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "sign":
        bundle.sign(args.folder, args.private, args.version, args.updated_vars)
        print(f"HB-SIGN-OK version={args.version} dir={args.folder}")
    elif args.action == "verify":
        version, digest, _ = bundle.verify(args.folder, args.public)
        print(f"HB-VERIFY-OK version={version} digest={digest}")
    else:
        args.state = args.state.absolute()
        if "," in str(args.state):
            raise ValueError("Путь к состоянию не должен содержать запятых в параметрах QEMU")
        if args.action == "install":
            installation.install(args)
        else:
            installation.run(args, check_only=args.check_only)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except BlockingIOError:
        sys.exit("HB-PRODUCT-FAIL ВМ запущена или выполняется установка")
    except (ValueError, KeyError, TypeError, OSError, EOFError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"HB-PRODUCT-FAIL {error}")

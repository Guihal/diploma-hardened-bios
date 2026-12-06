#!/usr/bin/env python3
"""Сверка реестра ссылок EDK II с деревом и с документами.

usage: check_anchors.py <edk2-tree> <anchors.json> <file.md...>
HEAD дерева равен коммиту реестра; путь, строка и опознавательное выражение каждой записи совпадают
с деревом; каждая ссылка `path:line` из документов есть в реестре; неиспользуемых записей нет.
`N/N OK`, exit 0; иначе перечень расхождений, exit 1.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

REFERENCE = re.compile(r"(?P<path>[A-Za-z0-9_./-]+\.(?:h|c|inf|dsc|dec|fdf|py|md)):(?P<line>\d+)")


def tree_head(tree):
    result = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"не могу прочитать HEAD дерева {tree}: {result.stderr.strip()}")
    return result.stdout.strip()


def document_references(paths):
    found = {}
    for path in paths:
        text = Path(path).read_text(encoding="utf8")
        for match in REFERENCE.finditer(text):
            found[(match.group("path"), int(match.group("line")))] = path
    return found


def main(argv):
    if len(argv) < 4:
        sys.exit(__doc__)
    tree, registry_path = Path(argv[1]), Path(argv[2])
    documents = argv[3:]
    registry = json.loads(registry_path.read_text(encoding="utf8"))
    anchors = registry["anchors"]
    problems = []
    head = tree_head(tree)
    if head != registry["commit"]:
        problems.append(f"HEAD дерева {head} не равен коммиту реестра {registry['commit']}")
    checked = 0
    for item in anchors:
        source = tree / item["path"]
        if not source.exists():
            problems.append(f"{item['id']}: нет файла {item['path']}")
            continue
        lines = source.read_text(encoding="utf8", errors="replace").splitlines()
        line = item["line"]
        if line < 1 or line > len(lines):
            problems.append(f"{item['id']}: строка {line} вне диапазона 1..{len(lines)} в {item['path']}")
            continue
        if not re.search(item["match"], lines[line - 1]):
            problems.append(f"{item['id']}: строка {line} в {item['path']} не совпадает с опознавательным выражением")
            continue
        checked += 1
    known = {(item["path"], item["line"]) for item in anchors}
    used = document_references(documents)
    for reference, document in sorted(used.items()):
        if reference not in known:
            problems.append(f"{document}: ссылка {reference[0]}:{reference[1]} отсутствует в реестре")
    for reference in sorted(known - set(used)):
        problems.append(f"неиспользуемая запись реестра: {reference[0]}:{reference[1]}")
    print(f"{checked}/{len(anchors)} OK")
    for problem in problems:
        print("  ", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

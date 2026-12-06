#!/usr/bin/env python3
"""Проверка полноты выгрузки docx: каждый текстовый фрагмент и каждая формула тела документа
присутствуют в Markdown-выгрузке и идут в том же порядке. Обход document.xml не зависит от extract.py.

usage: check_coverage.py <docx> <text.md>
Код возврата 0 — потерь нет, 1 — потери перечислены на stdout.
"""

import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
M = "{http://schemas.openxmlformats.org/officeDocument/2006/math}"
MATH = re.compile(r"\${1,2}(.+?)\${1,2}", re.DOTALL)
LATEX_COMMAND = re.compile(r"\\[a-zA-Z]+")


def squash(text):
    return re.sub(r"\s+", "", text)


def math_key(element):
    return squash("".join(text.text or "" for text in element.iter(M + "t")))


def md_math_key(markup):
    return squash(LATEX_COMMAND.sub("", markup))


def is_subsequence(needle, haystack):
    """Выгрузка добавляет разделители (скобки, запятые), которых в свойствах OMML нет, поэтому порядок
    символов OMML должен сохраниться как подпоследовательность, а не как равная строка."""
    position = 0
    for char in needle:
        position = haystack.find(char, position)
        if position < 0:
            return False
        position += 1
    return True


def segments(paragraph):
    """Упорядоченные ('text', слитый w:t) и ('math', слитый m:t) фрагменты одного абзаца."""
    out = []

    def walk(node, buffer):
        for child in node:
            if child.tag == W + "t":
                buffer.append(child.text or "")
            elif child.tag in (M + "oMath", M + "oMathPara"):
                out.append(("text", "".join(buffer)))
                buffer.clear()
                maths = [child] if child.tag == M + "oMath" else child.findall(M + "oMath")
                out.extend(("math", math_key(item)) for item in maths)
            elif child.tag == W + "instrText" or child.tag in (W + "pPr", W + "rPr"):
                continue
            else:
                walk(child, buffer)

    buffer = []
    walk(paragraph, buffer)
    out.append(("text", "".join(buffer)))
    return [(kind, squash(body)) for kind, body in out if squash(body)]


def check(paragraph, md, position, label, losses):
    for kind, body in segments(paragraph):
        if kind == "text":
            found = md.find(body, position)
            if found < 0:
                losses.append(f"{label}: text '{body[:60]}'")
                continue
            position = found + len(body)
        else:
            match = MATH.search(md, position)
            if match is None:
                losses.append(f"{label}: math '{body[:40]}' (no math in md)")
                continue
            got = md_math_key(match.group(1))
            if not is_subsequence(body, got):
                losses.append(f"{label}: math '{body[:40]}' not kept in order in md '{got[:50]}'")
            position = match.end()
    return position


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    docx, md_path = argv[1], argv[2]
    md = squash(Path(md_path).read_text(encoding="utf8"))
    body = ET.fromstring(zipfile.ZipFile(docx).read("word/document.xml")).find(W + "body")
    losses = []

    def visit(parent, in_table, position, count):
        """Обходит parent, ведя общую позицию поиска в md и счётчик абзацев по всему документу."""
        for child in parent:
            if child.tag == W + "p":
                count += 1
                label = f"table-p{count}" if in_table else f"p{count}"
                position = check(child, md, position, label, losses)
            elif child.tag == W + "tbl":
                for row in child.findall(W + "tr"):
                    for cell in row.findall(W + "tc"):
                        position, count = visit(cell, True, position, count)
            elif child.tag in (W + "sdt", W + "sdtContent"):
                position, count = visit(child, in_table, position, count)
        return position, count

    _, count = visit(body, False, 0, 0)
    print(f"paragraphs checked: {count}, losses: {len(losses)}")
    for line in losses:
        print("  ", line)
    sys.exit(1 if losses else 0)


if __name__ == "__main__":
    main(sys.argv)

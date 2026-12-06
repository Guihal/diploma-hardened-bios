#!/usr/bin/env python3
"""Двусторонняя трассировка требований: текст диплома <-> requirements.md <-> architecture.md.

usage:
    check_trace.py --list <text.md>
    check_trace.py <text.md> <requirements.md> <architecture.md>

Единица — предложение абзаца (pN.k) или ячейка таблицы (tK.rR.cC) выгрузки text.md. Проверяется:
  * каждая единица упомянута в requirements.md ровно один раз — в таблице требований или в «Не требованиях»;
  * цитата строки требований побайтно равна тексту единицы с этим ID;
  * строка требований ссылается на существующий якорь architecture.md (<a id="…"></a>) и именованные
    проверки (**T-…**), классы взяты из допустимых.
Ячейка ID принимает перечисление через запятую и диапазоны: p12, p12.3, p12.3-p15 (от p12.3 до конца p15),
t1.r2 (строка), t1 (таблица). Строка требований содержит ровно одну единицу.
Код возврата 0 — problems 0, 1 — проблемы перечислены на stdout.
"""

import re
import sys
from itertools import pairwise
from pathlib import Path

REQUIREMENT_CLASSES = frozenset(("прошивка", "инструментарий", "ОС", "зависимость", "работа"))
NON_REQUIREMENT_CLASSES = frozenset(("структура", "контекст", "описание", "угроза", "сравнение", "обоснование"))
NON_REQUIREMENTS_TITLE = "не требования"
REQUIREMENT_COLUMNS = ("ID", "Формулировка диплома (дословно)", "Класс", "Проверка")
NON_REQUIREMENT_COLUMNS = ("ID", "Класс", "Причина")
TEST_ID = re.compile(r"^T-[A-Z]+-\d+$")

PARAGRAPH_ANCHOR = re.compile(r"<!-- p(\d+) -->")
TABLE_TITLE = re.compile(r"<!-- table (\d+) after p\d+: \d+ rows x \d+ cols -->")
ROW_ANCHOR = re.compile(r"^\| <!-- t(\d+)\.r(\d+) --> ")
CELL_ANCHOR = re.compile(r"^<!-- t\d+\.r\d+ --> ")
LINE_MARKUP = re.compile(r"^(?:#{1,6}|-)\s+")
IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
CLOSING = "»" + '"' + "”" + "'" + ")]"
OPENING = "«" + '"' + "“" + "'" + "(["
SENTENCE_END = re.compile(f"[.!?…][{re.escape(CLOSING)}]*\\s+(?=[{re.escape(OPENING)}A-ZА-ЯЁ0-9])")
WORD_BEFORE_END = re.compile(r"([^\s(]+)[.!?…][" + re.escape(CLOSING) + r"]*$")
MATH_SPAN = re.compile(r"\$[^$]+\$")
ABBREVIATIONS = frozenset((
    "рис", "табл", "напр", "см", "им", "гл", "ред", "изд", "сост", "пер", "обл", "ул", "пр", "руб", "коп", "млн",
    "млрд", "тыс", "мин", "сек", "экз", "разд", "прил", "конф",
))
ID_PATTERN = {
    "p": re.compile(r"^p(\d+)(?:\.(\d+))?$"),
    "t": re.compile(r"^t(\d+)(?:\.r(\d+)(?:\.c(\d+))?)?$"),
}
ARCHITECTURE_LINE = re.compile(r"^Архитектура:\s*architecture\.md#([\w.-]+)\s*$")
ANCHOR = re.compile(r'<a id="([\w.-]+)"></a>')
TEST = re.compile(r"\*\*(T-[A-Z]+-\d+)\*\*")
SECTION_TITLE = re.compile(r"^## (.+)$")
KIND_ORDER = {"p": 0, "t": 1}
UNBOUNDED = float("inf")


def unit_id(key):
    if key[0] == "p":
        return f"p{key[1]}.{key[2]}"
    return f"t{key[1]}.r{key[2]}.c{key[3]}"


def is_abbreviation(word):
    letters = "".join(char for char in word if char.isalpha())
    parts = word.split(".")
    dotted_initials = len(parts) > 1 and all(part.isalpha() and len(part) <= 2 for part in parts if part)
    return (
        dotted_initials
        or len(letters) == 1
        or (len(letters) == 2 and not word.isupper())
        or word.rstrip(".").lower() in ABBREVIATIONS
    )


def split_sentences(text):
    """Граница предложения — терминальный знак, закрывающие кавычки или скобки, пробел и следующая заглавная
    буква, цифра или открывающая кавычка. Границы нет внутри формулы $...$ и после сокращений и инициалов."""
    math_gaps = [(span.start(), span.end()) for span in MATH_SPAN.finditer(text)]
    cuts = [0]
    for end in SENTENCE_END.finditer(text):
        gap = end.end() - 1
        if any(start <= gap < stop for start, stop in math_gaps):
            continue
        if end.start() <= 2 and text[: end.start()].strip().isdigit():
            continue
        word = WORD_BEFORE_END.search(text[: end.start() + 1])
        if word and is_abbreviation(word.group(1)):
            continue
        cuts.append(end.end())
    cuts.append(len(text))
    return [part.strip() for part in (text[start:stop] for start, stop in pairwise(cuts)) if part.strip()]


def paragraph_text(lines):
    text = " ".join(LINE_MARKUP.sub("", line.strip()) for line in lines)
    return re.sub(r"\s+", " ", IMAGE.sub("", text)).strip()


def table_cells(line):
    """Ячейки строки Markdown-таблицы; экранирование \\| раскрыто."""
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line.strip()[1:-1])]


def parse_text(md):
    """Все единицы выгрузки в порядке документа; ключ: ('p', N, k) или ('t', K, R, C)."""
    units = {}
    lines = md.split("\n")
    index = 0
    while index < len(lines):
        paragraph = PARAGRAPH_ANCHOR.fullmatch(lines[index])
        table = TABLE_TITLE.fullmatch(lines[index])
        if paragraph:
            index += 1
            body = []
            while index < len(lines) and not lines[index].startswith(("<!-- ", "| <!--")):
                body.append(lines[index])
                index += 1
            for number, sentence in enumerate(split_sentences(paragraph_text(body)), start=1):
                units[("p", int(paragraph.group(1)), number)] = sentence
        elif table:
            index += 1
            while index < len(lines) and lines[index].startswith("|"):
                row = ROW_ANCHOR.match(lines[index])
                if row:
                    cells = table_cells(lines[index])
                    cells[0] = CELL_ANCHOR.sub("", cells[0])
                    for number, cell in enumerate(cells, start=1):
                        if cell:
                            units[("t", int(table.group(1)), int(row.group(2)), number)] = cell
                index += 1
        else:
            index += 1
    return units


def parse_id(token):
    """('p'|'t', [числа]); None в числе и в результате — поле или весь ID не распознан."""
    match = ID_PATTERN[token[0]].match(token) if token and token[0] in ID_PATTERN else None
    if match is None:
        return None
    return token[0], [int(number) if number else None for number in match.groups()]


def sort_key(kind, numbers, fill):
    values = [number if number is not None else fill for number in numbers]
    return (KIND_ORDER[kind], *values)


def matches(key, kind, numbers):
    if key[0] != kind or len(key[1:]) != len(numbers):
        return False
    return all(got == want for got, want in zip(key[1:], numbers) if want is not None)


def expand(token, units):
    """Единицы одного токена ID; при ошибке ключи пусты и названа причина."""
    bounds = token.split("-")
    parsed = [parse_id(item) for item in bounds]
    if len(bounds) > 2 or any(item is None for item in parsed) or any(item[0] != parsed[0][0] for item in parsed):
        return [], f"неправильный ID или диапазон '{token}'"
    if any(not [key for key in units if matches(key, item[0], item[1])] for item in parsed):
        return [], f"неизвестная единица '{token}'"
    keys = [key for key in units if matches(key, parsed[0][0], parsed[0][1])]
    if len(parsed) == 2:
        kind = parsed[0][0]
        low, high = (sort_key(kind, item[1], fill) for item, fill in zip(parsed, (0, UNBOUNDED), strict=True))
        keys = [key for key in units if key[0] == kind and low <= sort_key(kind, list(key[1:]), 0) <= high]
        if not keys:
            return [], f"пустой диапазон '{token}'"
    return keys, None


class Section:
    def __init__(self, title, number):
        self.title = title
        self.number = number
        self.architecture = []
        self.columns = None
        self.rows = []


def parse_requirements(md):
    sections = []
    section = None
    for number, line in enumerate(md.split("\n"), start=1):
        title = SECTION_TITLE.match(line)
        if title:
            section = Section(title.group(1).strip(), number)
            sections.append(section)
            continue
        if section is None:
            continue
        architecture = ARCHITECTURE_LINE.match(line)
        if architecture:
            section.architecture.append((number, architecture.group(1)))
            continue
        if line.startswith("|"):
            cells = table_cells(line)
            if all(cell and set(cell) <= set("-: ") for cell in cells):
                continue
            if section.columns is None:
                section.columns = cells
            else:
                section.rows.append((number, cells))
    return sections


def tokens(cell):
    return [token for token in re.split(r"[,;\s]+", cell.strip()) if token]


def check_trace(units, sections, anchors, tests):
    """Возвращает (число единиц-требований, проблемы)."""
    mentions = {}
    requirements = set()
    problems = []

    def note(number, message):
        problems.append(f"строка {number}: {message}")

    for section in sections:
        non_requirements = section.title.lower() == NON_REQUIREMENTS_TITLE
        columns = NON_REQUIREMENT_COLUMNS if non_requirements else REQUIREMENT_COLUMNS
        if section.columns != list(columns):
            note(section.number, f"секция '{section.title}': ожидается таблица {' | '.join(columns)}")
            continue
        if non_requirements:
            if section.architecture:
                note(section.architecture[0][0], "строка 'Архитектура:' в разделе «Не требования» не нужна")
        elif len(section.architecture) != 1:
            note(section.number, "нужна ровно одна строка 'Архитектура: architecture.md#<якорь>'")
            continue
        for number, cells in section.rows:
            if len(cells) != len(columns):
                note(number, f"в строке {len(cells)} колонок, нужно {len(columns)}")
                continue
            if non_requirements:
                if cells[1] not in NON_REQUIREMENT_CLASSES:
                    note(number, f"неизвестный класс '{cells[1]}'")
                if not cells[2]:
                    note(number, "пустая причина")
            row_tokens = tokens(cells[0])
            for token in row_tokens:
                keys, failure = expand(token, units)
                if failure:
                    note(number, failure)
                for key in keys:
                    mentions.setdefault(key, []).append(number)
            if non_requirements or not check_requirement_row(number, cells, units, section, anchors, tests, note, requirements):
                continue
    for key, numbers in sorted(mentions.items()):
        if len(numbers) > 1:
            problems.append(f"единица {unit_id(key)} упомянута {len(numbers)} раз: строки {', '.join(map(str, numbers))}")
    problems += [f"единица {unit_id(key)} не упомянута" for key in units if key not in mentions]
    return len(requirements), problems


def check_requirement_row(number, cells, units, section, anchors, tests, note, requirements):
    if len(tokens(cells[0])) != 1 or "-" in cells[0]:
        note(number, "строка требований содержит ровно одну единицу")
        return False
    parsed = parse_id(cells[0].strip())
    exact = [key for key in units if parsed and key[0] == parsed[0] and list(key[1:]) == parsed[1]]
    if len(exact) != 1:
        return False
    if units[exact[0]] != cells[1]:
        note(number, f"цитата не совпадает с текстом единицы {unit_id(exact[0])}")
    requirements.add(exact[0])
    if cells[2] not in REQUIREMENT_CLASSES:
        note(number, f"неизвестный класс '{cells[2]}'")
    for test in tokens(cells[3]):
        if not TEST_ID.match(test) or test not in tests:
            note(number, f"проверка '{test}' отсутствует в architecture.md или не названа по формату T-КАТЕГОРИЯ-N")
    anchor = section.architecture[0][1]
    if anchor not in anchors:
        note(number, f"якорь '{anchor}' отсутствует в architecture.md")
    return True


def main(argv):
    if len(argv) == 3 and argv[1] == "--list":
        for key, text in parse_text(Path(argv[2]).read_text(encoding="utf8")).items():
            print(f"{unit_id(key)}\t{text}")
        return 0
    if len(argv) != 4:
        sys.exit(__doc__)
    units = parse_text(Path(argv[1]).read_text(encoding="utf8"))
    sections = parse_requirements(Path(argv[2]).read_text(encoding="utf8"))
    architecture = Path(argv[3]).read_text(encoding="utf8")
    requirements, problems = check_trace(units, sections, set(ANCHOR.findall(architecture)), set(TEST.findall(architecture)))
    print(
        f"units {len(units)}, requirements {requirements}, "
        f"non-requirements {len(units) - requirements if not problems else 0}, problems {len(problems)}"
    )
    for problem in problems:
        print("  ", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

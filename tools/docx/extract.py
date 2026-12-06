#!/usr/bin/env python3
"""Выгрузка docx в Markdown: полный текст документа с якорями и рисунками.

usage: extract.py <docx> <out-dir>

Создаёт <out-dir>/<имя docx без расширения>/text.md и, если в документе есть рисунки, каталог media/ рядом.
Якоря:
    <!-- pN -->     перед каждым непустым абзацем тела; N — порядковый номер абзаца в document.xml;
    <!-- tK.rR -->  в начале строки R таблицы K.
Формулы OMML выгружаются как LaTeX внутри $...$. Колонтитулы, рамка по ГОСТ, номера страниц и шрифтовое
оформление не выгружаются. Результат зависит только от содержимого docx: повторный запуск даёт тот же файл.
Только стандартная библиотека Python.
"""

import hashlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

NS = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "m": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "pr": "http://schemas.openxmlformats.org/package/2006/relationships",
}

STRUCTURAL_TITLES = frozenset(
    ("содержание", "введение", "заключение", "перечень использованных информационных ресурсов")
)
TOC_STYLES = ("toc 1", "toc 2")
OMML_PROPERTY_TAGS = (
    "rPr", "ctrlPr", "fPr", "dPr", "naryPr", "accPr", "radPr", "funcPr", "mPr", "sPrePr", "sSubPr",
    "sSupPr", "sSubSupPr", "barPr", "limLowPr", "limUppPr", "groupChrPr", "oMathParaPr",
)
OMML_MERGE_MARKS = ("\u2062", "\u2061", "\u2063", "\u200b")


def w(tag):
    return f"{{{NS['w']}}}{tag}"


def m(tag):
    return f"{{{NS['m']}}}{tag}"


def attr(element, ns, name):
    return None if element is None else element.get(f"{{{NS[ns]}}}{name}")


def math_text(element):
    text = element.text or ""
    for mark in OMML_MERGE_MARKS:
        text = text.replace(mark, "")
    return text.replace("\u00a0", " ").strip()


def math_part(element, name):
    child = element.find("m:" + name, NS)
    return omml(child) if child is not None else ""


def math_scripts(element, names):
    """{основание}_{нижний}^{верхний}: набираются только названные части (sub, sup, e)."""
    body, low, high = (math_part(element, name) for name in ("e", "sub", "sup"))
    braces = "{" + body + "}"
    return braces + ("_{" + low + "}" if "sub" in names else "") + ("^{" + high + "}" if "sup" in names else "")


def math_radical(element):
    degree = math_part(element, "deg")
    radicand = math_part(element, "e")
    return "\\sqrt[" + degree + "]{" + radicand + "}" if degree.strip() else "\\sqrt{" + radicand + "}"


def math_delimiter(element):
    props = element.find("m:dPr", NS)
    begin, end = "(", ")"
    if props is not None:
        begin = attr(props.find("m:begChr", NS), "m", "val") or begin
        end = attr(props.find("m:endChr", NS), "m", "val") or end
    return begin + ", ".join(omml(item) for item in element.findall("m:e", NS)) + end


def math_nary(element):
    props = element.find("m:naryPr", NS)
    symbol = "\u222b"
    if props is not None and props.find("m:chr", NS) is not None:
        symbol = attr(props.find("m:chr", NS), "m", "val")
    low, high = math_part(element, "sub"), math_part(element, "sup")
    limits = ("_{" + low + "}" if low else "") + ("^{" + high + "}" if high else "")
    return symbol + limits + " " + math_part(element, "e")


def math_accent(element):
    props = element.find("m:accPr", NS)
    mark = "\u0302"
    if props is not None and props.find("m:chr", NS) is not None:
        mark = attr(props.find("m:chr", NS), "m", "val")
    return math_part(element, "e") + mark


def math_matrix(element):
    rows = [" & ".join(omml(cell) for cell in row.findall("m:e", NS)) for row in element.findall("m:mr", NS)]
    return "\\begin{matrix} " + " \\\\ ".join(rows) + " \\end{matrix}"


def math_limit(element, bound):
    return math_part(element, "e") + ("_{" if bound == "limLow" else "^{") + math_part(element, "lim") + "}"


OMML_HANDLERS = {
    m("t"): math_text,
    m("f"): lambda e: "\\frac{" + math_part(e, "num") + "}{" + math_part(e, "den") + "}",
    m("sSub"): lambda e: math_scripts(e, ("sub",)),
    m("sSup"): lambda e: math_scripts(e, ("sup",)),
    m("sSubSup"): lambda e: math_scripts(e, ("sub", "sup")),
    m("sPre"): lambda e: "{}" + math_scripts(e, ("sub", "sup")),
    m("rad"): math_radical,
    m("d"): math_delimiter,
    m("nary"): math_nary,
    m("func"): lambda e: math_part(e, "fName") + " " + math_part(e, "e"),
    m("acc"): math_accent,
    m("bar"): lambda e: "\\overline{" + math_part(e, "e") + "}",
    m("limLow"): lambda e: math_limit(e, "limLow"),
    m("limUpp"): lambda e: math_limit(e, "limUpp"),
    m("groupChr"): lambda e: math_part(e, "e"),
    m("m"): math_matrix,
    m("eqArr"): lambda e: "\\begin{array}{l} " + " \\\\ ".join(omml(item) for item in e.findall("m:e", NS)) + " \\end{array}",
}


def omml(element):
    """OMML -> LaTeX-подобная запись; тег без обработчика раскрывается конкатенацией содержимого."""
    if element.tag in {m(name) for name in OMML_PROPERTY_TAGS}:
        return ""
    handler = OMML_HANDLERS.get(element.tag)
    if handler is not None:
        return handler(element)
    if element.tag == m("r"):
        return "".join(omml(child) for child in element if child.tag == m("t"))
    return "".join(omml(child) for child in element)


class Numbering:
    """Метки списков w:numPr в том виде, в каком их выводит Word: счётчики идут по документу."""

    ROMAN = (
        (1000, "m"), (900, "cm"), (500, "d"), (400, "cd"), (100, "c"), (90, "xc"),
        (50, "l"), (40, "xl"), (10, "x"), (9, "ix"), (5, "v"), (4, "iv"), (1, "i"),
    )

    def __init__(self, root):
        self.abstract = {}
        self.nums = {}
        self.counters = {}
        for abstract in root.findall("w:abstractNum", NS):
            levels = {}
            for level in abstract.findall("w:lvl", NS):
                levels[int(level.get(w("ilvl")))] = {
                    "start": int(attr(level.find("w:start", NS), "w", "val") or 1),
                    "fmt": attr(level.find("w:numFmt", NS), "w", "val"),
                    "text": attr(level.find("w:lvlText", NS), "w", "val") or "",
                }
            self.abstract[abstract.get(w("abstractNumId"))] = levels
        for num in root.findall("w:num", NS):
            overrides = {}
            for override in num.findall("w:lvlOverride", NS):
                start = override.find("w:startOverride", NS)
                if start is not None:
                    overrides[int(override.get(w("ilvl")))] = int(attr(start, "w", "val"))
            self.nums[num.get(w("numId"))] = (attr(num.find("w:abstractNumId", NS), "w", "val"), overrides)

    @staticmethod
    def roman(number, upper):
        out = ""
        for value, symbol in Numbering.ROMAN:
            while number >= value:
                out += symbol.upper() if upper else symbol
                number -= value
        return out

    @staticmethod
    def format(kind, number):
        if kind in ("lowerLetter", "upperLetter"):
            letters = "a" if kind == "lowerLetter" else "A"
            return chr(ord(letters) + (number - 1) % 26) * (1 + (number - 1) // 26)
        if kind in ("lowerRoman", "upperRoman"):
            return Numbering.roman(number, kind == "upperRoman")
        return str(number)

    def label(self, num_id, level):
        """Возвращает (kind, label): kind — 'bullet', 'number' или None, если метка не разрешается."""
        if num_id in (None, "0") or num_id not in self.nums:
            return None, ""
        abstract_id, overrides = self.nums[num_id]
        rule = self.abstract.get(abstract_id, {}).get(level)
        if rule is None:
            return None, ""
        key = (num_id, level)
        if key in self.counters:
            self.counters[key] += 1
        else:
            self.counters[key] = overrides.get(level, rule["start"])
        for other in [item for item in self.counters if item[0] == num_id and item[1] > level]:
            del self.counters[other]
        text = rule["text"]
        for depth in range(9):
            token = "%" + str(depth + 1)
            if token in text:
                own = self.counters.get((num_id, depth), self.abstract[abstract_id][depth]["start"])
                text = text.replace(token, self.format(self.abstract[abstract_id][depth]["fmt"], own))
        kind = "bullet" if rule["fmt"] == "bullet" else "number"
        return kind, text


class Extractor:
    PASSTHROUGH = ("smartTag", "sdt", "sdtContent", "ins", "fldSimple")
    BLOCKS = ("p", "tbl")

    def __init__(self, docx, media_dir):
        self.zip = zipfile.ZipFile(docx)
        self.doc = ET.fromstring(self.zip.read("word/document.xml"))
        self.styles = self._styles()
        self.numbering = Numbering(ET.fromstring(self.zip.read("word/numbering.xml")))
        self.rels = self._relationships()
        self.media_dir = media_dir
        self.paragraph_no = 0
        self.table_no = 0
        self.media = []
        self.blocks = []

    def _styles(self):
        names = {}
        for style in ET.fromstring(self.zip.read("word/styles.xml")).findall("w:style", NS):
            names[style.get(w("styleId"))] = attr(style.find("w:name", NS), "w", "val") or style.get(w("styleId"))
        return names

    def _relationships(self):
        rels = ET.fromstring(self.zip.read("word/_rels/document.xml.rels"))
        return {rel.get("Id"): rel.get("Target") for rel in rels.findall("pr:Relationship", NS)}

    def style_of(self, paragraph):
        props = paragraph.find("w:pPr", NS)
        if props is None:
            return "Normal", None, None
        style = props.find("w:pStyle", NS)
        name = self.styles.get(attr(style, "w", "val"), "Normal") if style is not None else "Normal"
        numbering = props.find("w:numPr", NS)
        if numbering is None:
            return name, None, None
        ilvl = numbering.find("w:ilvl", NS)
        num_id = numbering.find("w:numId", NS)
        return name, attr(num_id, "w", "val"), int(attr(ilvl, "w", "val") or 0)

    def image(self, relationship_id, alt):
        target = self.rels[relationship_id]
        self.media_dir.mkdir(parents=True, exist_ok=True)
        dest = self.media_dir / Path(target).name
        dest.write_bytes(self.zip.read("word/" + target))
        self.media.append(dest.name)
        text = alt.replace("[", "(").replace("]", ")").replace("\n", " ")
        return f"![{text}](media/{dest.name})"

    def run_text(self, run, image_alt):
        out = []
        for item in run:
            tag = item.tag
            if tag == w("t"):
                out.append(item.text or "")
            elif tag == w("tab"):
                out.append("\t")
            elif tag in (w("br"), w("cr")):
                out.append("\n")
            elif tag == w("noBreakHyphen"):
                out.append("\u2011")
            elif tag == w("softHyphen"):
                out.append("\u00ad")
            elif tag == w("sym"):
                out.append(f"{{#{attr(item, 'w', 'font')}:{attr(item, 'w', 'char')}}}")
            elif tag == w("drawing"):
                blip = item.find(".//a:blip", NS)
                if blip is not None:
                    out.append(self.image(attr(blip, "r", "embed"), image_alt))
            # w:instrText (код поля TOC/PAGEREF) не выводится: остаётся только результат поля.
        return "".join(out)

    def hyperlink(self, node):
        text = self.inline(node).strip()
        target = self.rels.get(attr(node, "r", "id"))
        if target and target.startswith("http") and text and target not in text:
            return f"[{text}]({target})"
        return text

    def inline(self, container, image_alt=""):
        out = []
        for node in container:
            tag = node.tag
            if tag == w("r"):
                out.append(self.run_text(node, image_alt))
            elif tag == m("oMath"):
                out.append(f"${omml(node).strip()}$")
            elif tag == m("oMathPara"):
                out.append("  ".join(f"${omml(item).strip()}$" for item in node.findall("m:oMath", NS)))
            elif tag == w("hyperlink"):
                out.append(self.hyperlink(node))
            elif tag in [w(name) for name in self.PASSTHROUGH]:
                out.append(self.inline(node, image_alt))
            elif tag in (w("footnoteReference"), w("endnoteReference")):
                kind = "fn" if tag == w("footnoteReference") else "en"
                out.append(f"[^{kind}{node.get(w('id'))}]")
        return "".join(out)

    @staticmethod
    def raw_text(paragraph):
        return "".join(text.text or "" for text in paragraph.iter(w("t")))

    @classmethod
    def following_caption(cls, blocks, position, paragraph):
        """Подпись берётся из абзаца сразу после абзаца с одним только рисунком: по ГОСТ она под рисунком."""
        if not list(paragraph.iter(w("drawing"))) or cls.raw_text(paragraph).strip():
            return ""
        for nxt in blocks[position + 1:position + 3]:
            if nxt.tag != w("p"):
                break
            text = cls.raw_text(nxt).strip()
            if text.startswith(("Рисунок", "Рис.")):
                return text
        return ""

    def heading_level(self, paragraph, style, text):
        outline = attr(paragraph.find("w:pPr/w:outlineLvl", NS), "w", "val")
        if outline is not None:
            return int(outline) + 1
        lowered = style.lower()
        if lowered.startswith(("heading ", "заголовок")):
            digits = re.sub(r"\D", "", lowered.split(" ", 1)[1] if " " in lowered else "")
            return int(digits) if digits else 1
        if "центральный заголовок" in lowered or text.lower() in STRUCTURAL_TITLES:
            return 1
        numbered = re.match(r"^(\d+(?:\.\d+)+)\s+\S", text)
        if numbered and style not in TOC_STYLES and len(text) <= 200 and not text.endswith("."):
            return numbered.group(1).count(".") + 1
        return 0

    def list_prefix(self, style, kind, label, ilvl):
        if style in TOC_STYLES:
            return "  " * TOC_STYLES.index(style) + "- "
        indent = "  " * (ilvl or 0) if kind else ""
        if kind == "bullet":
            return indent + "- "
        if kind == "number":
            return indent + (label if label[-1:] in ")." else label + ".") + " "
        return indent

    def body_paragraph(self, paragraph, caption_hint):
        """Метка списка разрешается до проверки пустоты: счётчики списков идут по документу."""
        self.paragraph_no += 1
        style, num_id, ilvl = self.style_of(paragraph)
        kind, label = self.numbering.label(num_id, ilvl or 0)
        text = self.inline(paragraph, caption_hint).strip()
        if not text:
            return None
        anchor = f"<!-- p{self.paragraph_no} -->\n"
        if paragraph.find("m:oMathPara", NS) is not None:
            formula = "  ".join(omml(item).strip() for item in paragraph.findall("m:oMathPara/m:oMath", NS))
            return anchor + f"$$ {formula} $$"
        level = self.heading_level(paragraph, style, text)
        prefix = "#" * level + " " if level else self.list_prefix(style, kind, label, ilvl)
        lines = text.split("\n")
        return anchor + "\n".join([prefix + lines[0]] + ["  " + line for line in lines[1:]])

    def table_row(self, row):
        cells = []
        for cell in row.findall("w:tc", NS):
            texts = [self.inline(paragraph).strip() for paragraph in cell.findall("w:p", NS)]
            cells.append("<br>".join(text for text in texts if text).replace("|", "\\|"))
        return cells

    def table_line(self, number, cells):
        first = f"<!-- t{self.table_no}.r{number} --> {cells[0]}"
        return "| " + " | ".join([first] + cells[1:]) + " |"

    def table(self, tbl):
        self.table_no += 1
        rows = [self.table_row(row) for row in tbl.findall("w:tr", NS)]
        width = max(len(row) for row in rows)
        rows = [row + [""] * (width - len(row)) for row in rows]
        head = f"<!-- table {self.table_no} after p{self.paragraph_no}: {len(rows)} rows x {width} cols -->"
        lines = [head, self.table_line(1, rows[0]), "| " + " | ".join(["---"] * width) + " |"]
        lines += [self.table_line(number, row) for number, row in enumerate(rows[1:], start=2)]
        return "\n".join(lines)

    def run(self):
        blocks = self.flatten(self.doc.find("w:body", NS))
        for position, block in enumerate(blocks):
            if block.tag == w("p"):
                markdown = self.body_paragraph(block, self.following_caption(blocks, position, block))
            else:
                markdown = self.table(block)
            if markdown:
                self.blocks.append(markdown)
    @classmethod
    def flatten(cls, parent):
        """Абзацы и таблицы в порядке документа; содержимое w:sdt (блоки оглавления) встраивается на его место."""
        blocks = []
        for child in parent:
            if child.tag in [w(name) for name in cls.BLOCKS]:
                blocks.append(child)
            elif child.tag in (w("sdt"), w("sdtContent")):
                blocks += cls.flatten(child)
        return blocks


def file_header(docx_name, sha256):
    return [
        "<!-- Автоматическая выгрузка текста из docx; руками не править (tools/docx/extract.py).",
        f"Источник: {docx_name}",
        f"SHA-256 docx: {sha256}",
        "Якоря: <!-- pN --> — абзац N тела документа, <!-- tK.rR --> — строка R таблицы K;",
        "адрес предложения: pN.k (k-е предложение абзаца), ячейки таблицы: tK.rR.cC.",
        "Не входит: колонтитулы и рамка по ГОСТ, номера страниц, шрифтовое оформление. -->",
        "",
    ]


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    docx, out_dir = Path(argv[1]), Path(argv[2])
    try:
        extractor = Extractor(docx, out_dir / docx.stem / "media")
        extractor.run()
    except (OSError, zipfile.BadZipFile, ET.ParseError, KeyError) as failure:
        sys.exit(f"extract.py: {docx}: {failure}")
    target = out_dir / docx.stem
    target.mkdir(parents=True, exist_ok=True)
    header = file_header(docx.name, hashlib.sha256(docx.read_bytes()).hexdigest())
    (target / "text.md").write_text("\n".join(header + extractor.blocks) + "\n", encoding="utf8")
    media = " ".join(extractor.media)
    print(f"paragraphs: {extractor.paragraph_no}, tables: {extractor.table_no}, media: {media} -> {target / 'text.md'}")


if __name__ == "__main__":
    main(sys.argv)

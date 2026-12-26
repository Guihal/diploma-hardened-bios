"""Транспорт QMP, проверка option ROM и работа с консолью ВМ."""
import json
import re
import socket
import time


VGA_ARGS = ("-vga", "none", "-device", "VGA,romfile=")
MIN_TEXT_PIXELS = 500
QCODE = {
    **{chr(c): chr(c) for c in range(ord("a"), ord("z") + 1)},
    **{str(d): str(d) for d in range(10)},
    " ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal",
    ".": "dot", ",": "comma", ";": "semicolon", "/": "slash", "'": "apostrophe",
    "[": "bracket_left", "]": "bracket_right", "\\": "backslash", "`": "grave_accent",
    "esc": "esc", "enter": "ret", "backspace": "backspace", "tab": "tab",
    "up": "up", "down": "down", "left": "left", "right": "right",
    "f1": "f1", "f2": "f2", "f3": "f3", "f4": "f4", "f5": "f5", "f6": "f6",
    "f7": "f7", "f8": "f8", "f9": "f9", "f10": "f10", "f11": "f11", "f12": "f12",
}


def check_romfiles(tree):
    roms = re.findall(r'^\s*romfile = "([^"]*)"', tree, re.MULTILINE)
    if not roms or any(roms):
        raise RuntimeError(f"не подтверждено отсутствие option ROM: {roms}")


def _qmp_message(stream):
    # RESUME и ответ cont могут прийти в одном recv. Читаем ровно один объект.
    line = stream.readline(1 << 20)
    if not line.endswith(b"\n"):
        raise RuntimeError("соединение QMP закрыто или превышен лимит сообщения")
    message = json.loads(line)
    if not isinstance(message, dict):
        raise RuntimeError("неверный тип ответа QMP")
    return message


def qmp_connect(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            try:
                sock.connect(str(path))
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.2)
                continue
            stream = sock.makefile("rwb")
            try:
                if "QMP" not in _qmp_message(stream):
                    raise RuntimeError("нет приветствия QMP")
                return stream
            except BaseException:
                stream.close()
                raise
    raise RuntimeError("QMP-сокет не появился")


def qmp_command(sock, payload, timeout=10.0):
    sock.write((json.dumps(payload) + "\n").encode())
    sock.flush()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        answer = _qmp_message(sock)
        if "return" in answer or "error" in answer:
            return answer
    raise RuntimeError(f"нет ответа QMP на {payload['execute']}")


def screendump(sock, path):
    answer = qmp_command(sock, {"execute": "screendump", "arguments": {"filename": str(path)}})
    if "error" in answer:
        raise RuntimeError(f"screendump: {answer['error']}")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.1)
    raise RuntimeError("снимок консоли не записан")


def frame_signature(path):
    """(ширина, высота, не-чёрные пиксели в верхней четверти кадра)."""
    header = path.read_bytes().split(b"\n", 3)
    width, height = (int(value) for value in header[1].split())
    body = header[3]
    lit = sum(1 for index in range(0, width * (height // 4) * 3, 3)
              if body[index] or body[index + 1] or body[index + 2])
    return width, height, lit


def wait_screen(sock, path, timeout):
    """Ждёт экран BdsDxe: его строки идут сверху, заставка TianoCore — по центру."""
    deadline = time.monotonic() + timeout
    signature = (0, 0, 0)
    while time.monotonic() < deadline:
        screendump(sock, path)
        signature = frame_signature(path)
        if signature[2] >= MIN_TEXT_PIXELS:
            return signature
        time.sleep(0.2)
    raise RuntimeError(
        f"фаза bds не достигнута за {timeout} с: кадр {signature[0]}x{signature[1]}, "
        f"{signature[2]} не-чёрных пикселей в верхней четверти (нужно {MIN_TEXT_PIXELS})")


def send_keys(sock, keys):
    qcodes = []
    for char in keys:
        name = QCODE.get(char.lower() if len(char) == 1 else char)
        if name is None:
            raise RuntimeError(f"неизвестная клавиша: {char!r}")
        qcodes.append({"type": "qcode", "data": name})
    answer = qmp_command(sock, {"execute": "send-key", "arguments": {"keys": qcodes}})
    if "error" in answer:
        raise RuntimeError(f"send-key: {answer['error']}")

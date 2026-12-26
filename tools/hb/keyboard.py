"""Живой ввод в M3 через контроллер PS/2, только на отдельном swtpm."""
import time

import auth_scenarios as auth
import diagnostic
from observations import wait_marker
from qmp import QCODE, qmp_command, screendump
from stand import Stand

# Символ верхнего регистра/знак -> qcode клавиши без Shift.
SHIFTED = {
    "_": "minus", "+": "equal", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
    "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", ":": "semicolon",
    '"': "apostrophe", "<": "comma", ">": "dot", "?": "slash",
    "{": "bracket_left", "}": "bracket_right", "|": "backslash", "~": "grave_accent",
}


def press(stand, key):
    if key in SHIFTED:
        chord = ["shift"]
        name = SHIFTED[key]
    elif key.isupper():
        chord = ["shift"]
        name = key.lower()
    else:
        chord = []
        name = QCODE.get(key, key)
    chord.append(name)
    keys = [{"type": "qcode", "data": name} for name in chord]
    reply = qmp_command(stand.sock, {"execute": "send-key", "arguments": {"keys": keys, "hold-time": 40}})
    if "return" not in reply:
        raise RuntimeError(f"QMP send-key: {reply.get('error')}")
    # PS/2 должен получить отпускание до следующего нажатия.
    time.sleep(0.09)


def boot_from_admin(stand, timeout, start):
    wait_marker(stand, r"^M3-ADMIN-MENU$", timeout, start)
    press(stand, "ret")


def submit(stand, text):
    for char in text:
        press(stand, char)
    press(stand, "ret")


def run(profile, banks, timeout, code, target):
    settings = auth._auth_config("provision", keys=f"{auth.DIAG_USER_PASSWORD}|{auth.DIAG_ADMIN_PASSWORD}")
    settings["opt/hb/keyboard"] = "1"
    with Stand(profile, pcr_banks=banks, fw_cfg=settings, code=code) as stand:
        cursor = 0

        def screen(marker, name):
            nonlocal cursor
            line, _ = wait_marker(stand, "^AUTH-(?:INPUT|KEYBOARD|PROVISION-FAIL).*", timeout, cursor)
            if line != marker:
                raise RuntimeError(f"ожидалось {marker}, получено {line}")
            cursor = len(stand.debugcon_text().splitlines())
            path = stand.work / f"{name}.ppm"
            screendump(stand.sock, path)
            print(line, path, flush=True)
            return path

        user = "AUTH-INPUT role=user"
        first = screen(user, "login")
        press(stand, "a")
        hidden = stand.work / "hidden.ppm"
        screendump(stand.sock, hidden)
        if hidden.read_bytes() != first.read_bytes():
            raise RuntimeError("экран изменился при скрытом вводе")
        press(stand, "tab")
        screen("AUTH-INPUT role=admin", "admin")
        press(stand, "tab")
        screen(user, "return")
        press(stand, "f9")
        screen("AUTH-INPUT role=reset", "reset")
        press(stand, "esc")
        screen(user, "cancel")
        press(stand, "f9")
        screen("AUTH-INPUT role=reset", "retry")
        submit(stand, "invalid")
        screen(user, "denied")
        if target == "reset":
            press(stand, "f9")
            screen("AUTH-INPUT role=reset", "confirm")
            submit(stand, diagnostic.RELEASE_SECRET)
        else:
            submit(stand, auth.DIAG_USER_PASSWORD)
        screen(f"AUTH-KEYBOARD {target}", "result")
    return check_reset(profile, banks, timeout, code) if target == "reset" else 0


def check_reset(profile, banks, timeout, code):
    for role, password in (("user", auth.DIAG_USER_PASSWORD), ("admin", auth.DIAG_ADMIN_PASSWORD)):
        settings = {"opt/hb/auth-script": "login", "opt/hb/auth-keys": password, "opt/hb/auth-role": role}
        with Stand(profile, preserve=True, pcr_banks=banks, fw_cfg=settings, code=code) as stand:
            journal, match = wait_marker(stand, r"^JOURNAL-OK seq=(\d+) .* state=Consistent$", timeout)
            result, _ = wait_marker(stand, "^AUTH-ATTEMPT .*", timeout)
            print(role, journal, result, flush=True)
            if int(match[1]) == 0 or result != "AUTH-ATTEMPT index=0 status=not-provisioned":
                raise RuntimeError("сброс не подтверждён после перезагрузки")
    return 0

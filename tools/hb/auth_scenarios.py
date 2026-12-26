"""Сценарии M3 и M4 только для диагностической сборки."""
import diagnostic
from observations import wait_marker
from stand import Stand


DIAG_USER_PASSWORD = "hb-diag-user-password"
DIAG_ADMIN_PASSWORD = "hb-diag-admin-password"


def _auth_config(script, keys=None, release_secret=None, user_password=None, admin_password=None,
                 role=None, target=None):
    config_map = {
        "opt/hb/auth-script": script,
        "opt/hb/auth-release-secret": release_secret if release_secret is not None else diagnostic.RELEASE_SECRET,
    }
    if keys is not None:
        config_map["opt/hb/auth-keys"] = keys
    if user_password is not None:
        config_map["opt/hb/auth-user-password"] = user_password
    if admin_password is not None:
        config_map["opt/hb/auth-admin-password"] = admin_password
    if role is not None:
        config_map["opt/hb/auth-role"] = role
    if target is not None:
        config_map["opt/hb/auth-target"] = target
    return config_map


def _auth_script(profile, pcr_banks, timeout, script, marker, keys=None, release_secret=None,
                 user_password=None, admin_password=None, role=None, target=None, code=None,
                 preserve=None):
    fw_cfg = _auth_config(script, keys=keys, release_secret=release_secret,
                          user_password=user_password, admin_password=admin_password,
                          role=role, target=target)
    # Административные операции требуют уже записанных ролей. Вторая ВМ
    # наследует только NV и VARS, без повторного задания паролей.
    prepared = script in ("reset", "change", "unlock", "end-session")
    if prepared and script_auth_provision(profile, pcr_banks, timeout, code=code):
        return 1
    # preserve=True: провижининг на уже сохранённом стенде (например, после
    # зачисления ключей Secure Boot модулем M11), без стирания TPM/VARS.
    keep = prepared if preserve is None else preserve
    with Stand(profile, preserve=keep, pcr_banks=pcr_banks, fw_cfg=fw_cfg, code=code) as stand:
        line, _ = wait_marker(stand, f"^(?:{marker}|AUTH-PROVISION-FAIL.*)$", timeout)
        print(line)
        failed = any(tag in line for tag in ("FAIL", "LOCKOUT", "HB-AUTH-"))
        if script == "login":
            failed |= line != f"AUTH-OK role={role or 'user'}"
        if script == "change":
            failed |= line != f"AUTH-CHANGE-OK target={target or 'user'}"
        print(f"AUTH-SCRIPT{'FAIL' if failed else 'OK'} script={script} debugcon={stand.debug_log}")
        return 1 if failed else 0


def script_auth_login(profile, pcr_banks, timeout, keys=None, release_secret=None,
                      user_password=None, admin_password=None, role=None, code=None):
    """Вход: при необходимости первичная настройка, затем попытки из --keys."""
    user = user_password if user_password is not None else DIAG_USER_PASSWORD
    admin = admin_password if admin_password is not None else DIAG_ADMIN_PASSWORD
    attempts = keys if keys is not None else (admin if role == "admin" else user)
    return _auth_script(
        profile, pcr_banks, timeout, "login",
        r"AUTH-(?:OK role=\w+|FAIL (?:code=HB-AUTH-\d+|status=\w+)|LOCKOUT code=HB-AUTH-04.*)",
        keys=attempts, release_secret=release_secret,
        user_password=user, admin_password=admin, role=role, code=code)


def script_auth_provision(profile, pcr_banks, timeout, keys=None, release_secret=None, code=None,
                          preserve=False):
    """Первичная настройка ролей по секрету выпуска.

    preserve=True работает на сохранённом стенде (TPM/VARS прошлого прогона),
    не стирая уже зачисленные ключи Secure Boot.
    """
    passwords = keys if keys is not None else f"{DIAG_USER_PASSWORD}|{DIAG_ADMIN_PASSWORD}"
    return _auth_script(profile, pcr_banks, timeout, "provision",
                        r"AUTH-PROVISION-(?:OK|FAIL.*)", keys=passwords,
                        release_secret=release_secret, code=code, preserve=preserve)


def script_auth_reset(profile, pcr_banks, timeout, release_secret=None, code=None):
    """Сброс ролей и счётчиков по секрету выпуска (F9)."""
    return _auth_script(profile, pcr_banks, timeout, "reset",
                        r"AUTH-RESET-(?:OK|FAIL.*)", release_secret=release_secret, code=code)


def script_auth_change(profile, pcr_banks, timeout, keys=None, target=None, code=None):
    """Смена пароля в сеансе администратора: --keys admin-password|new-password."""
    return _auth_script(profile, pcr_banks, timeout, "change",
                        r"AUTH-CHANGE-(?:OK.*|FAIL.*)", keys=keys, target=target, code=code)


def script_auth_unlock(profile, pcr_banks, timeout, keys=None, code=None):
    """Разблокировка пользователя администратором: --keys admin-password."""
    return _auth_script(profile, pcr_banks, timeout, "unlock",
                        r"AUTH-UNLOCK-(?:OK|FAIL.*)", keys=keys, code=code)


def script_auth_end_session(profile, pcr_banks, timeout, keys=None, code=None):
    """Завершение сеанса администратора: --keys admin-password."""
    return _auth_script(profile, pcr_banks, timeout, "end-session",
                        r"AUTH-(?:SESSION-ENDED|END-FAIL.*)", keys=keys, code=code)


def script_admin_fallback(profile, pcr_banks, timeout, code, disk=None, preserve=False):
    """После блокировки пользователя администратор входит без Tab.

    Первая загрузка доводит счётчик пользователя до блокировки. Вторая
    сохраняет TPM/VARS и вводит пароль администратора в штатное приглашение M3:
    роль обязана переключиться сама. При HB-TPM-04 (средовая гонка стенда)
    попытка повторяется, каждый исход печатается; отказ продукта не маскируется.
    """
    from pathlib import Path
    from tempfile import TemporaryDirectory
    import re
    import shutil
    import time

    import config
    import keyboard

    wrong = "|".join(["wrong-password-123456"] * 12)
    initial = _auth_config("login", keys=wrong, user_password=DIAG_USER_PASSWORD,
                           admin_password=DIAG_ADMIN_PASSWORD)
    fallback = _auth_config("login", keys=DIAG_ADMIN_PASSWORD)
    locked = r"AUTH-LOCKOUT code=HB-AUTH-04\b.*\brole=user\b"
    terminal = r"^AUTH-(?:OK role=|LOCKOUT|FAIL|PROVISION-FAIL|UNLOCK-|SCRIPT-UNKNOWN).*"
    boot_terminal = r"^(?:M3-BOOT-OK role=\w+|M3-BOOT-REFUSED.*|M3-BOOT-RETRY.*|HB-HALT.*)"

    def wait_serial(stand, pattern, limit, start):
        regex = re.compile(pattern)
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            if stand.serial_log.exists():
                lines = stand.serial_log.read_text(encoding="utf8", errors="replace").splitlines()
                for line in lines[start:]:
                    if regex.search(line):
                        return line
            if stand.qemu.poll() is not None:
                return None
            time.sleep(0.2)
        return None

    # Блокировку ставит диагностическая сборка (AuthConsole). Сам boot-вход
    # есть только в выпускной сборке: в HB_DIAG_BUILD маршрут M3 не компилируется.
    # Поэтому сохранённый стенд перезапускается выпускным кодом.
    with TemporaryDirectory() as tmp:
        snapshot = shutil.copyfile(code, Path(tmp) / "code.fd")
        with Stand(profile, preserve=preserve, pcr_banks=pcr_banks,
                   fw_cfg=initial, code=snapshot) as stand:
            line, _ = wait_marker(stand, terminal, timeout)
            print("lock", line, flush=True)
            if not re.match(locked, line):
                raise RuntimeError(f"lock: ожидалось {locked}, получено {line}")
            attempts = [item for item in stand.debugcon_text().splitlines()
                        if item.startswith("AUTH-ATTEMPT ")]
            if len(attempts) != 12 or not attempts[-1].startswith("AUTH-ATTEMPT index=11 "):
                raise RuntimeError(f"неверный порог блокировки: {len(attempts)}")

        outcomes = []
        for attempt in range(1, 4):
            try:
                with Stand(profile, preserve=True, pcr_banks=pcr_banks,
                           fw_cfg=fallback, code=config.firmware_code(profile), disk=disk) as stand:
                    prompt, _ = wait_marker(
                        stand, r"^(?:M3-BOOT-INPUT|AUTH-INPUT)(?: role=\w+)?", timeout)
                    print(f"fallback-attempt {attempt} prompt {prompt}", flush=True)
                    if "role=admin" not in prompt:
                        raise RuntimeError(
                            f"fallback: роль не переключилась автоматически, получено {prompt}")
                    keyboard.submit(stand, DIAG_ADMIN_PASSWORD)
                    line, _ = wait_marker(stand, boot_terminal, timeout)
                    print(f"fallback-attempt {attempt} result {line}", flush=True)
                    if not line.startswith("M3-BOOT-OK role=admin"):
                        raise RuntimeError(f"fallback: ожидался M3-BOOT-OK role=admin, получено {line}")
                    if disk is None:
                        print("AUTH-ADMIN-FALLBACK-PARTIAL role=admin init=not-checked(no-disk)", flush=True)
                        return 1
                    serial_start = 0
                    keyboard.boot_from_admin(stand, timeout, 0)
                    init = wait_serial(stand, r"^HB-INIT-READY rootfs=ext4 lockdown=integrity ima=enforce pcr10=", min(timeout, 180), serial_start)
                    if init is None:
                        raise RuntimeError("fallback: M3-BOOT-OK role=admin, но HB-INIT-READY не появился")
                    print(f"fallback init {init}", flush=True)
                    print("AUTH-ADMIN-FALLBACK-OK role=admin init=ready", flush=True)
                    return 0
            except RuntimeError as error:
                text = str(error)
                outcomes.append(text)
                print(f"fallback-attempt {attempt} failed: {text}", flush=True)
                if "HB-TPM-04" not in text:
                    raise
        raise RuntimeError("fallback: HB-TPM-04 во всех попытках: " + " | ".join(outcomes))


def script_lockout_reboot(profile, pcr_banks, timeout, code):
    """Блокировка на 12-й ошибке, повторный вход, разблокировка и вход после рестарта."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    import re
    import shutil

    wrong = "|".join(["wrong-password-123456"] * 12)
    initial = _auth_config("login", keys=wrong, user_password=DIAG_USER_PASSWORD,
                           admin_password=DIAG_ADMIN_PASSWORD)
    login = _auth_config("login", keys=DIAG_USER_PASSWORD)
    unlock = _auth_config("unlock", keys=DIAG_ADMIN_PASSWORD)
    # Вывод кода может нести человекочитаемый text=… между полями, поэтому
    # сверяем по шаблону, но код и роль остаются обязательными.
    locked = r"AUTH-LOCKOUT code=HB-AUTH-04\b.*\brole=user\b"
    steps = (("lock", initial, locked), ("blocked", login, locked),
             ("unlock", unlock, r"AUTH-UNLOCK-OK\b"),
             ("restored", login, r"AUTH-OK role=user\b"))
    terminal = r"^AUTH-(?:OK role=|LOCKOUT|FAIL|PROVISION-FAIL|UNLOCK-|SCRIPT-UNKNOWN).*"
    # На каждом старте используем один снимок кода, даже при параллельной пересборке.
    with TemporaryDirectory() as tmp:
        snapshot = shutil.copyfile(code, Path(tmp) / "code.fd")
        for stage, settings, expected in steps:
            with Stand(profile, preserve=stage != "lock", pcr_banks=pcr_banks,
                       fw_cfg=settings, code=snapshot) as stand:
                line, _ = wait_marker(stand, terminal, timeout)
                print(stage, line, flush=True)
                if not re.match(expected, line):
                    raise RuntimeError(f"{stage}: ожидалось {expected}, получено {line}")
                if stage == "lock":
                    attempts = [item for item in stand.debugcon_text().splitlines()
                                if item.startswith("AUTH-ATTEMPT ")]
                    if len(attempts) != 12 or not attempts[-1].startswith("AUTH-ATTEMPT index=11 "):
                        raise RuntimeError(f"неверный порог блокировки: {len(attempts)}")
    print("AUTH-LOCKOUT-REBOOT-OK")
    return 0

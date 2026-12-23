"""Диагностические сценарии хранилища, журнала и входа."""
import time

import auth_scenarios as auth
import keyboard
from observations import check_pcr, wait_marker
from qmp import qmp_command
from stand import Stand


def _m10_stand(profile, **kwargs):
    return Stand(profile, fw_cfg={"opt/hb/m10-selftest": "1"}, **kwargs)


def script_selftest(profile, pcr_banks, timeout, code):
    """M10 self-test: запись и перечитывание диагностического индекса."""
    with _m10_stand(profile, pcr_banks=pcr_banks, code=code) as stand:
        line, _ = wait_marker(stand, r"M10-SELFTEST OK index=0x[0-9a-fA-F]+ size=\d+ generation=\d+", timeout)
        print(line)
        print(f"M10-SCRIPT-OK script=m10-selftest debugcon={stand.debug_log}")
        return 0


def script_journal_append(profile, pcr_banks, timeout, code=None):
    """M7: запись события в журнал, сверка окна и измерение в PCR 6."""
    with Stand(profile, pcr_banks=pcr_banks, code=code) as stand:
        line, _ = wait_marker(stand, r"^JOURNAL-OK seq=0 head=[0-9a-fA-F]+ state=Consistent$", timeout)
        print(line)
        # Первое событие имеет номер 0. Оно должно попасть и в журнал TCG,
        # и в фактическое значение PCR 6 до завершения сценария T-JRN-4.
        if check_pcr(stand, "6", timeout):
            return 1
        if not any(row.startswith("HB-EVT pcr=6 type=0x6 sha256=")
                   for row in stand.debugcon_text().splitlines()):
            raise RuntimeError("в TCG Event Log нет EV_EVENT_TAG для PCR 6")
        print(f"JOURNAL-SCRIPT-OK script=journal-append debugcon={stand.debug_log}")
        return 0


def script_crash(profile, pcr_banks, timeout, code):
    """Два обрыва внутри Write по сторонам одной атомарной команды TPM."""
    options = dict(pcr_banks=pcr_banks, code=code)
    with _m10_stand(profile, **options) as stand:
        wait_marker(stand, r"M10-SELFTEST OK .* generation=1$", timeout)
    for position, committed in (("before", 0), ("after", 1)):
        flags = {"opt/hb/m10-selftest": "1", f"opt/hb/cut-{position}": "1"}
        with Stand(profile, preserve=True, fw_cfg=flags, **options) as stand:
            wait_marker(stand, rf"^M10-CUT committed={committed}$", timeout)
            stand.qemu.kill()
            stand.qemu.wait(timeout=10)
            log = stand.debugcon_text()
            if "M10-WRITE-BEGIN generation=2" not in log or "M10-WRITE-END" in log:
                raise RuntimeError("обрыв вне записи поколения 2")
        # Повторный запуск дошёл до записи поколения 2 только после
        # успешного чтения и побайтной сверки сохранённого поколения 1.
        if committed:
            print("M10-CRASH-OK generation=1 state=old")
    with _m10_stand(profile, preserve=True, **options) as stand:
        wait_marker(stand, r"M10-SELFTEST BEGIN .* generation=2$", timeout)
        wait_marker(stand, r"M10-SELFTEST OK .* generation=3$", timeout)
        print("M10-CRASH-OK generation=2 state=new")
    return 0


def script_lock_reboot(profile, pcr_banks, timeout, code):
    """Две загрузки: Lock() в первой, повторное открытие хранилища во второй."""
    with _m10_stand(profile, pcr_banks=pcr_banks, code=code) as stand:
        wait_marker(stand, r"M10-LOCK OK", timeout)
        qmp_command(stand.sock, {"execute": "quit"})
        time.sleep(0.5)
    with _m10_stand(profile, preserve=True, code=code) as stand:
        try:
            line, _ = wait_marker(stand, r"M10-SELFTEST OK", timeout)
        except RuntimeError as error:
            print(f"M10-REBOOT-FAIL {error}")
            return 1
        print(f"M10-REBOOT-OK {line.strip()}")
        return 0



def run(args):
    common = (args.profile, args.pcr_banks, args.timeout)
    if args.crash_during_write:
        return script_crash(*common, args.code)
    if args.script == "journal-append":
        return script_journal_append(*common, args.code)
    if args.script == "m10-selftest":
        return script_selftest(*common, args.code)
    if args.script == "m10-lock-reboot":
        return script_lock_reboot(*common, args.code)
    if args.script in ("auth-keyboard", "auth-keyboard-reset"):
        return keyboard.run(*common, args.code, "reset" if args.script.endswith("-reset") else "user")
    if args.script == "auth-lockout-reboot":
        return auth.script_lockout_reboot(*common, args.code)
    if args.script == "auth-admin-fallback":
        return auth.script_admin_fallback(*common, args.code, args.disk, args.preserve)
    if args.script == "auth-login":
        return auth.script_auth_login(*common, args.keys, args.release_secret, args.user_password,
                                      args.admin_password, args.role, args.code)
    if args.script == "auth-provision":
        return auth.script_auth_provision(*common, args.keys, args.release_secret, args.code,
                                          args.preserve)
    if args.script == "auth-reset":
        return auth.script_auth_reset(*common, args.release_secret, args.code)
    if args.script == "auth-change":
        return auth.script_auth_change(*common, args.keys, args.target, args.code)
    if args.script == "auth-unlock":
        return auth.script_auth_unlock(*common, args.keys, args.code)
    if args.script == "auth-end-session":
        return auth.script_auth_end_session(*common, args.keys, args.code)
    raise ValueError(f"неизвестный сценарий {args.script}")

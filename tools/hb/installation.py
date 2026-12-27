"""Доверенное состояние хоста и испытания обновления. См. docs/architecture.md#toolkit."""

from contextlib import contextmanager
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import tempfile
import warnings

import bundle
from bundle import require
import config
from stand import Stand, prepare_tpm, require_idle_tpm

RECORD = "accepted.json"
PERMANENT = "tpm2-00.permall"


def revocations(encoded):
    """EFI_SIGNATURE_LIST из MdePkg/Include/Guid/ImageAuthentication.h."""
    data = bytes.fromhex(encoded)
    entries = set()
    offset = 0
    while offset < len(data):
        require(len(data) - offset >= 28, "dbx: усечённый список")
        guid, length, header, size = struct.unpack_from("<16sIII", data, offset)
        first = offset + 28 + header
        end = offset + length
        require(first < end <= len(data) and size > 16 and (end - first) % size == 0,
                "dbx: неверная длина записи")
        for pos in range(first, end, size):
            # Идентификатор владельца не меняет содержание отзыва.
            entries.add((guid, data[offset + 28:first], data[pos + 16:pos + size]))
        offset = end
    require(entries, "dbx: пустой набор отзывов")
    return entries


def active_variables(path):
    """Выделить действующие записи OVMF для побайтного сравнения до и после обновления."""
    bundle.check_file(path)
    data = path.read_bytes()
    base = int.from_bytes(data[48:50], "little")
    limit = base + int.from_bytes(data[base + 16:base + 20], "little")
    pos = base + 28
    require(64 <= base < pos <= limit <= len(data), "Неверные границы OVMF_VARS")
    result = {}
    while pos < limit and data[pos] != 255:
        require(pos + 60 <= limit and data[pos:pos + 2] == b"\xaa\x55", "Повреждён заголовок OVMF_VARS")
        names, size, guid = struct.unpack_from("<II16s", data, pos + 36)
        end = pos + 60 + names + size
        require(names >= 2 and not names % 2 and end <= limit, "Повреждена запись OVMF_VARS")
        if data[pos + 2] == 0x3f:
            name = data[pos + 60:end - size].decode("utf-16le")
            require(name.endswith("\0") and "\0" not in name[:-1], "Неверное имя OVMF_VARS")
            key = (guid, name[:-1])
            require(key not in result, "Дубликат в OVMF_VARS")
            result[key] = data[pos:end]
        pos = (end + 3) & ~3
    require(pos <= limit and all(b == 255 for b in data[pos:limit]), "Повреждён хвост OVMF_VARS")
    return result


def check_transition(current, updated):
    before, after = active_variables(current), active_variables(updated)
    policy = {"PK", "KEK", "db", "dbt", "dbx"}
    require(not any(name == "HbJournalCopy" for _, name in after), "Обнаружена устаревшая копия журнала")
    for key in before.keys() | after.keys():
        if key[1] not in policy | {"HbJournalCopy"}:
            require(before.get(key) == after.get(key), f"Изменена посторонняя переменная {key[1]}")


def journal(tool, path):
    # hb-journal проверяет целостность кольца и цепочку до печати отчёта.
    report = bundle.command(tool, "--varstore", path).decode().splitlines()
    events = {int(line.split()[0]): line for line in report if re.match(r"^\d+ ", line)}
    epochs = [line.split()[1].rstrip(".") for line in report if line.startswith("Эпоха ")]
    require(events and len(epochs) == 1, "Не найдены события или эпоха HbJournal")
    return epochs[0], events


def trial(work, folder, role, timeout):
    from acceptance import Console
    prompt = "Пароль пользователя" if role == "user" else "Пароль администратора"
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass(prompt + " для пробного запуска: ")
        except getpass.GetPassWarning as error:
            raise ValueError("Для ввода пароля нужен терминал со скрытым вводом") from error
    require(0 < len(password) <= 64 and password.isascii() and password.isprintable(), "Недопустимый пароль")
    with Stand("hardened", preserve=True, work=work, code=folder / bundle.CODE,
               disk=folder / bundle.DISK, trace_tpm=False) as vm:
        ui = Console(vm, timeout)
        ui.expect("BOOT-INPUT role=user")
        ui.login(role, password)
        if role == "admin":
            ui.key("ret")
        ui.linux()


def test_update(state, current, generation, timeout):
    # Две загрузки на одной и той же копии. Рабочие TPM и VARS не открываются на запись.
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        work = Path(tmp) / "vm"
        work.mkdir()
        shutil.copytree(state / "tpm", work / "tpm", ignore=shutil.ignore_patterns("*.sock", ".lock"))
        variables = work / bundle.VARS
        shutil.copyfile(generation / bundle.VARS, variables)
        bundle.command("sh", config.ROOT / "apps/hb-journal/build.sh", tmp)
        tool = Path(tmp) / "hb-journal"
        previous = journal(tool, current / bundle.VARS)
        require(previous == journal(tool, variables), "Обновление заменило оригинал журнала")
        for role in ("user", "admin"):
            trial(work, generation / "bundle", role, timeout)
            epoch, events = journal(tool, variables)
            old_epoch, old = previous
            require(epoch == old_epoch and max(events) > max(old) and events.get(max(old)) == old[max(old)],
                    f"Нарушена преемственность журнала после входа {role}")
            previous = epoch, events
            print(f"HB-TRIAL-OK role={role} seq={max(events)}", flush=True)


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked(state):
    info = state.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Нужен приватный каталог состояния владельца с режимом 0700")
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(info, os.fstat(fd)) and os.path.samestat(info, state.lstat()),
                "Каталог состояния заменён, повторите операцию")
        yield
    finally:
        os.close(fd)


def accepted(state, public):
    pointer = state / RECORD
    bundle.check_file(pointer)
    record = json.loads(pointer.read_bytes())
    name = record["generation"]
    require(re.fullmatch(r"g[0-9a-f]{16}", name), "Неверный указатель на поколение")
    require(record["trust"] == bundle.sha(public), "Открытый ключ не соответствует установленному корню")
    generation = state / name
    bundle.check_file(generation / bundle.VARS)
    bundle.check_file(state / "tpm" / PERMANENT)
    return generation, record


def check_record(folder, public, record):
    # При принятии уже проверен манифест соответствующей версии ABI.
    # Для запуска и миграции повторно сверяем все байты с подписанным и
    # закреплённым комплектом, без его пересборки новым ABI (.ledger/firmware.md).
    version, digest = bundle.authenticate_files(folder, public)
    require(version == record["version"] and digest == record["digest"], "Выпуск не совпал с принятым на хосте")
    return json.loads((folder / "spec.json").read_bytes())


def stage_update(state, generation, args, version, spec):
    current, record = accepted(state, args.public)
    require(version > record["version"], "Отказ от отката или повторной установки версии")
    previous = check_record(current / "bundle", args.public, record)
    require(revocations(previous["keys"]["dbx"]) <= revocations(spec["keys"]["dbx"]),
            "Удаление отзыва dbx запрещено")
    source = current / bundle.VARS
    updated = generation / "bundle" / bundle.UPDATED
    if previous["keys"] != spec["keys"]:
        require(updated.exists(), "Смена ключей или dbx требует подписанной копии updated.fd")
        check_transition(source, updated)
        source = updated
    else:
        require(not updated.exists(), "updated.fd допустим только при смене политики ключей")
    shutil.copyfile(source, generation / bundle.VARS)
    test_update(state, current, generation, args.timeout)


def publish(state, stage, record, *, first):
    # Сначала делаем поколение долговечным. Только затем одним rename меняем
    # указатель, версию и дайджест. При аварии до rename остаётся старый указатель.
    generation = stage / record["generation"]
    for path in (generation / "bundle").iterdir():
        sync(path)
    for path in (generation / "bundle", generation / bundle.VARS, generation):
        sync(path)
    if not first:
        generation.rename(state / generation.name)
        sync(state)
    pending = stage / RECORD
    pending.write_text(json.dumps(record) + "\n")
    sync(pending)
    if first:
        # Публикуем TPM вместе с указателем. См. .ledger/firmware.md о первой установке.
        sync(stage)
        stage.replace(state)
    else:
        pending.replace(state / RECORD)
    sync(state)


def install(args):
    state = args.state
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with locked(state):
        require_idle_tpm(state / "tpm")
        first = not any(state.iterdir())
        with tempfile.TemporaryDirectory(dir=state.parent if first else state) as tmp:
            stage = Path(tmp) / "pending"
            stage.mkdir(mode=0o700)
            generation = stage / ("g" + secrets.token_hex(8))
            folder = generation / "bundle"
            folder.mkdir(parents=True)
            bundle.copy_files(args.folder, folder)
            version, digest, spec = bundle.verify(folder, args.public)
            revocations(spec["keys"]["dbx"])
            if first:
                require(not (folder / bundle.UPDATED).exists(), "Первой установке нужен чистый VARS")
                shutil.copyfile(folder / bundle.VARS, generation / bundle.VARS)
                prepare_tpm(stage / "tpm")
                sync(stage / "tpm" / PERMANENT)
                sync(stage / "tpm")
            else:
                stage_update(state, generation, args, version, spec)
            publish(state, stage, dict(generation=generation.name, version=version, digest=digest,
                                       trust=bundle.sha(args.public)), first=first)
        sync(state.parent)
        print(f"HB-INSTALL-OK version={version} generation={generation.name}")


def run(args, *, check_only=False):
    state = args.state
    with locked(state), tempfile.TemporaryDirectory(dir=state) as tmp:
        generation, record = accepted(state, args.public)
        if check_only:
            check_record(generation / "bundle", args.public, record)
            print(f"HB-INSTALLED-OK version={record['version']}")
            return
        # Отдельная приватная копия защищает сеанс от подмены путей в каталоге выпуска.
        folder = Path(tmp)
        bundle.copy_files(generation / "bundle", folder)
        check_record(folder, args.public, record)
        with Stand("hardened", preserve=True, work=generation, code=folder / bundle.CODE,
                   disk=folder / bundle.DISK, tpm_dir=state / "tpm", display=args.display, trace_tpm=False) as vm:
            print(f"HB-RUN version={record['version']} work={generation}", flush=True)
            status = vm.wait_exit()
            require(status == 0, f"QEMU завершился с кодом {status}, см. {generation / 'qemu.err'}")

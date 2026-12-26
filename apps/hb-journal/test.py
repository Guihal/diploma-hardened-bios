"""Проверка hb-journal на копиях действующего OVMF VARS с заполненной HbJournal."""
from pathlib import Path
from struct import pack, pack_into, unpack_from
import subprocess
import sys
import tempfile


def last_slot(data):
    pos = unpack_from('<H', data, 48)[0] + 28
    while data[pos:pos + 2] == b'\xaa\x55':
        name_size, size = unpack_from('<II', data, pos + 36)
        start = pos + 60 + name_size
        if data[pos + 2] == 63 and data[pos + 60:start] == 'HbJournal\0'.encode('utf-16le'):
            slots = range(start + 32, start + size, 256)
            return max((i for i in slots if data[i:i + 4] == b'HBJS'),
                       key=lambda i: unpack_from('<Q', data, i + 24)[0])
        pos = (start + size + 3) & ~3
    raise ValueError('Нет HbJournal')


def test_reader(binary, original, path):
    data = bytearray(original.read_bytes())
    # Только последний слот, чтобы нарушение цепочки не маскировало ошибку полей.
    pos = last_slot(data)

    def check(code, fields, subject=0, zone=0, flags=0, expected=None, reject=False):
        payload = bytearray()
        for tag, value in fields.items():
            value = bytes([value]) if isinstance(value, int) else value
            payload.extend(bytes([tag, len(value)]) + value)
        assert len(payload) <= 168
        pack_into('<HBBH5B x I hBB H', data, pos + 64, code, subject, flags,
                  2024, 2, 29, 17, 18, 19, 0, zone, 0, 0, len(payload))
        data[pos + 88:pos + 256] = payload.ljust(168, bytes(1))
        path.write_bytes(data)
        result = subprocess.run([binary, '--varstore', path], text=True, capture_output=True)
        if reject:
            assert result.returncode == 1 and not result.stdout and result.stderr, (hex(code), fields)
        else:
            assert result.returncode == 0, result.stderr
            if expected:
                assert expected in result.stdout.splitlines()[-2], result.stdout.splitlines()[-2]

    for code, failed in ((0x105, 0), (0x105, 1), (0x10a, 0), (0x10b, 0), (0x10c, 1), (0x10d, 1)):
        fields = {1: failed, 3: 1}
        check(code, fields, 2, expected=("высокий" if failed else "низкий") + " субъект=2")
        check(code, fields, 1, reject=True)
        if code != 0x105:
            check(code, fields | {1: 1 - failed}, 2, reject=True)
    disk = bytes(range(16)) + pack('<HH', 0x1af4, 0x1042)
    boot = {1: 0, 2: 5, 4: 4, 12: disk}
    mismatch = {6: 6, 7: 1, 11: b'UKI', 15: b'hash', 5: 1, 9: bytes(32), 10: bytes(range(32))}
    for code, role, fields in [
        (0x101, 1, {1: 0, 3: 0}),
        (0x205, 0, boot),
        (0x209, 0, boot | {1: 1, 2: 3}),
        (0x306, 0, mismatch),
        (0x404, 0, {1: 0, 8: 4, 13: b'M11', 14: b'Hardened BIOS 1.0.0'}),
        (0x407, 3, {1: 0, 8: 7, 13: b'M7', 14: b'Hardened BIOS 1.0.0', 11: b'HB-JRN-01'}),
        (0x602, 0, {6: 2, 7: 1, 11: b'HB-HW-02', 15: b'compare'}),
    ]:
        check(code, fields, role)
        check(code, {}, role, reject=True)
        for tag in fields:
            check(code, {k: v for k, v in fields.items() if k != tag}, role, reject=True)
    check(0x701, {}, 4)
    check(0x701, {}, 0, reject=True)
    check(0x101, {1: 0, 3: 0}, 0, reject=True)
    check(0x306, {k: v for k, v in mismatch.items() if k != 15} |
          {11: b'/EFI/Linux/linux.efi', 5: 2, 9: bytes(64), 10: bytes(range(64))}, expected='метод=hash')
    check(0x205, boot, expected='VID=1af4 DID=1042')
    check(0x205, boot | {12: disk[:16]}, expected='старый формат')
    for invalid in [{1: 1}, {2: 4}, {4: 0}, {12: disk[:19]}]:
        check(0x205, boot | invalid, reject=True)
    for zone, suffix in [(0, '+00:00'), (-330, '+05:30'), (480, '-08:00'), (2047, ' (часовой пояс не задан)')]:
        check(0x205, boot, zone=zone, expected='2024-02-29T17:18:19' + suffix)
    check(0x205, boot, zone=1441, reject=True)
    check(0x205, boot, flags=1, expected=' — 0x0205')


if __name__ == '__main__':
    binary, original = map(Path, sys.argv[1:])
    subprocess.run([binary.resolve(), '--varstore', original], check=True, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory() as directory:
        test_reader(binary.resolve(), original, Path(directory) / 'copy.fd')
    print('hb-journal OK')

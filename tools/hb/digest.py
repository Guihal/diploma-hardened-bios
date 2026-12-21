"""Тройной дайджест (SHA-256 ‖ SHA-512 ‖ Стрибог-256) — единственный владелец правила.

Им пользуются и манифест стенда (diagnostic.py), и генератор входов выпуска
(release.py): второй реализации тройки нет.
"""

import hashlib
import subprocess


def streebog256(data: bytes) -> bytes:
    """Стрибог-256 через nettle-hash (ГОСТ Р 34.11-2012)."""
    output = subprocess.check_output(["nettle-hash", "-a", "streebog256"], input=data, timeout=60)
    words = output.decode("ascii").split()
    if not words or words[-1] != "streebog256":
        raise ValueError("не получен Стрибог-256")
    digest = bytes.fromhex("".join(words[:-1]))
    if len(digest) != 32:
        raise ValueError("неверная длина Стрибог-256")
    return digest


def digest_triple(data: bytes) -> bytes:
    """97 байт: SHA-256(32) ‖ SHA-512(64) ‖ Стрибог-256(32), как DigestTriple."""
    return hashlib.sha256(data).digest() + hashlib.sha512(data).digest() + streebog256(data)

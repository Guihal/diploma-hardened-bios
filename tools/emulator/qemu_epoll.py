"""Запуск QEMU с локальным ограничением для надёжной доставки событий TPM (Q2)."""
import ctypes as c
import errno
import os
import sys


def _check(result, operation):
    if result < 0:
        raise OSError(-result, f"{operation}: {os.strerror(-result)}")


def _select_epoll():
    # QEMU выбирает fdmon при создании первого AioContext. Отказ io_uring_setup
    # до exec оставляет штатный путь epoll, см. .ledger/firmware.md, Q2.
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_release.argtypes = [c.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    lib.seccomp_load.argtypes = [c.c_void_p]
    syscall = lib.seccomp_syscall_resolve_name(b"io_uring_setup")
    if syscall < 0:
        raise RuntimeError("libseccomp не распознаёт io_uring_setup")
    allow = 0x7fff0000  # SCMP_ACT_ALLOW, seccomp.h
    deny = 0x00050000 | errno.EPERM  # SCMP_ACT_ERRNO(EPERM)
    ctx = lib.seccomp_init(allow)
    if not ctx:
        raise RuntimeError("seccomp_init не создал фильтр")
    try:
        _check(lib.seccomp_rule_add(ctx, deny, syscall, 0), "seccomp_rule_add")
        _check(lib.seccomp_load(ctx), "seccomp_load")
    finally:
        lib.seccomp_release(ctx)


if __name__ == "__main__":
    try:
        _select_epoll()
        os.execvp("qemu-system-x86_64", ["qemu-system-x86_64", *sys.argv[1:]])
    except (OSError, RuntimeError, AttributeError) as error:
        sys.exit(f"HB-QEMU: {error}")

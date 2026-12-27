#!/bin/sh
# Локальный демонстрационный стенд q35. См. docs/run.md.
set -eu
umask 077
die() { echo "deploy: $*" >&2; exit 1; }

mode=${1:-run}
case "$mode" in
    --help|-h) echo "Использование: ./deploy.sh [--no-run]"; exit 0 ;;
    run|--no-run) ;;
    *) die "См. ./deploy.sh --help" ;;
esac
[ "$#" -le 1 ] || die "Лишние аргументы"
[ "$(id -u)" != 0 ] || die "Запускайте без sudo"
[ "$(uname -sm)" = "Linux x86_64" ] || die "Нужен Linux x86-64"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "Нужен доступ к /dev/kvm"

base=${HB_HOME:-$HOME/hb-demo}
case "$base" in /*) ;; *) die "HB_HOME должен быть абсолютным путём" ;; esac
case "$base" in *[!a-zA-Z0-9_./-]*) die "Выберите HB_HOME без пробелов и спецсимволов" ;; esac
CDPATH='' cd -P -- "$(dirname -- "$0")"
mkdir -p "$base"
[ "$(stat -c '%u:%a' "$base")" = "$(id -u):700" ] || die "Нужен собственный приватный каталог HB_HOME (700)"
exec 9<"$base"
flock -n 9 || die "Стенд уже занят"

display=${HB_DISPLAY:-gtk}
case "$display" in gtk|sdl|none) ;; *) die "HB_DISPLAY: gtk, sdl или none" ;; esac
if command -v pacman >/dev/null; then
    set -- gcc make git nasm acpica python binutils bc flex bison perl openssl jansson libelf \
        curl xz nettle kbd efitools sbsigntools systemd-ukify python-pefile mtools dosfstools \
        e2fsprogs util-linux qemu-system-x86 swtpm libseccomp patch tar gzip which gawk diffutils findutils cpio
    if [ "$display" != none ]; then set -- "$@" "qemu-ui-$display"; fi
    if ! pacman -T "$@" >/dev/null; then
        sudo pacman -S --needed "$@"
    fi
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3,11))' || die "Нужен Python 3.11+"
export HB_BUILD_ROOT="$base/build"
export TMPDIR="$HB_BUILD_ROOT/tmp"
unset HB_EDK2_TREE
mkdir -p "$TMPDIR"
state=$base/machine
bundle=$base/v1
key=$base/signing.key
pub=$base/trusted.pem
secret=$HB_BUILD_ROOT/release/manifest/release-secret.txt
product() { python3 tools/hb/product.py "$@"; }

# После успешной установки потеря состояния не должна приводить к выпуску нового TPM.
if [ ! -f "$state/accepted.json" ]; then
    [ ! -e "$base/.installed" ] || die "Утрачена запись установки. Проверьте $state"
    if [ -e "$state" ] && [ -n "$(ls -A "$state")" ]; then
        die "Неполное состояние ВМ. Проверьте $state, автоматический сброс запрещён"
    fi
    if [ ! -d "$bundle" ]; then
        echo "Подготовка EDK II"
        if [ ! -e "$HB_BUILD_ROOT/edk2" ]; then
            python3 tools/hb/bootstrap.py
        fi
        python3 tools/hb/bootstrap.py --check
        if [ -z "${HB_EDK2_MIRROR:-}" ]; then
            git -C "$HB_BUILD_ROOT/edk2" submodule update --init --depth 1
        fi
        echo "Сборка Linux и прошивки. Журнал ядра: $HB_BUILD_ROOT/release/kernel/build.log"
        python3 tools/hb/release.py all --jobs "${HB_JOBS:-4}"
        if [ ! -e "$key" ] && [ ! -e "$pub" ]; then
            openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$key.tmp"
            mv "$key.tmp" "$key"
        fi
        if [ ! -e "$pub" ]; then
            openssl pkey -in "$key" -pubout -out "$pub.tmp"
            mv "$pub.tmp" "$pub"
        fi
        product sign "$bundle" --version 1 --private "$key"
    fi
    product verify "$bundle" --public "$pub"
    product install "$bundle" --public "$pub" --state "$state"
elif [ "$mode" = --no-run ]; then
    product run --public "$pub" --state "$state" --check-only
fi
[ -e "$base/.installed" ] || touch "$base/.installed"
if [ -s "$secret" ]; then
    echo "Секрет для первой настройки и восстановления хранится в $secret"
else
    echo "Секрет выпуска нужен для первой настройки. Используйте сохранённую копию." >&2
fi
if [ "$mode" = run ]; then
    product run --public "$pub" --state "$state" --display "$display"
fi

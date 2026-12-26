#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${1:-${HB_BUILD_ROOT:-$HOME/.pi-rust/native/tmp/hb-build}/apps/hb-verify}
mkdir -p "$out"
exec g++ -std=c++20 -O2 -Wall -Wextra -Werror "$src/main.cpp" -lcrypto -ljansson -o "$out/hb-verify"

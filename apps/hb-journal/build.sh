#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build=${HB_BUILD_ROOT:-$HOME/.pi-rust/native/tmp/hb-build}
out=${1:-$build/apps}
tls=${HB_EDK2_TREE:-$build/edk2}/CryptoPkg/Library/MbedTlsLib/mbedtls
pkg="$root/HardenedBiosPkg"
mkdir -p "$out"
tmp=$(mktemp -d "$out/journal.XXXXXX")
trap 'rm -r "$tmp"' EXIT
for unit in sha256 platform_util; do
  gcc -O2 -ffunction-sections -I "$tls/include" -c "$tls/library/$unit.c" -o "$tmp/$unit.o"
done
g++ -static -s -std=c++20 -O2 -Wall -Wextra -Werror -Wl,--gc-sections \
  -I "$pkg/Include" -I "$tls/include" "$root/apps/hb-journal/main.cpp" \
  "$pkg/Library/HbJournalCore/HbJournalFormat.cpp" "$pkg/Library/HbJournalCore/JournalFields.cpp" \
  "$pkg/Library/HbManifestLib/HbEventCatalog.cpp" "$tmp"/*.o -o "$tmp/hb-journal"
mv "$tmp/hb-journal" "$out/"

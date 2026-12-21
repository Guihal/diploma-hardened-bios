#!/bin/sh
# Сборка hb-manifest: hosted C++20 из HbManifestLib, без EDK II-окружения.
# usage: build.sh [output-dir]
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
outdir=${1:-${HB_BUILD_ROOT:-$HOME/.pi-rust/native/tmp/hb-build}/apps/hb-manifest}
mkdir -p "$outdir"
exec g++ -std=c++20 -O2 -Wall -Wextra -Werror -fno-exceptions -fno-rtti \
  -I "$root/HardenedBiosPkg/Include" \
  "$root/apps/hb-manifest/main.cpp" \
  "$root/HardenedBiosPkg/Library/HbManifestLib/HbErrors.cpp" \
  "$root/HardenedBiosPkg/Library/HbManifestLib/HbEventCatalog.cpp" \
  "$root/HardenedBiosPkg/Library/HbManifestLib/HbManifest.cpp" \
  "$root/HardenedBiosPkg/Library/HbManifestLib/ManifestWriter.cpp" \
  "$root/HardenedBiosPkg/Library/HbReleaseSpecLib/HbReleaseSpec.cpp" \
  "$root/HardenedBiosPkg/Library/HbReleaseSpecLib/ReleaseSpecTables.cpp" \
  "$root/HardenedBiosPkg/Library/HbReleaseSpecLib/ReleaseSpecValues.cpp" \
  -o "$outdir/hb-manifest"

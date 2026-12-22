#!/bin/bash
# Build-machine completion of the x86_64 de-PACE, given ctors_<Name>.bin from intel_capture/.
# Runs on Apple Silicon (x86 steps go through Rosetta). Produces a universal arm64+x86_64
# de-PACE'd binary and a repackaged .component in dist/. Originals are never modified.
#   ./depace/finish_x86.sh <Name> <ctors_Name.bin> [COMPONENTS_DIR]
set -euo pipefail
NAME="$1"; CTORS="$2"; COMPDIR="${3:-/Library/Audio/Plug-Ins/Components}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
FAT="$COMPDIR/CEDAR$NAME.component/Contents/MacOS/CEDAR$NAME"
ARM64_DEPACE="depace/CEDAR${NAME}_depace"
[ -f "$FAT" ]          || { echo "no installed component: $FAT"; exit 1; }
[ -f "$ARM64_DEPACE" ] || { echo "no arm64 de-PACE binary: $ARM64_DEPACE"; exit 1; }
[ -f "$CTORS" ]        || { echo "no ctor list: $CTORS"; exit 1; }
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

lipo "$FAT" -thin x86_64 -output "$WORK/thin.x86_64"
cap(){ local d="$1"; rm -rf "$d"; mkdir -p "$d"; local t; for t in 1 2 3 4 5; do
  DYLD_INSERT_LIBRARIES="$ROOT/depace/capdump.x86_64.dylib" CAPDIR="$d" CAPNAME=CEDAR \
    "$ROOT/audrv.x86_64" "$FAT" "${NAME}AUFactory" >/dev/null 2>&1 || true
  [ -f "$d/manifest.txt" ] && return 0; done; echo "capture failed: $d"; return 1; }
cap "$WORK/c1"; cap "$WORK/c2"
python3 -I depace/mkrelocs.py   "$WORK/thin.x86_64" "$WORK/c1" "$WORK/c2" "$WORK/relocs.bin"
python3 -I depace/mkdepace_x86.py "$NAME" "$WORK/thin.x86_64" "$WORK/c1" "$WORK/relocs.bin" "$CTORS" "$WORK/depace.x86_64"
echo "=== validate x86 slice ==="
"$ROOT/audrv.x86_64" "$WORK/depace.x86_64" "${NAME}AUFactory" 2>&1 | grep -E "RESULT|SIG11" | head -3
lipo -create "$ARM64_DEPACE" "$WORK/depace.x86_64" -output "depace/CEDAR${NAME}_universal"
mkdir -p dist; rm -rf "dist/CEDAR$NAME.component"
cp -R "$COMPDIR/CEDAR$NAME.component" "dist/CEDAR$NAME.component"
cp "depace/CEDAR${NAME}_universal" "dist/CEDAR$NAME.component/Contents/MacOS/CEDAR$NAME"
codesign -f -s - --deep "dist/CEDAR$NAME.component"
echo "universal archs: $(lipo -archs depace/CEDAR${NAME}_universal)  -> dist/CEDAR$NAME.component"
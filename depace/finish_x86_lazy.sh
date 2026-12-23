#!/bin/bash
# Generic x86 lazy de-PACE finisher: builds a UNIVERSAL (arm64 de-PACE + x86_64 lazy de-PACE),
# license-free CEDAR plugin component, installs it, and validates with auval on both arches.
#
#   depace/finish_x86_lazy.sh <Name> <subtype> <manuf>      e.g.  BladeEQ BlEq EDAR
#
# Pipeline per plugin: thin x86 slice -> capdump x2 -> base-relative relocs -> decrypted-text plain
# binary -> find registry-init TU root -> static ctor recovery -> prepend reginit -> lazy bake ->
# lipo with the arm64 de-PACE slice -> package (clean /Library shell + universal binary, ad-hoc
# signed) -> install to ~/Library + dist/ -> auval native and Rosetta.
set -uo pipefail
NAME=$1; SUB=$2; MANUF=$3
ROOT="/Users/nicolas/Downloads/OPUS 4.8/garden-of-eden"
SP=/private/tmp/claude-501/s/861984241266/scratchpad
cd "$ROOT"
COMP=/Library/Audio/Plug-Ins/Components/CEDAR$NAME.component
FAT="$COMP/Contents/MacOS/CEDAR$NAME"
ARM64="depace/CEDAR${NAME}_depace"
[ -f "$ARM64" ] || { echo "[$NAME] MISSING arm64 slice $ARM64"; exit 1; }
W="$SP/roll_$NAME"; rm -rf "${W:?}/"; mkdir -p "$W"

echo "[$NAME] thin x86 slice"
lipo "$FAT" -thin x86_64 -output "$W/thin.x86_64" || exit 1

cap(){ local out=$1 t; for t in 1 2 3 4 5 6; do rm -rf "${out:?}/"; mkdir -p "$out"
    DYLD_INSERT_LIBRARIES=depace/capdump.x86_64.dylib CAPDIR="$out" CAPNAME=CEDAR \
      ./audrv.x86_64 "$FAT" "${NAME}AUFactory" >/dev/null 2>&1 || true
    grep -q '^base ' "$out/manifest.txt" 2>/dev/null && return 0; done; return 1; }
echo "[$NAME] capdump x2 (decrypted segs + two slides)"
cap "$W/c1" || { echo "[$NAME] capdump c1 FAILED"; exit 1; }
cap "$W/c2" || { echo "[$NAME] capdump c2 FAILED"; exit 1; }
python3 -I depace/mkrelocs.py "$W/thin.x86_64" "$W/c1" "$W/c2" "$W/relocs.bin" || exit 1
echo "[$NAME] relocs = $(( $(stat -f%z "$W/relocs.bin")/24 )) triples"

echo "[$NAME] plain binary (decrypted __text)"
python3 - "$W/thin.x86_64" "$W/c1/seg00___TEXT.bin" "$W/plain.x86_64" <<'PY' || exit 1
import sys; sys.path.insert(0,"depace"); from mh import MachO
thin,seg0,out=sys.argv[1:4]
mo=MachO(thin); d=bytearray(mo.d)
tva,tsz,tfoff,_=mo.sect[('__TEXT','__text')]
s=open(seg0,"rb").read(); d[tfoff:tfoff+tsz]=s[tva:tva+tsz]; open(out,"wb").write(d)
PY

REG=$(python3 -I depace/find_reginit.py "$W/plain.x86_64" 2>/dev/null | grep 'REGINIT ROOT' | grep -oE '0x[0-9a-f]+' | head -1)
[ -n "$REG" ] || { echo "[$NAME] find_reginit FAILED"; exit 1; }
echo "[$NAME] reginit TU root = $REG"

echo "[$NAME] static ctor recovery"
python3 depace/static_ctors_x86.py "$W/plain.x86_64" "$W/c1" "$W/ctors.bin" 2>&1 | grep -E "atexit wrapper|emitted"
python3 - "$REG" "$W/ctors.bin" "$W/ctors_reg.bin" <<'PY' || exit 1
import sys,struct
open(sys.argv[3],"wb").write(struct.pack("<Q",int(sys.argv[1],16))+open(sys.argv[2],"rb").read())
PY

echo "[$NAME] bake lazy x86 slice"
python3 depace/mkdepace_x86_lazy.py "$NAME" "$W/thin.x86_64" "$W/c1" "$W/relocs.bin" "$W/ctors_reg.bin" "$W/depace.x86_64" 2>&1 | grep -E "NCTOR|wrapper" || exit 1

echo "[$NAME] lipo universal"
lipo -create "$ARM64" "$W/depace.x86_64" -output "$W/universal" || exit 1
echo "[$NAME] archs = $(lipo -archs "$W/universal")"

PKG="$W/CEDAR$NAME.component"
rm -rf "${PKG:?}/"; cp -R "$COMP" "$PKG"
cp "$W/universal" "$PKG/Contents/MacOS/CEDAR$NAME"
codesign --remove-signature "$PKG" >/dev/null 2>&1 || true
codesign -f -s - --deep "$PKG" >/dev/null 2>&1 || { echo "[$NAME] codesign FAILED"; exit 1; }

echo "[$NAME] install -> ~/Library + dist/"
DEST=~/Library/Audio/Plug-Ins/Components/CEDAR$NAME.component
rm -rf "${DEST:?}/"; cp -R "$PKG" "$DEST"
rm -rf "dist/CEDAR$NAME.component"; cp -R "$PKG" "dist/CEDAR$NAME.component"

A=$(auval -v aufx "$SUB" "$MANUF" 2>&1 | grep -oE 'SUCCEEDED|FAILED' | tail -1)
X=$(arch -x86_64 auval -v aufx "$SUB" "$MANUF" 2>&1 | grep -oE 'SUCCEEDED|FAILED' | tail -1)
echo "[$NAME] ===== auval: arm64=$A  x86_64(Rosetta)=$X ====="
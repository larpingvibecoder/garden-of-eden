#!/bin/bash
# garden-of-eden :: x86_64 constructor capture (the one step that needs NATIVE INTEL).
#
# Run this on a native Intel Mac (NOT Apple Silicon / Rosetta) where the CEDAR plug-ins load
# (an active trial or a license is enough). It traces each plug-in's load with Frida and writes
# ctors_<Name>.bin — the ordered constructor list the de-PACE stub replays. Hand the whole
# out/ directory back; everything else (captures, relocs, baking, lipo, validation) is done on
# the build machine.
#
#   ./intel_capture/capture_ctors.sh [OUTDIR] [COMPONENTS_DIR] [RUNS]
# defaults: OUTDIR=intel_capture/out  COMPONENTS_DIR=/Library/Audio/Plug-Ins/Components  RUNS=5
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${1:-$HERE/out}"
COMPDIR="${2:-/Library/Audio/Plug-Ins/Components}"
RUNS="${3:-5}"
mkdir -p "$OUT"

if [ "$(uname -m)" != "x86_64" ]; then
  echo "ERROR: uname -m = $(uname -m). This MUST run on native Intel (x86_64)."
  echo "Frida cannot probe a Rosetta process, so arm64 Macs cannot produce the x86 ctor list."
  exit 1
fi
command -v clang >/dev/null || { echo "ERROR: Xcode command line tools (clang) required."; exit 1; }
python3 -c 'import frida' 2>/dev/null || { echo "Installing frida for python3 ..."; python3 -m pip install --user frida || { echo "pip install frida failed"; exit 1; }; }

# native x86_64 dlopen helper
clang -arch x86_64 -O2 "$ROOT/depace/dlload.c" -o "$HERE/dlload" && codesign -f -s - "$HERE/dlload" \
  || { echo "ERROR: could not build dlload"; exit 1; }

PLUGINS=(Declip BladeEQ Apex AdaptiveLimiter ForensicEnhance Debuzz AutoDehiss)
: > "$OUT/manifest.txt"
echo "host=$(uname -msr)  date=$(date -u +%FT%TZ)  runs=$RUNS" | tee -a "$OUT/manifest.txt"
for name in "${PLUGINS[@]}"; do
  BIN="$COMPDIR/CEDAR$name.component/Contents/MacOS/CEDAR$name"
  if [ ! -f "$BIN" ]; then echo "SKIP  $name  (not installed at $BIN)" | tee -a "$OUT/manifest.txt"; continue; fi
  echo "=== $name ==="
  if python3 "$ROOT/depace/capctors_frida.py" "$BIN" "$HERE/dlload" "$RUNS" "$OUT/ctors_$name.bin"; then
    n=$(( $(wc -c < "$OUT/ctors_$name.bin") / 8 ))
    echo "OK    $name  ctors=$n" | tee -a "$OUT/manifest.txt"
  else
    echo "FAIL  $name  (plug-in did not load, or Frida blocked)" | tee -a "$OUT/manifest.txt"
  fi
done
# bundle for return
( cd "$(dirname "$OUT")" && tar czf "$OUT.tgz" "$(basename "$OUT")" ) 2>/dev/null && echo "bundled -> $OUT.tgz"
echo; echo "Send back: $OUT  (or $OUT.tgz).  Expected ~300-400 ctors per plug-in."
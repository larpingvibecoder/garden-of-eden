<p align="center">
  <img src="assets/eve.png" alt="Eve taking the apple — Lucas Cranach the Elder" width="300">
</p>

<h1 align="center">garden-of-eden</h1>

<p align="center">
  <b>Lossless removal of PACE Fusion (iLok) protection from macOS Audio Unit plug-ins</b><br>
  <sub>Mach-O load-sequence surgery — no patch, no runtime emulation, no iLok. Method and tooling only.</sub>
</p>

<p align="center">
  <img alt="platform" src="https://img.shields.io/badge/platform-macOS-black?logo=apple&logoColor=white">
  <img alt="arch" src="https://img.shields.io/badge/arch-arm64_%2B_x86__64-blue">
  <img alt="status" src="https://img.shields.io/badge/7%2F7_plug--ins-de--PACEd-c0392b">
  <img alt="auval" src="https://img.shields.io/badge/auval-both_arches-2ea44f">
  <img alt="license" src="https://img.shields.io/badge/license-0BSD-lightgrey">
</p>

---

A toolkit for **losslessly removing PACE Fusion (iLok) protection** from macOS Audio Unit
plug-ins, by surgery on the Mach-O load sequence rather than by patching or emulating the
protector. It ships the *method and tooling only* — no vendor code, no cracked binaries (see
[Scope](#scope)).

The reference targets are the seven CEDAR audio-restoration AU plug-ins
(Declip, BladeEQ, Apex, AdaptiveLimiter, ForensicEnhance, Debuzz, AutoDehiss).

## What it does

PACE Fusion ships a plug-in as a Mach-O whose `__text` is encrypted on disk and whose single
`__mod_init_func` constructor boots a whitebox VM. That VM decrypts the code, runs an iLok /
trial license check, and only then dispatches the plug-in's own C++ constructors and hands the
host the component factory. No license (or an expired trial) means the factory never runs.

**de-PACE** removes the protector instead of defeating its check at runtime:

1. **Drop** PACE's `__mod_init_func` constructor — the whitebox VM, the license gate, the
   trial clock and the iLok dependency never execute.
2. **Replace** it with a tiny stub that does the two things the VM used to do before the gate:
   apply the base-relative rebases to `__DATA`/bss, then call the plug-in's own constructors
   in their original order.
3. **Bake** the decrypted `__text` into the file so there is nothing left to decrypt.
4. **Route** the exported `<Name>AUFactory` trampoline straight to the real factory body,
   bypassing the license wrapper.

The result is an ordinary, un-protected AU: it loads in any host, has no trial and no iLok
dependency, and is byte-for-byte faithful to the original code path (the plug-in's own ctors
run exactly as they did under PACE — nothing is stubbed or emulated). Re-sign ad-hoc and it
passes `auval`.

See [docs/METHOD.md](docs/METHOD.md) for the full walkthrough.

## Status

| Slice            | State |
|------------------|-------|
| **arm64**        | ✅ Complete. All seven CEDAR plug-ins de-PACE, validate under `auval`, and load license-free. One-command pipeline. |
| **x86_64**       | ✅ Complete. All seven de-PACE to **universal** (`x86_64 arm64`) components that pass `auval` natively **and under Rosetta**, built entirely on Apple Silicon — **no Intel Mac**. Runtime ctor capture is blocked under Rosetta, so the ordered ctor list is instead **recovered statically** from the decrypted image (`depace/static_ctors_x86.py`); init is **deferred to the first factory call** to dodge a loader-lock deadlock (`depace/mkdepace_x86_lazy.py`). One command: `depace/finish_x86_lazy.sh <Name> <subtype> <manuf>`. See [docs/ROSETTA-x86.md](docs/ROSETTA-x86.md). |

## Usage

```bash
# one plug-in, end to end (thin arm64 slice -> validated de-PACE binary)
python3 depace/depace_plugin.py Declip

# the driver performs, in order:
#   lipo -thin arm64  ->  layout (depace/mh.py)  ->  locate factory (nm)
#   capdump x2 at different ASLR slides           (depace/capdump.c)
#   constructor capture via Frida Stalker         (depace/capctors_frida.py + depace/dlload.c)
#   factory VA from the trampoline pointer
#   bake __text + route factory + neuter modinit
#   build rebase table (depace/mkrelocs.py)
#   assemble the stub (depace/mkdepace.py)
#   validate by rendering audio through the AU    (audrv.m)
```

Requirements: macOS on Apple Silicon, Xcode command-line tools, Python 3.9+, and
[Frida](https://frida.re) (`pip install frida`) for the constructor capture.

## Repository layout

```
depace/
  depace_plugin.py     end-to-end driver (arm64)
  mh.py                thin Mach-O parser: segments, sections, LC_DYLD_INFO, symbols
  capdump.c            DYLD_INSERT teardown dumper -> plaintext __text + live __DATA + base
  dlload.c             minimal dlopen host, spawned under Frida
  capctors_frida.py    constructor-order capture (Frida Stalker call-trace + dispatcher heuristic)
  pairs2ctors.py       offline dispatcher heuristic over (caller,target) pairs
  mkrelocs.py          two-slide delta -> base-relative rebase table (arch-generic)
  mkdepace.py          stub assembler + binary surgery (bake text, route factory, neuter modinit) [arm64]
  mkdepace_x86_lazy.py the x86_64 baker: lazy-init stub (rebases + static-recovered ctor-replay at first factory call), static factory route
  static_ctors_x86.py  static constructor recovery from the decrypted image (precision-first; no runtime capture)
  find_reginit.py      locates the worker-thread registry-init TU root via shared framework magics
  finish_x86_lazy.sh   one-shot x86_64: capdump->relocs->find_reginit->static ctors->bake->lipo universal->install->auval
  mkdepace_x86.py      earlier x86_64 baker (eager ctor-replay); superseded by the lazy baker
  finish_x86.sh        earlier completion driver that consumed a native-Intel ctor capture; superseded
  classify_x86.py      differential slot classifier (the snapshot-restore heap pre-check)
  mkdepace_x86_snap.py snapshot-restore baker (tested; cannot be lossless — see docs/ROSETTA-x86.md)
  capctors_tramp_x86.c \
  capctors_ih_x86.c     > experimental x86/Rosetta capture attempts, all dead ends (see docs/ROSETTA-x86.md)
  scan_regions.c       /
audrv.m                headless AU host: loads a component, renders audio, reports FUNCTIONS
intel_capture/
  capture_ctors.sh     NATIVE INTEL ctor capture — FALLBACK ONLY, superseded by static recovery
  README.md            requirements and usage for the (now-optional) Intel capture step
docs/
  METHOD.md            the de-PACE method in detail
  ROSETTA-x86.md       the x86_64 story: why Rosetta capture is blocked, and the static recovery + lazy init that solved all seven
```

## Scope

This repository contains **original tooling** — the scripts and harnesses that perform the
surgery. It deliberately contains **no vendor binaries, no decrypted code dumps, and no
de-PACE'd plug-ins**; `.gitignore` keeps all of that untracked. The tooling operates on copies
you supply from plug-ins you have installed. Reverse-engineering for interoperability and the
removal of access-control measures are treated differently across jurisdictions; you are
responsible for how you use it.

## License

Toolkit code is released under [0BSD](LICENSE).

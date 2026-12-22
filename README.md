# garden-of-eden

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
| **x86_64**       | ⚙️ Full ctor-replay pipeline built and mechanically validated (`depace/mkdepace_x86.py`, `depace/finish_x86.sh`). One input must come from **native Intel** — the ordered ctor list, which no tracer can get from a Rosetta process. Run `intel_capture/capture_ctors.sh` on an Intel Mac, hand back `ctors_<Name>.bin`, then `finish_x86.sh` joins the x86_64 slice with arm64 into a universal `.component`. A ctor-free snapshot was tried and shown impossible (heap). See [docs/ROSETTA-x86.md](docs/ROSETTA-x86.md). |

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
  mkdepace_x86.py      the x86_64 sibling: x86 stub (rebases + ctor-replay), static factory route
  finish_x86.sh        build-machine completion: capture->relocs->bake->validate->lipo universal
  classify_x86.py      differential slot classifier (the snapshot-restore heap pre-check)
  mkdepace_x86_snap.py snapshot-restore baker (tested; cannot be lossless — see docs/ROSETTA-x86.md)
  capctors_tramp_x86.c \
  capctors_ih_x86.c     > experimental x86/Rosetta capture attempts (see docs/ROSETTA-x86.md)
  scan_regions.c       /
audrv.m                headless AU host: loads a component, renders audio, reports FUNCTIONS
intel_capture/
  capture_ctors.sh     run on a NATIVE INTEL Mac: emits ctors_<Name>.bin for all 7 plug-ins
  README.md            requirements and usage for the Intel capture step
docs/
  METHOD.md            the de-PACE method in detail
  ROSETTA-x86.md       the x86_64 story: snapshot attempt, ctor-replay pipeline, the Intel step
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

# Intel ctor capture

The x86_64 de-PACE is complete except for one input that can only be produced on **native Intel**:
the ordered list of each plug-in's C++ constructors. PACE dispatches them from its whitebox VM
and decrypts each pointer just-in-time, so the list has to be observed at runtime with Frida — and
Frida cannot probe a process running under Rosetta. On a real Intel CPU it works unchanged.

Everything else — plaintext `__text`, the bss rebases, factory routing, the stub, baking, `lipo`
and `auval` validation — runs on the build machine (Apple Silicon is fine). This step is the only
Intel dependency.

## Requirements

- A **native Intel Mac** (`uname -m` prints `x86_64`). Not an Apple Silicon Mac, even via Rosetta.
- The seven CEDAR AU plug-ins installed and **able to load** — an active trial or a valid license.
  (The constructor list is a property of the binary, not the license; any machine where the
  plug-in loads at least once yields it.)
- Xcode command line tools (`clang`) and `python3`. The script installs `frida` with `pip` if it
  is missing.

## Run

```bash
./intel_capture/capture_ctors.sh
```

It builds the x86_64 `dlload` helper, then for each plug-in spawns it under Frida, follows the
load, and writes `intel_capture/out/ctors_<Name>.bin` (plus `manifest.txt` and an `out.tgz`
bundle). Expect roughly **300–400 constructors per plug-in** (arm64 Declip is 369). A plug-in that
prints `FAIL` did not load on that machine (license/trial) or Frida was blocked — rerun, or raise
the run count: `./intel_capture/capture_ctors.sh out /Library/Audio/Plug-Ins/Components 8`.

## Hand back

Return `intel_capture/out/` (or `out.tgz`). On the build machine each file feeds:

```bash
python3 -I depace/mkdepace_x86.py <Name> <thin_x86> <capdir> <relocs_x86.bin> ctors_<Name>.bin <out>
```

which bakes the x86_64 slice; `lipo` then joins it with the finished arm64 slice into the universal
`.component`. Nothing in this directory contains vendor code, so it is safe to move between
machines.

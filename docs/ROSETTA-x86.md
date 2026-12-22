# x86_64 / Rosetta notes

The CEDAR plug-ins are fat `x86_64 arm64`. The arm64 slice de-PACEs end to end (see
[METHOD.md](METHOD.md)). This note records the state of the x86_64 slice and the wall it hits
on Apple Silicon.

## What is already ported and working (under Rosetta)

Everything except one runtime capture step works on an x86_64 slice run under Rosetta on Apple
Silicon:

- **Plaintext `__text`.** `capdump.c` built `-arch x86_64` dumps the decrypted text at
  teardown exactly as on arm64. (Verified on Declip: dumped head `55 48 89 e5 48 83 ec 40`, a
  clean frame-pointer prologue.)
- **Render harness.** `audrv.m` built `-arch x86_64` loads the plug-in under Rosetta, the PACE
  x86 whitebox decrypts and runs, and the AU renders (`RESULT: FUNCTIONS`). The SIGSEGV
  register dump in the harness is `#if` -split so it builds for both arches.
- **Rebase table.** `mkrelocs.py` is arch-generic; the two-slide delta works unchanged.
- **Factory routing.** The x86 trampoline is `ff 25 <disp32>` (`jmp [rip+disp32]`); the pointer
  slot is at `tramp_va + 6 + disp32`, and `*(slot)` is the real factory. Route it with
  `e9 <rel32>` + `90`.
- **modinit neuter / stub cave.** The `__mod_init_func` pointer lives in a small `__DATA`
  section pointing into the big `initprot = 5` engine segment, which is the stub cave. Page
  granularity under Rosetta is 16 KiB (`0x4000`).

So plaintext text + rebases + factory routing + modinit neuter are all in hand on x86. The
missing piece is the **ordered constructor list** (fact #3 in METHOD.md §3).

## Why constructor capture is blocked on Apple Silicon

PACE dispatches the plug-in's ~369 C++ constructors from its **anonymous whitebox-VM memory**
(allocated near `libpacefusion_shared.dylib`, below the image base), decrypting each ctor
pointer **just-in-time** per call. There is no static table of constructor pointers in the
image to read — only the live calls can be observed. Every way of observing them fails on a
Rosetta process:

- **Frida** (the method used on arm64) cannot attach to *any* Rosetta process:
  `frida.NotSupportedError: unexpected error while probing dyld of target process`. This is true
  both for arm64 Frida and for an x86_64 Frida run under Rosetta — it is Rosetta's dyld it can't
  parse, not an arch mismatch.
- **In-process NX tracing** (mark `__text` non-executable, catch each engine→text call as a
  Mach `EXC_BAD_ACCESS`) cannot separate PACE's own in-`__text` infrastructure from the ctors:
  the decrypt/protect shim at the start of `__text` tail-`jmp`s into the init path, so the whole
  constructor phase runs inside one `__text`-executable window and only two protector entries
  ever fault. The underlying NX primitive itself works under Rosetta (verified); the control
  flow defeats it.
- **Hardware single-step (`RFLAGS.TF`)** is not emulated under Rosetta — arming it crashes the
  process. `lldb`'s Rosetta single-step would be orders of magnitude too slow to trace a full
  `dlopen`.
- **DTrace** needs a symbol table to place pid-provider probes; the slice is stripped (no
  `LC_FUNCTION_STARTS`, no locals).
- **Scanning every VM region at teardown** for a run of in-`__text` pointers finds only
  vtables, never a 369-entry constructor table — consistent with the just-in-time decryption.

The experimental capture attempts are kept in the repo for the record:
`depace/capctors_tramp_x86.c` (return-trampoline NX tracer), `depace/capctors_ih_x86.c`
(dual-region NX tracer), `depace/scan_regions.c` (teardown table scanner), and
`depace/pairs2ctors.py` (the offline dispatcher heuristic, shared with the Frida path).

## A ctor-free snapshot was tried, and cannot work

Before falling back to native Intel, a **snapshot-restore** stub was built and tested: capture the
post-init writable state at two slides, and have the stub reapply the base-relative pointers plus
every slide-invariant (ctor-written) value, leaving dyld's binds alone — and run no ctors at all.
`depace/classify_x86.py` buckets every writable slot; `depace/mkdepace_x86_snap.py` bakes it.

It gets further than expected — the factory routes and the AU **instantiates** — but render
null-derefs. The classifier shows why: of the writable slots, **5,860 are per-run-varying heap
pointers** the constructors `malloc` and store in globals (one array is 1,331 pointers long),
alongside a 4.7 MB block of nondeterministic state. A static snapshot captures last run's heap
*addresses*, not live allocations, so those globals come up null (or stale) and the first walk
over them crashes. **The constructors must actually run** — there is no lossless shortcut.

## The unblock — ctor-replay pipeline, ready but for the ctor list

The full x86_64 ctor-replay pipeline is built and mechanically validated on Apple Silicon
(`depace/mkdepace_x86.py`): it bakes plaintext `__text`, statically routes the factory trampoline
(`e9 rel32`), and emits an x86-64 stub that applies the bss rebases then **calls the plug-in's own
constructors in order** — the direct analogue of the arm64 `mkdepace.py`. Smoke-tested with an
empty ctor list: facts derive correctly, `dlopen` succeeds, the factory routes
(`interface=0x…`), and it stops at exactly the same null-deref as the snapshot — i.e. everything
is correct and only the ctor list is missing.

That list is produced by running `capctors_frida.py` on a **native Intel macOS host** (no Rosetta;
Frida works there unchanged). The kit `intel_capture/capture_ctors.sh` does this for all seven
plug-ins and emits `ctors_<Name>.bin`. Back on the build machine, `depace/finish_x86.sh <Name>
ctors_<Name>.bin` runs the capture (via Rosetta), relocs, `mkdepace_x86.py`, `audrv` validation,
and `lipo`-joins the x86_64 slice with the finished arm64 slice into a universal `.component`.

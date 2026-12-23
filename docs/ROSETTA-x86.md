# x86_64 / Rosetta notes

The CEDAR plug-ins are fat `x86_64 arm64`. The arm64 slice de-PACEs end to end (see
[METHOD.md](METHOD.md)). **Both slices now de-PACE end to end — all seven plug-ins ship as
universal, license-free components that pass `auval` natively and under Rosetta, built entirely
on Apple Silicon with no Intel Mac.** This note records how the x86_64 slice got there: the wall
runtime constructor capture hits under Rosetta, the dead-ends that wall forced, and the static
recovery that went around it.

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
missing piece is the **ordered constructor list** (fact #3 in METHOD.md §3). The sections below
record why it cannot be *captured* at runtime under Rosetta — and the final section shows how it
is instead *recovered statically* from the decrypted image, which is what unblocked all seven.

## Why runtime constructor capture is blocked on Apple Silicon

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

## The unblock — static constructor recovery + lazy init (no Intel Mac)

The ctor list is not *captured* at runtime at all. It is **recovered statically** from the
decrypted image, and the init is **deferred** out of `dlopen`. Three pieces, all on Apple Silicon:

### 1. Static ctor recovery — `depace/static_ctors_x86.py`

The constructors are `__cxx_global_var_init` thunks: zero-xref functions the compiler emits in
contiguous runs. They are recoverable from the decrypted `__text` without ever watching them run:

1. **Prologue-scan** `__text` (`55 48 89 e5` / `endbr64`) → candidate function starts `F`.
2. **Subtract referenced code** — a capstone linear sweep of every `call`/`jmp` target.
3. **Subtract referenced data** — pointers into `__text` found in the decrypted data segments
   (vtables, dispatch tables; `__TEXT,__const` included). The captured bytes hold *slid* absolute
   pointers, so each value is tested both as-is and minus the capture base. What survives (`F`
   minus refcode minus refdata) is the zero-xref set.
4. **Group** into maximal consecutive-candidate runs.
5. **Find the `__cxa_atexit` wrapper structurally.** Trivial registration ctors are tiny
   `lea rdi,[rip]` + tail-`jmp WRAP` thunks; the common jump target is the wrapper. (PACE
   internalises `__cxa_atexit`, so it is not a `__stubs` entry — it has to be found by shape.)
6. **Keep runs with ≥ 8 anchored functions** (functions that call the wrapper), bounded to
   `[first..last anchored]`. The size gate drops the small false-positive runs (lone virtual
   methods, stray cleanup registrars) that a density gate lets through.

Precision-first by design: an **extra** non-ctor, called with null args as if it were a ctor,
null-derefs and crashes; a few **missing** non-critical ctors render fine. Validated by render,
not just by diffing a known list — so the method needs no ground truth and generalises across all
seven plug-ins (338–1467 ctors each; the counts differ because the plug-ins differ).

### 2. The decisive missing TU — `depace/find_reginit.py`

The crash that stalled the first attempt was not a missing entry in the main ctor list — it was a
separate **worker-thread registry-init translation unit** that the arm64 Frida capture happened to
arm but static scanning of the main init runs does not reach. Its object-ctor stamps framework
magics shared by all seven plug-ins; `find_reginit.py` locates that ctor by the magic immediate
and walks its callers up to the TU root. That root is **prepended** to the recovered ctor list.
Per plug-in: Declip `0x5410`, BladeEQ `0x3950`, Apex `0x2b50`, AdaptiveLimiter `0x2290`,
ForensicEnhance `0x3d50`, Debuzz `0x3710`, AutoDehiss `0x2710`.

### 3. Lazy init — `depace/mkdepace_x86_lazy.py`

The registry-init TU spins up `std::async`, which **deadlocks under dyld's loader lock** if run
from `__mod_init_func` during `dlopen`. So the stub runs nothing at load. `__mod_init_func` → a
`ret` in the cave; `__mod_term_func` → `ret` too (PACE's teardown must not run without PACE). The
factory trampoline is routed to a cave wrapper that, on the **first** factory call — guarded by the
factory self-pointer slot — applies the base-relative rebases, calls the init list (reginit TU
first, then the recovered ctors, all args zero), then tail-calls the real factory. First call pays
the init; every call after is a bare jump.

### One-shot — `depace/finish_x86_lazy.sh <Name> <subtype> <manuf>`

Thin x86 slice → `capdump` ×2 (decrypted text + the two-slide rebase delta — **not** for ctors) →
`mkrelocs` → bake decrypted `__text` into a plain binary → `find_reginit` → `static_ctors_x86` +
prepend reginit → `mkdepace_x86_lazy` → `lipo` with the finished arm64 slice → package from the
clean installed component shell, ad-hoc codesign, install, and `auval` on both arches. All seven
pass native and under Rosetta.

The native-Intel path (`intel_capture/capture_ctors.sh` + `depace/finish_x86.sh`) is kept as a
fallback and as the record of the route this replaced; it is no longer needed.

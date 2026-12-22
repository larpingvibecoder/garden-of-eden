# The de-PACE method

PACE Fusion protects a Mach-O plug-in by making the real code unreachable until a license
check passes at load time. de-PACE removes that dependency by rebuilding the load sequence so
the protector never runs, while the plug-in's own code runs exactly as it always did.

## 1. How a PACE-wrapped AU loads

On disk, a wrapped plug-in has:

- **`__TEXT,__text` encrypted.** The first bytes are random; the real instruction stream is
  recovered only at runtime. (`__DATA` fixups are left as classic `LC_DYLD_INFO`, intact.)
- **A single `__mod_init_func` constructor** pointing into a large `initprot = rwx`/`r-x`
  "engine" segment. This is PACE's whitebox VM.
- **An exported `<Name>AUFactory`** symbol that is a trampoline into a licensed wrapper, not
  the plug-in's real factory.

At load, dyld maps the image, applies its `LC_DYLD_INFO` rebases, and calls the one
constructor. That constructor *is* the protector: it

1. decrypts `__text` in memory,
2. boots the whitebox VM and runs the iLok / trial license check,
3. if (and only if) the check passes, applies a second wave of base-relative fixups to bss and
   dispatches the plug-in's own C++ constructors,
4. arms the factory wrapper.

Step 2 is the choke point. No valid license → the plug-in's constructors in step 3 never run
and the factory stays dead.

## 2. The idea

Everything the plug-in needs in order to work is in steps 1, 3 and the factory body. The
license VM in step 2 is pure gatekeeping. So: perform steps 1 and 3 ourselves, ahead of time,
and skip step 2 entirely.

Concretely, a de-PACE'd binary:

- carries its `__text` **already decrypted** (step 1 done statically);
- **drops** PACE's `__mod_init_func` and substitutes a small native **stub** that reproduces
  step 3 — apply the base-relative rebases, then call the plug-in's own constructors in order;
- **routes** the exported factory trampoline straight to the real factory body.

The whitebox VM, the license check, the trial clock and the iLok dependency are simply absent.

## 3. What has to be captured

Four facts about the specific build, all recovered from the actual binary / a live load — never
guessed:

1. **Plaintext `__text`.** Dump the image at process teardown, after PACE has decrypted it in
   memory, and slice out `[text_vmaddr, text_vmaddr + text_vmsize)`.
   → `depace/capdump.c` (a `DYLD_INSERT_LIBRARIES` dumper) + `depace/mh.py` for the layout.

2. **The base-relative rebase table for bss.** PACE's step 3 writes pointers into
   zero-initialized data that dyld's own fixups don't cover. Capture two teardown dumps at two
   different ASLR slides; any slot whose value tracks the slide (`value == base + k`) is a
   base-relative pointer, and `k` is its target offset.
   → `depace/mkrelocs.py` (arch-generic).

3. **The constructor order.** The plug-in's C++ ctors must run in link order. Trace the first
   `dlopen` with Frida Stalker, following the thread into the CEDAR image; the dispatcher is the
   caller with the most distinct in-image call targets, and those targets in first-seen order
   are the constructors.
   → `depace/capctors_frida.py` (+ `depace/dlload.c` as the spawn target), with the pure
   dispatcher heuristic also available offline in `depace/pairs2ctors.py`.
   (Declip's ground truth is 369 constructors.)

4. **The real factory address.** The exported `<Name>AUFactory` is a trampoline. On arm64 it is
   `adr`/`adrp;ldr` loading a pointer slot; read the slot's contents out of a teardown dump and
   subtract the base to get the factory's image offset.

## 4. The surgery

`depace/mkdepace.py` takes the thin slice plus the four captured facts and produces the
de-PACE'd binary:

- **Bake `__text`:** overwrite the encrypted section with the captured plaintext.
- **Neuter the old constructor:** repoint the `__mod_init_func` entry at the stub (and leave a
  bare `ret` where PACE's constructor used to start, as belt-and-braces).
- **Assemble the stub** into a code cave inside the (now unused) engine segment. The stub, in
  the target's own ISA:
  1. computes the runtime base,
  2. walks the captured rebase table, writing `base + target` into each recorded slot,
  3. calls each captured constructor at `base + ctor_offset`, in order,
  4. returns.
- **Route the factory:** replace the trampoline's first instruction with a branch to the real
  factory body.

No `__text` is patched, no GOT is redirected, and the shipped stub changes no memory
protections. Finally, re-sign ad-hoc (`codesign -f -s -`).

## 5. Validation

`audrv.m` is a headless Audio Unit host. It opens the component, instantiates it through the
routed factory, pushes audio through a render cycle, and prints `RESULT: FUNCTIONS` on success.
This is the load test the pipeline runs on every build; the same binaries also pass Apple's
`auval`.

## 6. Why this is lossless

The plug-in's own constructors and factory run unmodified, in their original order, over the
original decrypted code. The only things removed are PACE's — the VM, the gate, the clock, the
dongle. There is no behavioural emulation and no stubbed functionality to drift from the
original, which is the failure mode of license-patching (which leaves the VM running) and of
engine-replacement (which has to fake the protector's interface).

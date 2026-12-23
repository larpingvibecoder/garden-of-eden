#!/usr/bin/env python3
# Static recovery of the x86 __cxx_global_var_init constructor list for a CEDAR plugin.
#
# The ctors are never directly called (PACE's modinit VM-dispatches them) and the compiler emits
# them in CONTIGUOUS runs. Recovery:
#   1. prologue-scan __text -> function starts F
#   2. refcode = direct call/jmp targets ; refdata = data pointers into __text (vtable'd methods)
#   3. cand = F \ (refcode u refdata)                        (zero-xref functions)
#   4. runs = maximal spans of consecutive-F all-cand        (ctor block + flanking zero-xref noise)
#   5. ANCHOR on the C++ static-init machinery, found by symbol (not heuristic): name the
#      __cxa_atexit / __cxa_guard_* import stubs via the indirect symbol table, find the internal
#      wrapper functions that call them, then a ctor is a cand func that references that machinery
#      (directly or through a wrapper). Trivial registrations tail-jmp to the atexit wrapper; real
#      ctors call it; the flanking zero-xref noise never touches it.
#   6. for each run with >=1 anchored ctor, keep the cand funcs between its FIRST and LAST anchored
#      member (trims leading thunks and trailing large non-ctor functions).
#
#   python3 depace/static_ctors_x86.py <plain_x86> <capdir> <out_ctors.bin> [ground_truth.bin]
import sys, os, struct, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mh import MachO
import capstone
from collections import Counter

PLAIN, CAPDIR, OUT = sys.argv[1:4]
GT = sys.argv[4] if len(sys.argv) > 4 else None

mo = MachO(PLAIN); d = mo.d
tva, tsz, tfoff, _ = mo.sect[('__TEXT', '__text')]
LO, HI = tva, tva + tsz
text = bytes(d[tfoff:tfoff + tsz])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = False

# 1. prologue scan -> F
F = set(); i = 0
while i < tsz - 4:
    if text[i] == 0x55 and text[i+1] == 0x48 and text[i+2] == 0x89 and text[i+3] == 0xe5:
        F.add(LO + i)
    elif text[i] == 0xf3 and text[i+1] == 0x0f and text[i+2] == 0x1e and text[i+3] == 0xfa:
        F.add(LO + i)
    i += 1
Fs = sorted(F); Fidx = {f: k for k, f in enumerate(Fs)}
def nextF(f):
    k = Fidx[f]; return Fs[k+1] if k + 1 < len(Fs) else HI

# 2. refcode (full linear sweep)
refcode = set(); off = 0
while off < tsz:
    last = off
    for (a, sz, mn, op) in md.disasm_lite(text[off:], LO + off):
        last = (a - LO) + sz
        if mn == 'call' or (mn and mn[0] == 'j'):
            try:
                t = int(op, 16)
                if LO <= t < HI: refcode.add(t)
            except ValueError: pass
    off = last if last > off else off + 1

# 3. refdata = 8-aligned pointers into __text that live in DATA (vtables, func-ptr tables). Must
# include __TEXT,__const (vtables live there), so scan every decrypted segment but mask out the
# executable sections (__text/__stubs/__stub_helper) -- their code bytes are not pointers.
code_ranges = [(va, va + sz) for (sg, sn), (va, sz, fo, fl) in mo.sect.items()
               if sn in ('__text', '__stubs', '__stub_helper')]
def is_code(va):
    return any(a <= va < b for a, b in code_ranges)
# captured segment bytes hold SLID absolute pointers (capture base + image offset); read the base
# from the capdump manifest so a vtable entry to __text resolves to its image offset.
cbase = 0
mpath = os.path.join(CAPDIR, "manifest.txt")
if os.path.exists(mpath):
    for ln in open(mpath):
        if ln.startswith("base "): cbase = int(ln.split()[1], 16); break
refdata = set()
for sf in sorted(glob.glob(os.path.join(CAPDIR, "seg*.bin"))):
    name = os.path.basename(sf)
    segname = name.split("___", 1)[-1].rsplit(".", 1)[0] if "___" in name else None
    segva = next((s[1] for s in mo.segs if s[0] == "__" + segname), 0) if segname else 0
    b = open(sf, "rb").read()
    for k in range(0, len(b) - 8, 8):
        if is_code(segva + k): continue
        v = struct.unpack_from("<Q", b, k)[0]
        if LO <= v < HI: refdata.add(v)                     # unslid / offset-stored
        if cbase and cbase + LO <= v < cbase + HI: refdata.add(v - cbase)   # slid absolute
cand = set(f for f in Fs if f not in refcode and f not in refdata)
print("F=%d refcode=%d refdata=%d cand=%d" % (len(Fs), len(refcode), len(refdata), len(cand)))

# 4. runs
runs = []; cur = []
for f in Fs:
    if f in cand: cur.append(f)
    else:
        if cur: runs.append(cur); cur = []
if cur: runs.append(cur)

# 5. find the atexit/registration wrapper by its STRUCTURAL callers: a trivial static registration
# is a tiny function that loads the dtor pointer (`lea rdi,[rip+..]`) and tail-`jmp`s to the wrapper
# (__cxa_atexit(dtor,0,dso)). The common tail-jmp target of those thunks is the wrapper; real ctors
# then reach the same wrapper by call or jmp, and only ctors do.
thunk = Counter()
for f in Fs:
    ins = list(md.disasm(text[f-LO:min(nextF(f), f+80)-LO], f))
    if not ins or len(ins) > 12: continue
    if any(x.mnemonic == 'lea' and x.op_str.startswith('rdi') for x in ins):
        last = ins[-1]
        if last.mnemonic == 'jmp' and last.op_str.startswith('0x'):
            t = int(last.op_str, 16)
            if LO <= t < HI: thunk[t] += 1
anchor = thunk.most_common(1)[0][0]
print("atexit wrapper = 0x%x  (%d registration thunks tail-jmp to it)" % (anchor, thunk[anchor]))

def refs(f):
    end = min(nextF(f), f + 6000); out = set()
    for (a, sz, mn, op) in md.disasm_lite(text[f-LO:end-LO], f):
        if mn == 'call' or (mn and mn[0] == 'j'):
            try:
                t = int(op, 16)
                if LO <= t < HI: out.add(t)
            except ValueError: pass
    return out
anchored = set(f for f in cand if anchor in refs(f))

# 6. a real static-init block is a LARGE run with MANY dtor registrations; keep only runs with
# >=MINANCH anchored funcs, bounded to [first anchored, last anchored]. This is deliberately
# precision-first: an EXTRA non-ctor called as a ctor crashes, while missing a few non-critical
# ctors (trivial atexit thunks, lone initializers) renders fine -- verified by render. The flanking
# false positives all sit in short runs, so the size gate removes them.
MINANCH = 8
keep = []
for r in runs:
    pos = [i for i, f in enumerate(r) if f in anchored]
    if len(pos) < MINANCH: continue
    keep.extend(r[pos[0]:pos[-1] + 1])
out = sorted(set(keep))
with open(OUT, "wb") as fo:
    for f in out: fo.write(struct.pack("<Q", f))
print("anchored=%d  emitted %d ctors -> %s" % (len(anchored), len(out), OUT))

if GT:
    raw = open(GT, "rb").read()
    gt = set(struct.unpack_from("<Q", raw, k)[0] for k in range(0, len(raw), 8))
    em = set(out)
    missing = sorted(gt - em); extra = sorted(em - gt)
    print("vs GT(%d): recall %d/%d | missing %d %s | extra %d %s" %
          (len(gt), len(gt & em), len(gt), len(missing), [hex(x) for x in missing[:8]],
           len(extra), [hex(x) for x in extra[:8]]))

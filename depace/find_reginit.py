#!/usr/bin/env python3 -I
# Generic finder for the CEDAR x86 registry-initializer TU root (the "0x5410" for Declip), which
# capctors_ih misses because it runs on a worker thread. Method: the registry object ctor sets two
# framework magic words [obj+0x70]=0x32aaaba7 and [obj+0xb0]=0x3cb0b1bb (shared across all 7 CEDAR
# plugins). Locate that ctor by the magic immediates, then walk callers upward (through thunks) to
# the function with no direct caller = the TU initializer that PACE's modinit dispatches.
#   python3 -I depace/find_reginit.py <plain_or_thin_x86>   (VA==fileoffset baked plaintext preferred)
import struct, sys, os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from mh import MachO
BIN=sys.argv[1]
mo=MachO(BIN); d=mo.d
tva,tsz,tfoff,_=mo.sect[('__TEXT','__text')]
# VA==fileoffset in the baked plain binary; fall back to va2off otherwise
def off(va): return va if d[va:va+1] else mo.va2off(va)
LO,HI=tva,tva+tsz
MAG1=b"\xa7\xab\xaa\x32"; MAG2=b"\xbb\xb1\xb0\x3c"
def find_imm(mag):
    out=[];i=LO
    while True:
        j=d.find(mag,i,HI)
        if j<0: break
        out.append(j); i=j+1
    return out
m1=find_imm(MAG1); m2=find_imm(MAG2)
print("magic 0x32aaaba7 @",[hex(x) for x in m1[:8]])
print("magic 0x3cb0b1bb @",[hex(x) for x in m2[:8]])
def fstart(a):
    for x in range(a,max(LO,a-0x6000),-1):
        if d[x]==0x55 and d[x+1]==0x48 and d[x+2]==0x89 and d[x+3]==0xe5: return x
    return None
# obj-ctor = the function containing BOTH magics (closest fstart below the first magic)
ctor=fstart(m1[0]) if m1 else None
print("obj-ctor (fstart below magic1) =",hex(ctor) if ctor else None)
def callers(tgt):
    out=[];i=LO
    while i<HI-5:
        if d[i] in (0xe8,0xe9):
            rel=struct.unpack_from("<i",d,i+1)[0]; t=(i+5+rel)&0xffffffffffffffff
            if t==tgt: out.append((i,'call' if d[i]==0xe8 else 'jmp'))
        i+=1
    return out
def is_thunk(fs):
    # push rbp; mov rbp,rsp; pop rbp; jmp rel32  => 55 48 89 e5 5d e9
    return d[fs:fs+6]==b"\x55\x48\x89\xe5\x5d\xe9"
# walk up: at each level, find callers of the current function; follow the first; stop at no-caller root
cur=ctor; chain=[hex(cur)]; root=None
for _ in range(12):
    cl=callers(cur)
    if not cl: root=cur; break
    site=cl[0][0]; fs=fstart(site)
    if fs is None: root=cur; break
    chain.append("<-%s(site %s)"%(hex(fs),hex(site)))
    cur=fs
print("chain:"," ".join(chain))
print("REGINIT ROOT =",hex(root) if root else "NOT FOUND (has callers / loop)")

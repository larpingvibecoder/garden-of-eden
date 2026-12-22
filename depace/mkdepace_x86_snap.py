#!/usr/bin/env python3 -I
# Ctor-free x86_64 de-PACE. Bake plaintext __text; __mod_init_func -> stub that applies the
# base-relative reloc table + writes verbatim (slide-invariant ctor) data, then returns. No ctors.
# Tables are placed at FIXED image offsets in the engine cave and addressed as base+imm32 (no
# rip-relative forward refs, which don't survive raw-.text extraction).
import struct, sys, os, pickle, subprocess, tempfile
sys.path.insert(0,"depace"); from mh import MachO

THIN=sys.argv[1]; CAPDIR=sys.argv[2]; PKL=sys.argv[3]; OUT=sys.argv[4]
TEXT_VA=0x5040; TEXT_SZ=0x1ccae20
MODINIT_FOFF=0x21b1cc8; MODINIT_VA=0x21b1cc8
STUB_VA=0x2690000; STUB_FOFF=0x2270000; STUB_CAP=0x470000
TBL_OFF=0x1000                                   # tables start this far into the cave

mo=MachO(THIN); d=bytearray(mo.d)
T=pickle.load(open(PKL,"rb"))
reloc=[(s,t) for (s,t) in T["reloc"] if s!=MODINIT_VA]
verb =[(s,v) for (s,v) in T["verbatim"] if s!=MODINIT_VA]
NREB=len(reloc); NVERB=len(verb)
print("factory slot 0x2b04000 in reloc:", any(s==0x2b04000 for s,_ in reloc))

RELOC_IMGOFF = STUB_VA + TBL_OFF
VERB_IMGOFF  = RELOC_IMGOFF + NREB*16
tbl_end = (VERB_IMGOFF - STUB_VA) + NVERB*16
assert tbl_end <= STUB_CAP, "tables overflow cave: %#x > %#x"%(tbl_end,STUB_CAP)

# 1) bake plaintext __text
seg0=open(CAPDIR+"/seg00___TEXT.bin","rb").read()
d[TEXT_VA:TEXT_VA+TEXT_SZ]=seg0[TEXT_VA:TEXT_VA+TEXT_SZ]

# 2) assemble stub CODE ONLY (tables addressed via base+imm32)
asm=f""".intel_syntax noprefix
.text
.globl _depace_stub
.p2align 4
_depace_stub:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    lea rax, [rip+_depace_stub]
    mov rbx, {STUB_VA}
    sub rax, rbx
    mov r12, rax                 # r12 = runtime base
    lea r13, [r12 + {RELOC_IMGOFF}]
    mov r14, {NREB}
Lreb:
    test r14, r14
    jz Lreb_done
    mov r8, [r13]
    mov r9, [r13+8]
    add r9, r12
    mov [r12+r8], r9
    add r13, 16
    dec r14
    jmp Lreb
Lreb_done:
    lea r13, [r12 + {VERB_IMGOFF}]
    mov r14, {NVERB}
Lver:
    test r14, r14
    jz Lver_done
    mov r8, [r13]
    mov r9, [r13+8]
    mov [r12+r8], r9
    add r13, 16
    dec r14
    jmp Lver
Lver_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"""
with tempfile.TemporaryDirectory() as td:
    sp=os.path.join(td,"s.s"); op=os.path.join(td,"s.o"); open(sp,"w").write(asm)
    subprocess.run(["xcrun","clang","-arch","x86_64","-c",sp,"-o",op],check=True)
    o=open(op,"rb").read(); nc=struct.unpack_from("<I",o,16)[0]; off=32; code=None
    for _ in range(nc):
        cmd,sz=struct.unpack_from("<II",o,off)
        if cmd==0x19:
            nse=struct.unpack_from("<I",o,off+64)[0]; so=off+72
            for _ in range(nse):
                sn=o[so:so+16].split(b'\0')[0].decode(); sa,ssz=struct.unpack_from("<QQ",o,so+32); soff=struct.unpack_from("<I",o,so+48)[0]
                if sn=="__text": code=o[soff:soff+ssz]
                so+=80
        off+=sz
assert code and len(code)<=TBL_OFF, "stub code %s > TBL_OFF %#x"%(len(code) if code else None,TBL_OFF)
print("stub code: %d bytes (head %s)"%(len(code),code[:8].hex()))

# 3) lay out cave: code @STUB_FOFF, reloc @+TBL_OFF, verb after
d[STUB_FOFF:STUB_FOFF+len(code)]=code
rb=b"".join(struct.pack("<QQ",s,t) for s,t in reloc)
vb=b"".join(struct.pack("<QQ",s,v) for s,v in verb)
d[STUB_FOFF+TBL_OFF:STUB_FOFF+TBL_OFF+len(rb)]=rb
d[STUB_FOFF+(VERB_IMGOFF-STUB_VA):STUB_FOFF+(VERB_IMGOFF-STUB_VA)+len(vb)]=vb

# 4) point modinit at stub
struct.pack_into("<Q",d,MODINIT_FOFF,STUB_VA)
open(OUT,"wb").write(d)
subprocess.run(["codesign","-f","-s","-",OUT],check=True)
print("NREB=%d NVERB=%d reloc@%#x verb@%#x caveuse=%#x -> %s"%(NREB,NVERB,RELOC_IMGOFF,VERB_IMGOFF,tbl_end,OUT))

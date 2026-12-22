#!/usr/bin/env python3 -I
# x86_64 de-PACE stub baker (ctor-replay), the x86 sibling of mkdepace.py. Bakes plaintext __text,
# statically routes the exported factory trampoline to the real factory body, and points
# __mod_init_func at a stub that: applies the base-relative bss rebases, then calls the plugin's
# own ctors in order, then returns. No PACE, no GOT redirect, no mprotect. Per-plugin facts
# (text/modinit/cave/factory) are DERIVED from the thin slice + a capdump capture, so it is generic
# across the CEDAR set.
#
#   python3 -I depace/mkdepace_x86.py <PluginName> <thin_x86> <capdir> <relocs.bin> <ctors.bin|-> <out>
import struct, sys, os, subprocess, tempfile
sys.path.insert(0,"depace"); from mh import MachO

PLUGIN, THIN, CAPDIR, RELOCS, CTORS, OUT = sys.argv[1:7]
TBL_OFF=0x1000
mo=MachO(THIN); d=bytearray(mo.d)

# ---- derive per-plugin facts ----
tva,tsz,tfoff,_=mo.sect[('__TEXT','__text')]
mva,msz,mfoff,_=mo.sect[('__DATA','__mod_init_func')]
# stub cave = the large initprot-5 __DATA engine segment
cave=[(va,vs,fo) for (n,va,vs,fo,fsz,mp,ip,fl) in mo.segs if n=="__DATA" and ip==5]
assert cave, "no initprot-5 __DATA engine segment (cave) found"
STUB_VA,STUB_CAP,STUB_FOFF=max(cave,key=lambda x:x[1])
# factory: exported _<Plugin>AUFactory -> trampoline -> pointer slot -> *(slot)@capture
def base_of(capdir):
    for ln in open(capdir+"/manifest.txt"):
        p=ln.split()
        if p and p[0]=="base": return int(p[1],16)
def cap_u64(capdir, va):
    base=base_of(capdir); segs=[]
    for ln in open(capdir+"/manifest.txt"):
        p=ln.split()
        if p and p[0]=="seg":
            kv=dict(x.split("=") for x in p[2:]); segs.append((int(p[1]),kv["name"],int(kv["vmaddr"],16),int(kv["vmsize"],16)))
    for idx,name,sva,svs in segs:
        if sva<=va<sva+svs:
            b=open("%s/seg%02d_%s.bin"%(capdir,idx,name),"rb").read()
            return struct.unpack_from("<Q",b,va-sva)[0], base
    raise ValueError("va %#x not in capture"%va)
symname=PLUGIN+"AUFactory"
tramp_va=None
for cmd,sz,off in mo._lc:
    if cmd==0x2:
        symoff,nsyms,stroff,strsz=struct.unpack_from("<IIII",d,off+8)
        for i in range(nsyms):
            o=symoff+i*16; strx=struct.unpack_from("<I",d,o)[0]; val=struct.unpack_from("<Q",d,o+8)[0]
            end=d.index(b'\0',stroff+strx); nm=d[stroff+strx:end].decode(errors="replace")
            if nm.lstrip("_")==symname: tramp_va=val
assert tramp_va is not None, "factory symbol _%s not found"%symname
tramp=mo.read_va(tramp_va,8)
assert tramp[0]==0xff and tramp[1]==0x25, "factory trampoline not ff25 jmp[rip]: %s"%tramp.hex()
disp=struct.unpack_from("<i",tramp,2)[0]; slot=tramp_va+6+disp
fac_abs,cbase=cap_u64(CAPDIR,slot); FACTORY_OFF=fac_abs-cbase
tramp_foff=mo.va2off(tramp_va)
print("facts: text va=%#x sz=%#x | modinit foff=%#x | cave va=%#x foff=%#x cap=%#x"%(tva,tsz,mfoff,STUB_VA,STUB_FOFF,STUB_CAP))
print("       factory _%s tramp va=%#x -> slot %#x -> factory off %#x"%(symname,tramp_va,slot,FACTORY_OFF))

# ---- tables ----
rk=open(RELOCS,"rb").read()
reloc=[(struct.unpack_from("<QQQ",rk,i*24)[0], struct.unpack_from("<QQQ",rk,i*24)[2]) for i in range(len(rk)//24)]
if CTORS=="-" or not os.path.exists(CTORS): ctors=[]
else:
    ck=open(CTORS,"rb").read(); ctors=[struct.unpack_from("<Q",ck,i*8)[0] for i in range(len(ck)//8)]
NREB=len(reloc); NCTOR=len(ctors)
RELOC_IMGOFF=STUB_VA+TBL_OFF; CTOR_IMGOFF=RELOC_IMGOFF+NREB*16
cave_use=(CTOR_IMGOFF-STUB_VA)+NCTOR*8
assert cave_use<=STUB_CAP, "cave overflow %#x>%#x"%(cave_use,STUB_CAP)

# ---- 1) bake plaintext __text ----
seg0=open(CAPDIR+"/seg00___TEXT.bin","rb").read()
d[tfoff:tfoff+tsz]=seg0[tva:tva+tsz]

# ---- 2) route factory trampoline: e9 rel32 + nop ----
rel32=(FACTORY_OFF-(tramp_va+5))&0xffffffff
d[tramp_foff:tramp_foff+6]=b"\xe9"+struct.pack("<I",rel32)+b"\x90"

# ---- 3) assemble stub (code only; tables addressed base+imm32) ----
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
    push r15
    sub rsp, 0x28
    mov [rsp], rdi
    mov [rsp+8], rsi
    mov [rsp+0x10], rdx
    mov [rsp+0x18], rcx
    mov [rsp+0x20], r8
    lea rax, [rip+_depace_stub]
    mov rbx, {STUB_VA}
    sub rax, rbx
    mov r12, rax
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
    lea r13, [r12 + {CTOR_IMGOFF}]
    mov r14, {NCTOR}
Lcto:
    test r14, r14
    jz Lcto_done
    mov rax, [r13]
    add rax, r12
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    mov rdx, [rsp+0x10]
    mov rcx, [rsp+0x18]
    mov r8, [rsp+0x20]
    call rax
    add r13, 8
    dec r14
    jmp Lcto
Lcto_done:
    add rsp, 0x28
    pop r15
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
                sn=o[so:so+16].split(b'\0')[0].decode(); soff=struct.unpack_from("<I",o,so+48)[0]; ssz=struct.unpack_from("<Q",o,so+40)[0]
                if sn=="__text": code=o[soff:soff+ssz]
                so+=80
        off+=sz
assert code and len(code)<=TBL_OFF, "stub code %s>%#x"%(len(code) if code else None,TBL_OFF)

# ---- 4) lay out cave + modinit ----
d[STUB_FOFF:STUB_FOFF+len(code)]=code
rb=b"".join(struct.pack("<QQ",s,t) for s,t in reloc)
cb=b"".join(struct.pack("<Q",c) for c in ctors)
d[STUB_FOFF+TBL_OFF:STUB_FOFF+TBL_OFF+len(rb)]=rb
d[STUB_FOFF+(CTOR_IMGOFF-STUB_VA):STUB_FOFF+(CTOR_IMGOFF-STUB_VA)+len(cb)]=cb
struct.pack_into("<Q",d,mfoff,STUB_VA)
open(OUT,"wb").write(d)
subprocess.run(["codesign","-f","-s","-",OUT],check=True)
print("NREB=%d NCTOR=%d stub=%dB cave_use=%#x -> %s"%(NREB,NCTOR,len(code),cave_use,OUT))

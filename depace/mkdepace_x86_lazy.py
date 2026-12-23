#!/usr/bin/env python3 -I
# x86_64 de-PACE baker, LAZY-INIT variant. Unlike mkdepace_x86.py (which runs the ctor replay in
# __mod_init_func, during dlopen), this defers ALL init to the FIRST factory call, because the x86
# registry initializer (0x5410: scheduler + its std::async population) crashes under dyld's loader
# lock if run during dlopen. The exported factory trampoline is routed to a cave wrapper that, once,
# applies the base-relative rebases + calls the init list (0x5410 first, then the plugin ctors),
# then tail-calls the real factory. __mod_init_func is pointed at a bare ret.
#
#   python3 -I depace/mkdepace_x86_lazy.py <PluginName> <thin_x86> <capdir> <relocs.bin> <ctors_with_0x5410_first.bin> <out>
import struct, sys, os, subprocess, tempfile
sys.path.insert(0,"depace"); from mh import MachO

PLUGIN, THIN, CAPDIR, RELOCS, CTORS, OUT = sys.argv[1:7]
TBL_OFF=0x1000
mo=MachO(THIN); d=bytearray(mo.d)

tva,tsz,tfoff,_=mo.sect[('__TEXT','__text')]
mva,msz,mfoff,_=mo.sect[('__DATA','__mod_init_func')]
# __mod_term_func may live in any segment (__DATA / __PBS_DATA / ...) -> find by section name
term=next((mo.sect[k] for k in mo.sect if k[1]=='__mod_term_func'), None)  # PACE term tramp -> ret
# cave = the largest initprot-5 engine segment that is NOT __TEXT (__TEXT is at va 0); its name
# varies per plugin (Declip: a 2nd __DATA; BladeEQ: __PBS_TEXT).
cave=[(va,vs,fo) for (n,va,vs,fo,fsz,mp,ip,fl) in mo.segs if ip==5 and va>0]
assert cave, "no initprot-5 engine segment (cave) found"
STUB_VA,STUB_CAP,STUB_FOFF=max(cave,key=lambda x:x[1])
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
GUARD_VA=slot                 # the factory self-ptr slot IS the init-once guard (rw, read by factory/Open)
fac_abs,cbase=cap_u64(CAPDIR,slot); FACTORY_OFF=fac_abs-cbase
tramp_foff=mo.va2off(tramp_va)

# tables
rk=open(RELOCS,"rb").read()
reloc=[(struct.unpack_from("<QQQ",rk,i*24)[0], struct.unpack_from("<QQQ",rk,i*24)[2]) for i in range(len(rk)//24)]
ck=open(CTORS,"rb").read(); ctors=[struct.unpack_from("<Q",ck,i*8)[0] for i in range(len(ck)//8)]
NREB=len(reloc); NCTOR=len(ctors)
RELOC_IMGOFF=STUB_VA+TBL_OFF; CTOR_IMGOFF=RELOC_IMGOFF+NREB*16
cave_use=(CTOR_IMGOFF-STUB_VA)+NCTOR*8
assert cave_use<=STUB_CAP, "cave overflow %#x>%#x"%(cave_use,STUB_CAP)
# layout inside the cave code region: _modinit_ret @ STUB_VA, _lazy_factory @ STUB_VA+16
WRAP_VA=STUB_VA+16

print("facts: text va=%#x sz=%#x | modinit foff=%#x | cave va=%#x foff=%#x cap=%#x"%(tva,tsz,mfoff,STUB_VA,STUB_FOFF,STUB_CAP))
print("       factory _%s tramp va=%#x -> slot %#x -> factory off %#x"%(symname,tramp_va,slot,FACTORY_OFF))
print("       wrapper va=%#x  modinit_ret va=%#x  guard va=%#x"%(WRAP_VA,STUB_VA,GUARD_VA))

# 1) bake plaintext __text
seg0=open(CAPDIR+"/seg00___TEXT.bin","rb").read()
d[tfoff:tfoff+tsz]=seg0[tva:tva+tsz]

# 2) route factory trampoline -> wrapper (e9 rel32 + nop)
rel32=(WRAP_VA-(tramp_va+5))&0xffffffff
d[tramp_foff:tramp_foff+6]=b"\xe9"+struct.pack("<I",rel32)+b"\x90"

# 3) assemble modinit-ret + lazy wrapper
asm=f""".intel_syntax noprefix
.text
.globl _modinit_ret
_modinit_ret:
    ret
.p2align 4
.globl _lazy_factory
_lazy_factory:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi                         # save desc (factory arg); 7 pushes -> 16-aligned
    lea rax, [rip+_lazy_factory]
    mov rbx, {WRAP_VA}
    sub rax, rbx
    mov r15, rax                     # r15 = base
    lea r12, [r15 + {FACTORY_OFF}]    # r12 = real factory (callee-saved; survives ctor calls)
    # guard == factory self-pointer slot: if slot already holds real factory, init is done
    mov rax, r15
    add rax, {GUARD_VA}
    cmp qword ptr [rax], r12
    je Ldone
    # --- first call: apply rebases ---
    lea r13, [r15 + {RELOC_IMGOFF}]
    mov r14, {NREB}
Lreb:
    test r14, r14
    jz Lreb_done
    mov r8, [r13]
    mov r9, [r13+8]
    add r9, r15
    mov [r15+r8], r9
    add r13, 16
    dec r14
    jmp Lreb
Lreb_done:
    # set slot = real factory (serves as guard AND the factory self-pointer readers expect)
    mov rax, r15
    add rax, {GUARD_VA}
    mov [rax], r12
    # --- call init list (0x5410 first, then ctors), all args zero ---
    lea r13, [r15 + {CTOR_IMGOFF}]
    mov r14, {NCTOR}
Lcto:
    test r14, r14
    jz Lcto_done
    mov rax, [r13]
    add rax, r15
    xor edi, edi
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    call rax
    add r13, 8
    dec r14
    jmp Lcto
Lcto_done:
Ldone:
    pop rdi                          # restore desc
    mov rax, r12                     # real factory (r12 survives; read before pop)
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    jmp rax                          # tail-call real factory (rdi=desc; host retaddr stays)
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
# sanity: _lazy_factory must be at offset 16 (ret + pad)
assert code[0]==0xc3, "modinit_ret not 0xc3 at offset 0"

# 4) lay out cave + modinit + guard
d[STUB_FOFF:STUB_FOFF+len(code)]=code
rb=b"".join(struct.pack("<QQ",s,t) for s,t in reloc)
cb=b"".join(struct.pack("<Q",c) for c in ctors)
d[STUB_FOFF+TBL_OFF:STUB_FOFF+TBL_OFF+len(rb)]=rb
d[STUB_FOFF+(CTOR_IMGOFF-STUB_VA):STUB_FOFF+(CTOR_IMGOFF-STUB_VA)+len(cb)]=cb
struct.pack_into("<Q",d,mfoff,STUB_VA)        # modinit -> _modinit_ret
# neutralize every __mod_term_func entry (PACE term tramp -> ret) so dyld's at-exit teardown
# does not call PACE engine term code without PACE initialized.
if term:
    tva2,tsz2,tfoff2,_=term
    for i in range(tsz2//8): struct.pack_into("<Q",d,tfoff2+i*8,STUB_VA)
    print("neutralized __mod_term_func: %d entr%s -> ret"%(tsz2//8,"y" if tsz2//8==1 else "ies"))
# NOTE: slot GUARD_VA is left at its original value; it differs from base+FACTORY_OFF so the
# wrapper's guard triggers on the first call, then sets it to the real factory pointer.
open(OUT,"wb").write(d)
subprocess.run(["codesign","-f","-s","-",OUT],check=True)
print("NREB=%d NCTOR=%d (reginit %#x first) stub=%dB cave_use=%#x -> %s"%(NREB,NCTOR,ctors[0],len(code),cave_use,OUT))

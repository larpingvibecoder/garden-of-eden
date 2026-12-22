#!/usr/bin/env python3 -I
# Generic de-PACE stub baker. Matches the proven CEDARDeclip_depace stub EXACTLY:
# prologue -> compute runtime base -> apply base-relative rebases -> run ctors -> epilogue.
# No GOT redirect / mprotect (the shipped artifact has none). Env:
#   SRC (base: plaintext __text + routed factory + modinit cleared), OUT,
#   RELOCS (file of (s,1,v) u64 triples), CTORS (file of u64 base-rel offsets),
#   STUB_VA, STUB_FOFF, STUB_CAP, MODINIT_FOFF (default Declip values).
import struct, subprocess, os, tempfile
def H(n,d): return int(os.environ.get(n,d),0)
SRC=os.environ["SRC"]; OUT=os.environ["OUT"]
RELOCS=os.environ["RELOCS"]; CTORS=os.environ.get("CTORS","dumps/ctors.bin")
STUB_VA=H("STUB_VA","0x2244000"); STUB_FOFF=H("STUB_FOFF","0x1cfc000"); STUB_CAP=H("STUB_CAP","0x3d4000")
MODINIT_FOFF=H("MODINIT_FOFF","0x1c30598")
k1=open(RELOCS,"rb").read(); rebases=[(struct.unpack_from("<QQQ",k1,i*24)[0],struct.unpack_from("<QQQ",k1,i*24)[2]) for i in range(len(k1)//24)]
cb=open(CTORS,"rb").read(); ctors=[struct.unpack_from("<Q",cb,i*8)[0] for i in range(len(cb)//8)]
NREB=len(rebases); NCTOR=len(ctors)
assert NREB<(1<<16) and NCTOR<(1<<16), "tables too big for movz (NREB=%d NCTOR=%d)"%(NREB,NCTOR)
asm=f"""
.text
.globl _depace_stub
.p2align 2
_depace_stub:
    stp x29,x30,[sp,#-0x60]!
    mov x29,sp
    stp x19,x20,[sp,#0x10]
    stp x21,x22,[sp,#0x20]
    stp x23,x24,[sp,#0x30]
    stp x0,x1,[sp,#0x40]
    str x2,[sp,#0x50]
    adr x19,_depace_stub
    movz x20,#{STUB_VA&0xffff}
    movk x20,#{(STUB_VA>>16)&0xffff},lsl #16
    sub x19,x19,x20
    adr x21,_rebase_table
    movz x23,#{NREB&0xffff}
Lreb:
    cbz x23,Lreb_done
    ldr x9,[x21],#8
    ldr x10,[x21],#8
    add x10,x19,x10
    str x10,[x19,x9]
    sub x23,x23,#1
    b Lreb
Lreb_done:
    adr x22,_ctor_table
    movz x24,#{NCTOR&0xffff}
Lcto:
    cbz x24,Lcto_done
    ldr x9,[x22],#8
    add x9,x19,x9
    ldp x0,x1,[sp,#0x40]
    ldr x2,[sp,#0x50]
    blr x9
    sub x24,x24,#1
    b Lcto
Lcto_done:
    ldp x23,x24,[sp,#0x30]
    ldp x21,x22,[sp,#0x20]
    ldp x19,x20,[sp,#0x10]
    ldp x29,x30,[sp],#0x60
    ret
.p2align 3
_rebase_table:
"""
asm+="".join("    .quad 0x%x, 0x%x\n"%(s,v) for s,v in rebases)
asm+="_ctor_table:\n"+"".join("    .quad 0x%x\n"%c for c in ctors)
with tempfile.TemporaryDirectory() as td:
    sp=os.path.join(td,"s.s"); op=os.path.join(td,"s.o"); open(sp,"w").write(asm)
    subprocess.run(["xcrun","clang","-arch","arm64","-c",sp,"-o",op],check=True)
    o=open(op,"rb").read(); nc=struct.unpack_from("<I",o,16)[0]; off=32; blob=None
    for _ in range(nc):
        cmd,sz=struct.unpack_from("<II",o,off)
        if cmd==0x19:
            nse=struct.unpack_from("<I",o,off+64)[0]; so=off+72
            for _ in range(nse):
                sn=o[so:so+16].split(b'\0')[0].decode(); sa,ssz=struct.unpack_from("<QQ",o,so+32); soff=struct.unpack_from("<I",o,so+48)[0]
                if sn=="__text": blob=o[soff:soff+ssz]
                so+=80
        off+=sz
assert blob and len(blob)<=STUB_CAP,"blob=%s cap=%#x"%(len(blob) if blob else None,STUB_CAP)
d=bytearray(open(SRC,"rb").read()); d[STUB_FOFF:STUB_FOFF+len(blob)]=blob
struct.pack_into("<Q",d,MODINIT_FOFF,STUB_VA); open(OUT,"wb").write(d)
subprocess.run(["codesign","-f","-s","-",OUT],check=True)
print("NREB=%d NCTOR=%d blob=%d -> %s"%(NREB,NCTOR,len(blob),OUT))

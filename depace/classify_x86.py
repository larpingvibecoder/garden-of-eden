#!/usr/bin/env python3 -I
# Classify every writable-segment slot of the x86_64 slice for ctor-free snapshot restore.
# Buckets: RELOC (base-relative in-image ptr), BIND (dyld external, leave alone), VERBATIM
# (ctor-written non-ptr data), NOACTION (unchanged from on-disk/zero), ANOMALOUS (varies across
# runs, not base-relative, not a bind -> heap pointer / nondeterministic -> the risk to measure).
import struct, sys, os
sys.path.insert(0, "depace")
from mh import MachO

thin = sys.argv[1]; dA = sys.argv[2]; dB = sys.argv[3]
mo = MachO(thin)
IMGSZ = max(va+vs for _,va,vs,*_ in mo.segs)

def manifest(d):
    m={"segs":[]}
    for ln in open(d+"/manifest.txt"):
        p=ln.split()
        if not p: continue
        if p[0]=="slide": m["slide"]=int(p[1],16)
        elif p[0]=="base": m["base"]=int(p[1],16)
        elif p[0]=="seg":
            kv=dict(x.split("=") for x in p[2:])
            m["segs"].append((int(p[1]),kv["name"],int(kv["vmaddr"],16),int(kv["vmsize"],16),
                              int(kv["filesize"],16),int(kv["initprot"])))
    return m
A,B=manifest(dA),manifest(dB)
baseA,baseB=A["base"],B["base"]; delta=baseB-baseA
print("baseA=%#x baseB=%#x delta=%#x IMGSZ=%#x"%(baseA,baseB,delta,IMGSZ))

# ---- parse LC_DYLD_INFO bind streams -> set of bound slot VAs ----
d=mo.d
LC_DYLD_INFO=0x22; LC_DYLD_INFO_ONLY=0x80000022; LC_DYLD_CHAINED_FIXUPS=0x80000034
dinfo=None; chained=False
for cmd,sz,off in mo._lc:
    if cmd in (LC_DYLD_INFO,LC_DYLD_INFO_ONLY):
        reb_off,reb_sz,bind_off,bind_sz,wk_off,wk_sz,lz_off,lz_sz=struct.unpack_from("<IIIIIIII",d,off+8)
        dinfo=(bind_off,bind_sz,wk_off,wk_sz,lz_off,lz_sz)
    elif cmd==LC_DYLD_CHAINED_FIXUPS: chained=True
print("fixups: LC_DYLD_INFO=%s chained=%s"%(bool(dinfo),chained))
segvm=[va for _,va,vs,fo,fsz,mp,ip,fl in mo.segs]
def uleb(b,i):
    r=0;s=0
    while True:
        c=b[i];i+=1;r|=(c&0x7f)<<s
        if not (c&0x80):break
        s+=7
    return r,i
bind_vas=set()
def walk_bind(b,o,n):
    i=o;end=o+n;segidx=0;addr=0
    while i<end:
        c=b[i];op=c&0xF0;imm=c&0x0F;i+=1
        if op==0x00: pass
        elif op==0x10: pass
        elif op==0x20: _,i=uleb(b,i)
        elif op==0x30: pass
        elif op==0x40:
            # SET_SYMBOL_TRAILING_FLAGS_IMM: cstring + skip
            while b[i]!=0: i+=1
            i+=1
        elif op==0x50: pass
        elif op==0x60: _,i=uleb(b,i)
        elif op==0x70:
            segidx=imm; off,i=uleb(b,i); addr=segvm[segidx]+off
        elif op==0x80: a,i=uleb(b,i); addr+=a
        elif op==0x90: bind_vas.add(addr); addr+=8
        elif op==0xA0: bind_vas.add(addr); a,i=uleb(b,i); addr+=8+a
        elif op==0xB0: bind_vas.add(addr); addr+=8+imm*8
        elif op==0xC0:
            cnt,i=uleb(b,i); skip,i=uleb(b,i)
            for _ in range(cnt): bind_vas.add(addr); addr+=8+skip
        else: raise ValueError("bind op %#x @%#x"%(op,i-1))
if dinfo:
    bo,bs,wo,ws,lo,ls=dinfo
    if bs: walk_bind(d,bo,bs)
    if ws: walk_bind(d,wo,ws)
    if ls: walk_bind(d,lo,ls)
print("bind slots: %d"%len(bind_vas))

# ---- classify writable segs (initprot 3) ----
reloc=[]; verbatim=[]; anomalous=[]; n_bind=0; n_noact=0
for (idx,name,va,vs,fsz,ip) in A["segs"]:
    if ip==5: continue            # engine / cave — not restored
    fa=open("%s/seg%02d_%s.bin"%(dA,idx,name),"rb").read()
    fb=open("%s/seg%02d_%s.bin"%(dB,idx,name),"rb").read()
    n=min(len(fa),len(fb),vs)
    # on-disk (pre-init) bytes for the file-backed part
    try: disk=mo.read_va(va, fsz) if fsz else b""
    except Exception: disk=b""
    k=0
    while k+8<=n:
        slot=va+k
        v1=struct.unpack_from("<Q",fa,k)[0]; v2=struct.unpack_from("<Q",fb,k)[0]
        if slot in bind_vas: n_bind+=1
        elif (v2-v1)==delta and 0<=(v1-baseA)<IMGSZ: reloc.append((slot, v1-baseA))
        elif v1==v2:
            on = struct.unpack_from("<Q",disk,k)[0] if k+8<=len(disk) else 0
            if v1==on: n_noact+=1
            else: verbatim.append((slot, v1))
        else:
            anomalous.append((slot, v1, v2))
        k+=8

print("\n== writable-slot classification ==")
print("RELOC    : %d  (%d bytes in table @24/ea)"%(len(reloc),len(reloc)*24))
print("VERBATIM : %d  (%d bytes in table @16/ea)"%(len(verbatim),len(verbatim)*16))
print("BIND     : %d  (left to dyld)"%n_bind)
print("NOACTION : %d  (unchanged from on-disk/zero)"%n_noact)
print("ANOMALOUS: %d  <-- heap/nondeterministic risk"%len(anomalous))
for s,v1,v2 in anomalous[:40]:
    # annotate: does v1 land in some capture seg? is it near baseA (engine/other)?
    rel=v1-baseA
    tag="in-image" if 0<=rel<IMGSZ else ("~below-base" if 0<v1<baseA else "other")
    print("   slot %#x  v1=%#x v2=%#x  (%s rel=%#x)"%(s,v1,v2,tag,rel&0xffffffffffff))
if len(anomalous)>40: print("   ... +%d more"%(len(anomalous)-40))
# stash tables for the baker
import pickle
pickle.dump({"reloc":reloc,"verbatim":verbatim,"anomalous":anomalous,
             "baseA":baseA,"delta":delta,"IMGSZ":IMGSZ},
            open(sys.argv[4],"wb"))
print("\n-> tables saved: %s"%sys.argv[4])

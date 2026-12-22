#!/usr/bin/env python3 -I
# Build the base-relative rebase table from TWO teardown captures (capdump) at different slides.
# A __DATA bss slot that holds an in-image pointer shows value = base + target in each run, so
# across two slides its stored value moves by exactly (slide2 - slide1). We keep those slots
# (restricted to the bss region of each writable __DATA segment, the proven filter) and emit
# (slot_image_offset, 1, target_image_offset) u64 triples -- the format mkdepace.py consumes.
#
# Usage: python3 -I depace/mkrelocs.py <thin_arm64> <capdirA> <capdirB> <out.bin>
import struct, sys
sys.path.insert(0, "depace")
from mh import MachO

def manifest(d):
    m={}; segs=[]
    for ln in open(d+"/manifest.txt"):
        p=ln.split()
        if p and p[0]=="slide": m["slide"]=int(p[1],16)
        elif p and p[0]=="base": m["base"]=int(p[1],16)
        elif p and p[0]=="seg":
            kv=dict(x.split("=") for x in p[2:])
            segs.append((int(p[1]), kv["name"], int(kv["vmaddr"],16), int(kv["vmsize"],16),
                         int(kv["filesize"],16), int(kv["initprot"])))
    m["segs"]=segs; return m

thin, dA, dB, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
mo = MachO(thin)
IMGSZ = max(va+vs for _,va,vs,*_ in mo.segs)           # image span (vmaddr are image offsets)
A, B = manifest(dA), manifest(dB)
baseA, baseB = A["base"], B["base"]
delta = baseB - baseA

# writable __DATA segments with a bss tail (vmsize>filesize), excluding r-x engine region
targets=[(i,name,va,vs,fsz) for (i,name,va,vs,fsz,ip) in A["segs"]
         if name.startswith("__DATA") and ip!=5 and vs>fsz]

rebases=[]
for (idx,name,va,vs,fsz) in targets:
    # match the seg file in both dirs by index+name
    fa=open("%s/seg%02d_%s.bin"%(dA,idx,name),"rb").read()
    fb=open("%s/seg%02d_%s.bin"%(dB,idx,name),"rb").read()
    n=min(len(fa),len(fb),vs)
    bss_lo, bss_hi = fsz, vs                            # offsets within the segment
    k=bss_lo
    while k+8<=min(n,bss_hi):
        v1=struct.unpack_from("<Q",fa,k)[0]; v2=struct.unpack_from("<Q",fb,k)[0]
        t1=v1-baseA
        if (v2-v1)==delta and 0<=t1<IMGSZ:
            rebases.append((va+k, 1, t1))              # slot image-offset, kind, target image-offset
        k+=8

rebases.sort()
with open(out,"wb") as f:
    for s,kd,t in rebases: f.write(struct.pack("<QQQ",s,kd,t))
print("relocs: %d  (data segs scanned: %s) -> %s"%(len(rebases),[t[1] for t in targets],out))

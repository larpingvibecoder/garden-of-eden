#!/usr/bin/env python3 -I
# Generic, end-to-end de-PACE for ONE CEDAR plugin. Captures everything at runtime (no
# ground-truth constants) and emits a codesigned, license-free, iLok-free thin arm64 binary.
#
#   python3 -I depace/depace_plugin.py <Name>            # e.g. BladeEQ
#   (component auto-resolved under /Library/Audio/Plug-Ins/Components; factory = <Name>AUFactory)
#
# Pipeline (all proven on CEDARDeclip):
#   1. lipo the installed fat .component binary -> thin arm64 base (encrypted __text on disk)
#   2. parse layout (mh.MachO): __text, __mod_init_func, r-x engine seg (stub), data bss segs
#   3. nm -> exported <Name>AUFactory trampoline VA
#   4. capdump x2 (two ASLR slides) -> plaintext __text (teardown dump) + two bss snapshots
#   5. capctors_ih -> ordered ctor list + real __text factory VA (via dlopen boundary)
#   6. build base: bake plaintext __text; route trampoline -> real factory; modinit -> bare ret
#   7. mkrelocs -> base-relative rebase table (bss delta); mkdepace -> inject rebase+ctor stub
#   8. validate under audrv (expects "RESULT: FUNCTIONS license-free")
import os, sys, struct, subprocess, tempfile, shutil
sys.path.insert(0, "depace")
from mh import MachO

NAME = sys.argv[1]
COMP = os.environ.get("COMP", "/Library/Audio/Plug-Ins/Components/CEDAR%s.component/Contents/MacOS/CEDAR%s"%(NAME,NAME))
FACTORY = os.environ.get("FACTORY", "%sAUFactory"%NAME)
SP = os.environ.get("SP", "/private/tmp/claude-501/s/861984241266/scratchpad")
WORK = os.path.join(SP, "dp_"+NAME); os.makedirs(WORK, exist_ok=True)
OUTDIR = "depace"; DUMPS = "dumps"
OUTBIN = os.path.join(OUTDIR, "CEDAR%s_depace"%NAME)
CAPDYLIB = "depace/capdump.dylib"
assert os.path.exists(COMP), "component not found: "+COMP

def sh(cmd, **kw):
    print("  $ "+(cmd if isinstance(cmd,str) else " ".join(cmd)))
    return subprocess.run(cmd, shell=isinstance(cmd,str), check=True, **kw)
def run_cap(binpath, factory, env, timeout=90):
    e=dict(os.environ); e.update(env)
    return subprocess.run(["perl","-e","alarm %d; exec @ARGV"%timeout,"./audrv",binpath,factory],
                          env=e, capture_output=True, text=True)

print("== de-PACE %s =="%NAME)
print("component:", COMP)

# --- 1. thin arm64 ----------------------------------------------------------
THIN = os.path.join(WORK, "ondisk.arm64")
info = subprocess.run(["lipo","-info",COMP],capture_output=True,text=True).stdout
if "arm64" in info and "Non-fat" not in info:
    sh(["lipo",COMP,"-thin","arm64","-output",THIN])
else:
    shutil.copy(COMP, THIN)
print("thin:", THIN, os.path.getsize(THIN),"B")

# --- 2. layout --------------------------------------------------------------
m = MachO(THIN)
tva,tsz,tfoff,_ = m.sect[("__TEXT","__text")]
assert m.modinit, "no __mod_init_func"
_,_,modfoff,_ = m.sect[m.modinit]
# stub region: the big executable (initprot==5) segment that is neither __TEXT nor the tiny
# __POVERTEXT trampoline. Named __DATA on most plugins, __PBS_TEXT on others; pick by size.
stub=[s for s in m.segs if s[6]==5 and s[0] not in ("__TEXT","__POVERTEXT")]
stub.sort(key=lambda s:-s[4])                       # largest filesize first
assert stub, "no stub seg (init=5 segs: %s)"%[s[0] for s in m.segs if s[6]==5]
STUB_VA, _, STUB_FOFF, STUB_FSZ = stub[0][1], stub[0][2], stub[0][3], stub[0][4]
print("stub seg: %s"%stub[0][0])
PG_LO = tva & ~0x3fff
PG_SZ = ((tva+tsz+0x3fff)&~0x3fff) - PG_LO
print("layout: __text va=%#x size=%#x foff=%#x | modinit foff=%#x | stub va=%#x foff=%#x cap=%#x"
      %(tva,tsz,tfoff,modfoff,STUB_VA,STUB_FOFF,STUB_FSZ))

# --- 3. factory trampoline VA (nm) ------------------------------------------
nm = subprocess.run(["nm",THIN],capture_output=True,text=True).stdout
tramp=[int(l.split()[0],16) for l in nm.splitlines() if l.split()[-1].lstrip("_")==FACTORY and l.split()[0].strip()]
assert tramp, "factory export %s not found via nm"%FACTORY
TRAMP_VA=tramp[0]; print("trampoline %s @ %#x"%(FACTORY,TRAMP_VA))

# --- 4. capdump x2 (plaintext __text + two bss snapshots) -------------------
capdirs=[]
for i in (1,2):
    cd=os.path.join(WORK,"cap%d"%i)
    for attempt in range(4):                         # capdump teardown can fail transiently
        import shutil as _sh; _sh.rmtree(cd,ignore_errors=True); os.makedirs(cd,exist_ok=True)
        r=run_cap(COMP, FACTORY, {"CAPNAME":"CEDAR","CAPDIR":cd,"DYLD_INSERT_LIBRARIES":CAPDYLIB})
        if os.path.exists(cd+"/manifest.txt"): break
        print("  capdump %d attempt %d failed, retrying"%(i,attempt+1))
    assert os.path.exists(cd+"/manifest.txt"), "capdump %d failed after retries:\n%s"%(i,r.stderr[-800:])
    capdirs.append(cd)
    print("capdump %d: %s"%(i, [l for l in r.stdout.splitlines() if "RESULT" in l or "rendered" in l][:1]))
# plaintext __text from seg00 (__TEXT vmaddr 0): slice [tva : tva+tsz]
seg0=open(capdirs[0]+"/seg00___TEXT.bin","rb").read()
text=seg0[tva:tva+tsz]; assert len(text)==tsz, "text slice %d != %d"%(len(text),tsz)
TEXTBIN=os.path.join(WORK,"text.bin"); open(TEXTBIN,"wb").write(text)
print("plaintext __text: %d bytes (first4=%s)"%(len(text), text[:4].hex()))

# --- 5a. ctors via Frida Stalker (robust: bodies run normally) --------------
DLLOAD=os.path.join(SP,"dlload"); assert os.path.exists(DLLOAD), "build dlload first"
CTORBIN=os.path.join(DUMPS,"ctors_%s.bin"%NAME)
sh(["python3","depace/capctors_frida.py",COMP,DLLOAD,"4",CTORBIN])
ctors=list(struct.unpack("<%dQ"%(os.path.getsize(CTORBIN)//8), open(CTORBIN,"rb").read()))
assert ctors, "Frida captured no ctors"

# --- 5b. real factory VA from trampoline pointer, read out of a capdump -----
def manifest_segs(d):
    segs=[]; base=None
    for ln in open(d+"/manifest.txt"):
        p=ln.split()
        if p and p[0]=="base": base=int(p[1],16)
        elif p and p[0]=="seg":
            kv=dict(x.split("=") for x in p[2:])
            segs.append((int(p[1]),kv["name"],int(kv["vmaddr"],16),int(kv["vmsize"],16)))
    return base,segs
def read_live(d, va, n):
    base,segs=manifest_segs(d)
    for idx,name,vmaddr,vmsize in segs:
        if vmaddr<=va<vmaddr+vmsize:
            b=open("%s/seg%02d_%s.bin"%(d,idx,name),"rb").read()
            return base, b[va-vmaddr:va-vmaddr+n]
    raise ValueError("va %#x not in any dumped seg"%va)
# decode trampoline: adr x8,#PTR | adrp x8,#page ; ldr x8,[x8,#off]
tb=struct.unpack_from("<I",d:=open(THIN,"rb").read(),m.va2off(TRAMP_VA))[0]
def sx(v,bits): return v-(1<<bits) if v&(1<<(bits-1)) else v
if (tb&0x9f000000)==0x10000000:                   # adr
    imm=sx(((tb>>5)&0x7ffff)<<2 | ((tb>>29)&3), 21); PTR=TRAMP_VA+imm
elif (tb&0x9f000000)==0x90000000:                 # adrp ; ldr
    imm=sx(((tb>>5)&0x7ffff)<<2 | ((tb>>29)&3), 21); page=(TRAMP_VA&~0xfff)+(imm<<12)
    i1=struct.unpack_from("<I",d,m.va2off(TRAMP_VA)+4)[0]; off=((i1>>10)&0xfff)<<3; PTR=page+off
else: raise AssertionError("unexpected trampoline insn %#x @%#x"%(tb,TRAMP_VA))
base,ptrbytes=read_live(capdirs[0], PTR, 8)
FACTORY_VA=struct.unpack("<Q",ptrbytes)[0]-base
assert 0 < FACTORY_VA < tva+tsz, "factory VA %#x out of __text"%FACTORY_VA
print("ctors: %d  factory __text VA=%#x (via trampoline ptr %#x)"%(len(ctors),FACTORY_VA,PTR))

# --- 6. build base (bake text + route factory + neutralize PACE ctor) -------
d=bytearray(open(THIN,"rb").read())
d[tfoff:tfoff+tsz]=text
rel=FACTORY_VA-TRAMP_VA; assert rel%4==0 and -(1<<27)<=rel<(1<<27), "B range %#x"%rel
struct.pack_into("<I",d,m.va2off(TRAMP_VA), 0x14000000|((rel>>2)&0x3ffffff))
ri=text.find(bytes.fromhex("c0035fd6")); assert ri>=0, "no bare ret in __text"
struct.pack_into("<Q",d,modfoff, tva+ri)          # modinit -> bare ret (dyld rebases the ptr)
BASE=os.path.join(WORK,"base.arm64"); open(BASE,"wb").write(d)
print("base: baked __text, trampoline->%#x (b), modinit->ret@%#x"%(FACTORY_VA,tva+ri))

# --- 7. relocs + stub -------------------------------------------------------
RELOCS=os.path.join(DUMPS,"relocs_%s.bin"%NAME)
sh(["python3","-I","depace/mkrelocs.py",THIN,capdirs[0],capdirs[1],RELOCS])
env=dict(os.environ); env.update(SRC=BASE,OUT=OUTBIN,RELOCS=RELOCS,CTORS=CTORBIN,
          STUB_VA=hex(STUB_VA),STUB_FOFF=hex(STUB_FOFF),STUB_CAP=hex(STUB_FSZ),MODINIT_FOFF=hex(modfoff))
sh(["python3","-I","depace/mkdepace.py"],env=env)

# --- 8. validate ------------------------------------------------------------
r=run_cap(OUTBIN, FACTORY, {}, timeout=60)
ok=[l for l in r.stdout.splitlines() if "RESULT" in l or "rendered" in l or "factory OK" in l]
print("== VALIDATE %s =="%NAME); print("\n".join(ok) if ok else r.stdout[-600:]+"\n"+r.stderr[-400:])
print("RESULT_OK" if any("license-free" in l for l in ok) else "RESULT_FAIL", "->", OUTBIN)

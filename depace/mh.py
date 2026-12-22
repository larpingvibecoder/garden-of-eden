#!/usr/bin/env python3 -I
# Durable Mach-O helper for the CEDAR de-PACE pipeline (thin arm64 only).
# Parses LC_SEGMENT_64 segments/sections, dylibs, __mod_init_func; VA<->fileoff; disasm via capstone.
import struct, sys

LC_SEGMENT_64=0x19; LC_LOAD_DYLIB=0xc; LC_LOAD_WEAK_DYLIB=0x80000018; LC_ID_DYLIB=0xd

class MachO:
    def __init__(self, path):
        self.path=path
        self.d=bytearray(open(path,"rb").read())
        magic=struct.unpack_from("<I",self.d,0)[0]
        assert magic==0xFEEDFACF, "not a thin 64-bit macho: %#x (de-fat first)"%magic
        self.ncmds=struct.unpack_from("<I",self.d,16)[0]
        self.segs=[]          # (name,vmaddr,vmsize,foff,fsz,maxprot,initprot,flags)
        self.sect={}          # (seg,sect)->(addr,size,offset,flags)
        self.sect_order=[]    # [(seg,sect)]
        self.dylibs=[]        # (cmd,name)
        self.modinit=None     # (seg,sect) key for __mod_init_func
        self._lc=[]           # (cmd,size,off)
        off=32
        for _ in range(self.ncmds):
            cmd,sz=struct.unpack_from("<II",self.d,off); self._lc.append((cmd,sz,off))
            if cmd==LC_SEGMENT_64:
                name=self.d[off+8:off+24].split(b'\0')[0].decode()
                vmaddr,vmsize,foff,fsz=struct.unpack_from("<QQQQ",self.d,off+24)
                maxp,initp=struct.unpack_from("<ii",self.d,off+56)
                flags=struct.unpack_from("<I",self.d,off+68)[0]
                self.segs.append((name,vmaddr,vmsize,foff,fsz,maxp,initp,flags))
                nse=struct.unpack_from("<I",self.d,off+64)[0]; so=off+72
                for _ in range(nse):
                    sn=self.d[so:so+16].split(b'\0')[0].decode()
                    sg=self.d[so+16:so+32].split(b'\0')[0].decode()
                    sa,ssz=struct.unpack_from("<QQ",self.d,so+32)
                    soff,_align,_rel,_nrel,sflags=struct.unpack_from("<IIIII",self.d,so+48)
                    self.sect[(sg,sn)]=(sa,ssz,soff,sflags); self.sect_order.append((sg,sn))
                    if sn=="__mod_init_func": self.modinit=(sg,sn)
                    so+=80
            elif cmd in (LC_LOAD_DYLIB,LC_LOAD_WEAK_DYLIB,LC_ID_DYLIB):
                noff=struct.unpack_from("<I",self.d,off+8)[0]
                nm=self.d[off+noff:off+sz].split(b'\0')[0].decode(errors="replace")
                self.dylibs.append((cmd,nm))
            off+=sz
    def va2off(self,va):
        for n,vmaddr,vmsize,foff,fsz,*_ in self.segs:
            if fsz and vmaddr<=va<vmaddr+fsz: return foff+(va-vmaddr)
        raise ValueError("va %#x not file-mapped"%va)
    def off2va(self,o):
        for n,vmaddr,vmsize,foff,fsz,*_ in self.segs:
            if fsz and foff<=o<foff+fsz: return vmaddr+(o-foff)
        raise ValueError("off %#x not in a segment"%o)
    def seg(self,name):
        for s in self.segs:
            if s[0]==name: return s
        return None
    def read_va(self,va,n): o=self.va2off(va); return bytes(self.d[o:o+n])
    def u64_va(self,va): return struct.unpack("<Q",self.read_va(va,8))[0]
    def modinit_ptrs(self):
        a,sz,o,fl=self.sect[self.modinit]; return [struct.unpack_from("<Q",self.d,o+i*8)[0] for i in range(sz//8)]
    def summary(self):
        print("== %s =="%self.path)
        print("segments:")
        for n,va,vs,fo,fsz,mp,ip,fl in self.segs:
            print("  %-16s vm %#011x+%-9x foff %#011x+%-9x init=%o flags=%#x"%(n,va,vs,fo,fsz,ip,fl))
        print("key sections:")
        for k in self.sect_order:
            if k[1] in ("__text","__mod_init_func","__got","__const","__cstring","__stubs","__la_symbol_ptr","__auth_got"):
                a,s,o,fl=self.sect[k]; print("  %-14s %-18s va %#011x size %#010x foff %#010x flags %#x"%(k[0],k[1],a,s,o,fl))
        print("dylibs:")
        for c,nm in self.dylibs:
            tag="WEAK" if c==LC_LOAD_WEAK_DYLIB else ("ID" if c==LC_ID_DYLIB else "")
            print("  %-4s %s"%(tag,nm))
        if self.modinit:
            p=self.modinit_ptrs(); print("__mod_init_func: %d entry(ies): %s"%(len(p),", ".join(hex(x) for x in p)))

def disasm(path, va, n, count=None):
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    m=MachO(path); code=m.read_va(va,n); md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=False
    i=0
    for ins in md.disasm(code,va):
        print("  %#011x  %-9s %s"%(ins.address,ins.mnemonic,ins.op_str)); i+=1
        if count and i>=count: break

if __name__=="__main__":
    if len(sys.argv)>=4 and sys.argv[2]=="dis":
        disasm(sys.argv[1], int(sys.argv[3],0), int(sys.argv[4],0) if len(sys.argv)>4 else 0x200,
               int(sys.argv[5],0) if len(sys.argv)>5 else None)
    else:
        MachO(sys.argv[1]).summary()

#!/usr/bin/env python3
# Robust ctor capture via Frida Stalker (the method that produced the ground truth). Spawns a
# dlload helper on the plugin, follows the load thread, keeps CALL events whose target is inside
# the plugin image, and treats the caller that dispatches the most DISTINCT in-image targets as
# the engine's ctor dispatcher -- its targets, in first-seen order, are the plugin's ctors.
# Bodies run normally (no skip), so vtable/tail-call dispatch and side-effect-dependent loops are
# handled correctly. Runs several times; keeps the fullest, unions in any stragglers.
#
#   python3 capctors_frida.py <plugin> <dlload> <runs> <out.bin>
import frida, sys, time, struct
from collections import OrderedDict, defaultdict

BIN, DLLOAD, RUNS, OUT = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]

JS = r"""
try{ Stalker.queueCapacity = 0x800000; Stalker.queueDrainInterval = 1; }catch(e){}
let cedBase=null, cedEnd=null;
function rc(){ if(cedBase)return; for(const m of Process.enumerateModules()){
  const nm=m.name.toLowerCase(); if(nm.indexOf('cedar')>=0){ cedBase=m.base; cedEnd=m.base.add(m.size); break; } } }
const pairs=[];
Interceptor.attach(Module.getGlobalExportByName('dlopen'), {
  onEnter(args){ let p=null; try{p=args[0].readUtf8String();}catch(e){}
    this.hit=(p&&p.toLowerCase().indexOf('cedar')>=0);
    if(this.hit){ this.tid=Process.getCurrentThreadId();
      Stalker.follow(this.tid,{events:{call:true}, onReceive(ev){ const cs=Stalker.parse(ev,{annotate:false}); rc();
        if(!cedBase) return;
        for(const c of cs){ const to=c[1]; if(to.compare(cedBase)>=0 && to.compare(cedEnd)<0) pairs.push([c[0].toString(), to.sub(cedBase).toString()]); } }}); } },
  onLeave(r){ if(this.hit){ try{Stalker.unfollow(this.tid);Stalker.flush();}catch(e){}
    setTimeout(()=>send({t:'pairs',pairs:pairs}), 2000); } }
});
send({t:'armed'});
"""

def run_once():
    dev=frida.get_local_device(); pid=dev.spawn([DLLOAD,BIN]); s=dev.attach(pid)
    sc=s.create_script(JS); got={'p':None}
    def on(m,d):
        if m.get('type')=='send' and m['payload'].get('t')=='pairs': got['p']=m['payload']['pairs']
    sc.on('message',on); sc.load(); dev.resume(pid)
    t0=time.time()
    while time.time()-t0<11 and got['p'] is None: time.sleep(0.2)
    for fn in (s.detach, lambda: dev.kill(pid)):
        try: fn()
        except: pass
    return got['p'] or []

def dispatcher_targets(pairs):
    bycaller=defaultdict(OrderedDict)
    for frm,to in pairs: bycaller[frm][to]=True
    if not bycaller: return None,[]
    disp=max(bycaller, key=lambda k: len(bycaller[k]))
    return disp, list(bycaller[disp].keys())

best=[]; union=[]; useen=set()
for i in range(RUNS):
    disp,tg=dispatcher_targets(run_once())
    print("run %d: dispatcher=%s ctors=%d"%(i,disp,len(tg)))
    if len(tg)>len(best): best=tg
    for t in tg:
        if t not in useen: useen.add(t); union.append(t)
    time.sleep(0.3)
bset=set(best); ordered=list(best)+[t for t in union if t not in bset]
ctors=[int(x,16) for x in ordered]
open(OUT,"wb").write(struct.pack("<%dQ"%len(ctors),*ctors))
print("CTORS=%d -> %s"%(len(ctors),OUT))

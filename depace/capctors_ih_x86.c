// x86_64 in-process ctor capturer (Rosetta). Frida can't probe a Rosetta dyld, so we trace in
// the target itself. The method matches the proven Frida logic (record engine->text CALL pairs;
// offline the caller with the most distinct targets is the ctor dispatcher), but bodies RUN
// NORMALLY via a dual-NX state machine instead of Stalker:
//
//   STATE A (awaiting ctor): __text NX (R), engine RX. PACE's dispatch loop runs; its indirect
//     call into a ctor faults on the first instruction -> we record (caller=*rsp, target=rip),
//     flip to STATE B and resume: the faulting instruction re-executes with __text now RX.
//   STATE B (running body): __text RX, engine NX. The ctor body (and its __text sub-calls and
//     __stubs) run at full speed. When the body returns into the engine, the engine's next
//     instruction faults -> we flip back to STATE A and resume.
//
// Two faults per ctor, bodies intact, only EXC_BAD_ACCESS (no breakpoints => no contention with
// PACE's own EXC_BREAKPOINT control flow). PACE re-protects __text to RX during dispatch, so we
// also interpose the protect calls and re-strip __text to R whenever STATE A is violated.
//
// Build: xcrun clang -arch x86_64 -dynamiclib -o capctors_ih_x86.dylib capctors_ih_x86.c
// Run:   CAPNAME=CEDAR OUT=pairs.bin TXT_PA=.. TXT_PS=.. ENG_PA=.. ENG_PS=.. \
//        DYLD_INSERT_LIBRARIES=.../capctors_ih_x86.dylib ./dlload.x86_64 <fat component>
// OUT holds (caller_off,target_off) u64 pairs; pairs2ctors.py extracts the ordered ctor list.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/i386/thread_status.h>
#include <mach-o/dyld.h>
#include <sys/mman.h>
#include <pthread.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static mach_port_t g_exc_port;
static uintptr_t g_base;
static uintptr_t g_txt_lo, g_txt_hi;         // __text VA window (exact, for RIP classification)
static mach_vm_address_t g_txt_pa; static mach_vm_size_t g_txt_ps;  // __text protect region
static mach_vm_address_t g_eng_pa; static mach_vm_size_t g_eng_ps;  // engine protect region
static uintptr_t g_eng_lo, g_eng_hi;
static int g_armed, g_done, g_state, g_count, g_maxc;
static FILE *g_out;
static const char *CAPNAME(){ const char*e=getenv("CAPNAME"); return e?e:"CEDAR"; }

// real routines reached by name: dyld does NOT interpose the interposing image's own refs
static void prot_txt(vm_prot_t p){ mach_vm_protect(mach_task_self(), g_txt_pa, g_txt_ps, 0, p); }
static void prot_eng(vm_prot_t p){ mach_vm_protect(mach_task_self(), g_eng_pa, g_eng_ps, 0, p); }
static void enter_A(void){ g_state=0; prot_eng(VM_PROT_READ|VM_PROT_EXECUTE); prot_txt(VM_PROT_READ); }
static void enter_B(void){ g_state=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE); prot_eng(VM_PROT_READ); }

typedef struct {
    mach_msg_header_t Head; mach_msg_body_t msgh_body;
    mach_msg_port_descriptor_t thread, task; NDR_record_t NDR;
    exception_type_t exception; mach_msg_type_number_t codeCnt; int64_t code[2]; char trailer[64];
} Req;
typedef struct { mach_msg_header_t Head; NDR_record_t NDR; kern_return_t RetCode; } Rep;

static void *handler_thread(void *arg){
    (void)arg;
    for(;;){
        Req req; memset(&req,0,sizeof req);
        if(mach_msg(&req.Head, MACH_RCV_MSG, 0, sizeof req, g_exc_port,
                    MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL)!=KERN_SUCCESS) continue;
        Rep rep; memset(&rep,0,sizeof rep);
        rep.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req.Head.msgh_bits),0);
        rep.Head.msgh_size = sizeof rep;
        rep.Head.msgh_remote_port = req.Head.msgh_remote_port;
        rep.Head.msgh_local_port = MACH_PORT_NULL;
        rep.Head.msgh_id = req.Head.msgh_id + 100;
        rep.NDR = req.NDR;
        rep.RetCode = KERN_FAILURE;                 // default: escalate to PACE

        mach_port_t thr = req.thread.name;
        x86_thread_state64_t ts; mach_msg_type_number_t cnt = x86_THREAD_STATE64_COUNT;
        if(g_armed && !g_done &&
           thread_get_state(thr, x86_THREAD_STATE64, (thread_state_t)&ts, &cnt)==KERN_SUCCESS){
            uintptr_t rip = (uintptr_t)ts.__rip;
            if(rip>=g_txt_lo && rip<g_txt_hi){
                // engine -> text transfer (STATE A): a call into a ctor (or any text fn)
                uint64_t caller=0; uintptr_t rsp=(uintptr_t)ts.__rsp;
                if(rsp) caller = *(uint64_t*)rsp;    // [rsp] = return address = engine callsite
                if(g_out){ uint64_t rec[2]={ caller>=g_base?caller-g_base:caller, (uint64_t)(rip-g_base) };
                           fwrite(rec,8,2,g_out); }
                g_count++;
                if(g_count<=4 || g_count%128==0)
                    fprintf(stderr,"IHX: #%d text=%#llx from=%#llx\n",g_count,
                            (unsigned long long)(rip-g_base),(unsigned long long)(caller-g_base));
                if(g_maxc && g_count>=g_maxc){ g_done=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE);
                    prot_eng(VM_PROT_READ|VM_PROT_EXECUTE); }
                else enter_B();                       // run the body: __text RX, engine NX
                rep.RetCode = KERN_SUCCESS;
            } else if(rip>=g_eng_lo && rip<g_eng_hi){
                // body returned into the engine (STATE B): re-arm for the next ctor
                enter_A();
                rep.RetCode = KERN_SUCCESS;
            }
            // else: fault elsewhere -> PACE's own -> KERN_FAILURE (escalate)
        }
        mach_msg(&rep.Head, MACH_SEND_MSG, sizeof rep, 0, MACH_PORT_NULL,
                 MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    }
    return 0;
}

// --- interposed protect calls: keep __text NX while in STATE A (PACE bumps it to RX) ----------
static void restrip_txt_if(uintptr_t a, size_t n, int has_exec){
    if(!g_armed || g_done || g_state!=0 || !has_exec) return;
    uintptr_t lo=g_txt_pa, hi=lo+g_txt_ps;
    if(a < hi && (a+n) > lo) prot_txt(VM_PROT_READ);
}
kern_return_t my_mach_vm_protect(vm_map_t t, mach_vm_address_t a, mach_vm_size_t n, boolean_t sm, vm_prot_t p){
    kern_return_t kr = mach_vm_protect(t,a,n,sm,p);
    if(!sm) restrip_txt_if((uintptr_t)a,(size_t)n,(p&VM_PROT_EXECUTE)!=0);
    return kr;
}
kern_return_t my_vm_protect(vm_map_t t, vm_address_t a, vm_size_t n, boolean_t sm, vm_prot_t p){
    kern_return_t kr = vm_protect(t,a,n,sm,p);
    if(!sm) restrip_txt_if((uintptr_t)a,(size_t)n,(p&VM_PROT_EXECUTE)!=0);
    return kr;
}
int my_mprotect(void *a, size_t n, int p){
    int rc = mprotect(a,n,p);
    restrip_txt_if((uintptr_t)a,n,(p&0x4/*PROT_EXEC*/)!=0);
    return rc;
}
void *my_dlopen(const char *path, int mode){
    void *h = dlopen(path, mode);                   // runs all ctors (traced via faults)
    if(path && g_armed && !g_done && strstr(path, CAPNAME())){
        g_done=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE); prot_eng(VM_PROT_READ|VM_PROT_EXECUTE);
        fprintf(stderr,"IHX: dlopen returned, ctors=%d\n", g_count);
    }
    return h;
}
#define INTERPOSE(repl,orig) \
  __attribute__((used)) static struct { const void *r; const void *o; } \
  _ip_##orig __attribute__((section("__DATA,__interpose"))) = { (const void*)repl, (const void*)orig };
INTERPOSE(my_mach_vm_protect, mach_vm_protect)
INTERPOSE(my_vm_protect,      vm_protect)
INTERPOSE(my_mprotect,        mprotect)
INTERPOSE(my_dlopen,          dlopen)

static uint64_t ENVH(const char*k, uint64_t d){ const char*e=getenv(k); return e?strtoull(e,0,0):d; }

static void on_add_image(const struct mach_header *mh, intptr_t slide){
    (void)slide;
    if(g_armed) return;
    const char *nm=0; for(uint32_t i=0;i<_dyld_image_count();i++)
        if(_dyld_get_image_header(i)==mh){ nm=_dyld_get_image_name(i); break; }
    if(!nm || !strstr(nm, CAPNAME())) return;
    g_base=(uintptr_t)mh;
    g_txt_lo=g_base+ENVH("TXT_LO",0x5040); g_txt_hi=g_base+ENVH("TXT_HI",0x5040+0x1ccae20);
    g_txt_pa=g_base+ENVH("TXT_PA",0x4000); g_txt_ps=ENVH("TXT_PS",0x1cc8000);
    g_eng_pa=g_base+ENVH("ENG_PA",0x2690000); g_eng_ps=ENVH("ENG_PS",0x470000);
    g_eng_lo=(uintptr_t)g_eng_pa; g_eng_hi=g_eng_lo+g_eng_ps;
    g_maxc=(int)ENVH("MAXC",4000);
    enter_A(); g_armed=1;
    fprintf(stderr,"IHX: armed base=%#lx text=[%#lx,%#lx) eng=[%#lx,%#lx)\n",
            g_base,g_txt_lo,g_txt_hi,g_eng_lo,g_eng_hi);
}
__attribute__((destructor)) static void teardown(void){
    if(g_out){ fflush(g_out); fclose(g_out); g_out=0; }
    if(g_armed) fprintf(stderr,"IHX: teardown ctors=%d done=%d\n", g_count, g_done);
}
__attribute__((constructor)) static void setup(void){
    const char *op=getenv("OUT"); g_out=fopen(op?op:"pairs.bin","wb");
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_exc_port);
    mach_port_insert_right(mach_task_self(), g_exc_port, g_exc_port, MACH_MSG_TYPE_MAKE_SEND);
    thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, g_exc_port,
                               EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, x86_THREAD_STATE64);
    pthread_t t; pthread_create(&t,0,handler_thread,0); pthread_detach(t);
    _dyld_register_func_for_add_image(on_add_image);
    fprintf(stderr,"IHX: setup done\n");
}

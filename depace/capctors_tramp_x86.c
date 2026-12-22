// x86_64 in-process ctor capturer (Rosetta) — return-trampoline scheme. Frida can't probe a
// Rosetta dyld, and PACE dispatches the plugin's ctors from its own anonymous whitebox-VM memory
// (no in-image table), so we must observe the calls in-process. Method mirrors the proven Frida
// logic (record engine->text CALL pairs; offline the caller with the most distinct targets is the
// ctor dispatcher), with ctor BODIES RUNNING NORMALLY:
//
//   __text is kept non-executable (R only). Every call into __text (a ctor, or PACE infra) faults
//   on its first instruction -> EXC_BAD_ACCESS. The handler records (caller=*rsp, target=rip),
//   stashes the real return address, REWRITES *rsp to point at tramp_entry, makes __text RX and
//   resumes. The body runs full speed (its intra-__text sub-calls don't fault because __text is
//   RX while in_body). On return control lands in tramp_entry, which re-strips __text to R and
//   jumps to the stashed return address -> the next call into __text faults again.
//
//   One fault per call, bodies intact, only EXC_BAD_ACCESS (no breakpoints/single-step => no
//   contention with PACE's EXC_BREAKPOINT control flow, and no HW-debug-register reliance under
//   Rosetta). PACE bumps __text to RX during init, so we interpose the protect calls and re-strip
//   whenever we're not inside a body.
//
// Build: xcrun clang -arch x86_64 -dynamiclib -o capctors_tramp_x86.dylib capctors_tramp_x86.c
// Run:   CAPNAME=CEDAR OUT=pairs.bin TXT_LO=.. TXT_HI=.. TXT_PA=.. TXT_PS=.. \
//        DYLD_INSERT_LIBRARIES=.../capctors_tramp_x86.dylib ./dlload.x86_64 <fat component>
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
static uintptr_t g_base, g_txt_lo, g_txt_hi;
static mach_vm_address_t g_txt_pa; static mach_vm_size_t g_txt_ps;
static volatile int g_armed, g_done, g_in_body, g_count, g_maxc;
volatile uint64_t g_ra, g_ra2;                 // real return addr in-flight / trampoline jump slot
static uint64_t *g_buf; static size_t g_bufn, g_bufcap;   // (caller,target) pairs, in memory
static const char *g_outpath;
static const char *CAPNAME(){ const char*e=getenv("CAPNAME"); return e?e:"CEDAR"; }

static void prot_txt(vm_prot_t p){ mach_vm_protect(mach_task_self(), g_txt_pa, g_txt_ps, 0, p); }

// return-trampoline: runs on the main thread at a caught function's return, __text RX, in_body=1
extern void tramp_entry(void);
uint64_t re_nx(void);                          // C helper, returns the stashed real return addr
uint64_t re_nx(void){ g_in_body=0; prot_txt(VM_PROT_READ); return g_ra; }
__asm__(
  ".text\n"
  ".globl _tramp_entry\n"
  "_tramp_entry:\n"
  "  pushfq\n"
  "  push %rax\n  push %rcx\n  push %rdx\n  push %rsi\n  push %rdi\n"
  "  push %r8\n   push %r9\n   push %r10\n  push %r11\n"
  "  call _re_nx\n"                 // rax = real return address; also re-strips __text to R
  "  mov %rax, _g_ra2(%rip)\n"
  "  pop %r11\n   pop %r10\n   pop %r9\n   pop %r8\n"
  "  pop %rdi\n   pop %rsi\n   pop %rdx\n  pop %rcx\n  pop %rax\n"
  "  popfq\n"
  "  jmp *_g_ra2(%rip)\n"
);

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
        rep.Head.msgh_size = sizeof rep; rep.Head.msgh_remote_port = req.Head.msgh_remote_port;
        rep.Head.msgh_local_port = MACH_PORT_NULL; rep.Head.msgh_id = req.Head.msgh_id + 100;
        rep.NDR = req.NDR; rep.RetCode = KERN_FAILURE;

        mach_port_t thr = req.thread.name;
        x86_thread_state64_t ts; mach_msg_type_number_t cnt = x86_THREAD_STATE64_COUNT;
        if(g_armed && !g_done && !g_in_body &&
           thread_get_state(thr, x86_THREAD_STATE64, (thread_state_t)&ts, &cnt)==KERN_SUCCESS){
            uintptr_t rip = (uintptr_t)ts.__rip, rsp = (uintptr_t)ts.__rsp;
            if(rip>=g_txt_lo && rip<g_txt_hi){
                uint64_t ra = rsp ? *(uint64_t*)rsp : 0;
                if(g_bufn+2<=g_bufcap){ g_buf[g_bufn++]= (ra>=g_base?ra-g_base:ra);
                                        g_buf[g_bufn++]= (uint64_t)(rip-g_base); }
                g_count++;
                if(g_count<=4 || g_count%256==0)
                    fprintf(stderr,"TRX: #%d text=%#llx from=%#llx\n",g_count,
                            (unsigned long long)(rip-g_base),(unsigned long long)(ra-g_base));
                if(g_maxc && g_count>=g_maxc){ g_done=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE); }
                else { g_ra=ra; if(rsp) *(uint64_t*)rsp=(uint64_t)&tramp_entry;   // hijack return
                       g_in_body=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE); }
                rep.RetCode = KERN_SUCCESS;
            }
            // fault elsewhere -> PACE's own -> escalate (KERN_FAILURE)
        }
        mach_msg(&rep.Head, MACH_SEND_MSG, sizeof rep, 0, MACH_PORT_NULL,
                 MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    }
    return 0;
}

// interposed protect calls: re-strip __text to R when PACE makes it executable outside a body
static void restrip_if(uintptr_t a, size_t n, int has_exec){
    if(!g_armed || g_done || g_in_body || !has_exec) return;
    uintptr_t lo=g_txt_pa, hi=lo+g_txt_ps;
    if(a < hi && (a+n) > lo) prot_txt(VM_PROT_READ);
}
kern_return_t my_mach_vm_protect(vm_map_t t, mach_vm_address_t a, mach_vm_size_t n, boolean_t sm, vm_prot_t p){
    kern_return_t kr = mach_vm_protect(t,a,n,sm,p);
    if(!sm) restrip_if((uintptr_t)a,(size_t)n,(p&VM_PROT_EXECUTE)!=0);
    return kr;
}
kern_return_t my_vm_protect(vm_map_t t, vm_address_t a, vm_size_t n, boolean_t sm, vm_prot_t p){
    kern_return_t kr = vm_protect(t,a,n,sm,p);
    if(!sm) restrip_if((uintptr_t)a,(size_t)n,(p&VM_PROT_EXECUTE)!=0);
    return kr;
}
int my_mprotect(void *a, size_t n, int p){
    int rc = mprotect(a,n,p);
    restrip_if((uintptr_t)a,n,(p&0x4)!=0);
    return rc;
}
void *my_dlopen(const char *path, int mode){
    void *h = dlopen(path, mode);
    if(path && g_armed && !g_done && strstr(path, CAPNAME())){
        g_done=1; g_in_body=1; prot_txt(VM_PROT_READ|VM_PROT_EXECUTE);
        fprintf(stderr,"TRX: dlopen returned, calls=%d pairs=%zu\n", g_count, g_bufn/2);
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
    g_maxc=(int)ENVH("MAXC",20000);
    g_in_body=0; prot_txt(VM_PROT_READ); g_armed=1;   // NX __text
    fprintf(stderr,"TRX: armed base=%#lx text=[%#lx,%#lx) protect=[%#llx+%#llx)\n",
            g_base,g_txt_lo,g_txt_hi,(unsigned long long)g_txt_pa,(unsigned long long)g_txt_ps);
}
static void flush_pairs(void){
    if(!g_buf||!g_outpath) return;
    FILE*f=fopen(g_outpath,"wb"); if(f){ fwrite(g_buf,8,g_bufn,f); fclose(f); }
}
__attribute__((destructor)) static void teardown(void){
    if(g_armed){ flush_pairs(); fprintf(stderr,"TRX: teardown calls=%d pairs=%zu done=%d\n",
                                         g_count, g_bufn/2, g_done); }
}
__attribute__((constructor)) static void setup(void){
    g_outpath=getenv("OUT"); g_bufcap=4u*1024*1024; g_buf=malloc(g_bufcap*8);
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_exc_port);
    mach_port_insert_right(mach_task_self(), g_exc_port, g_exc_port, MACH_MSG_TYPE_MAKE_SEND);
    thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, g_exc_port,
                               EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, x86_THREAD_STATE64);
    pthread_t t; pthread_create(&t,0,handler_thread,0); pthread_detach(t);
    _dyld_register_func_for_add_image(on_add_image);
    fprintf(stderr,"TRX: setup done\n");
}

// Teardown scanner: walk every VM region and look for the PACE ctor-pointer table — values that
// point into the CEDAR image's __text. Uses mach_vm_read_overwrite (fails safe, never faults).
// Reports contiguous runs (stride 8) and, to catch interleaved/strided tables, the total count of
// DISTINCT in-text pointers per region. Env: CAPNAME, TXTLO/TXTHI, OUT (best run), MINRUN.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uintptr_t g_base, g_tlo, g_thi; static const char*g_out; static int g_minrun;
static const char *CAPNAME(){ const char*e=getenv("CAPNAME"); return e?e:"CEDAR"; }

int main_scan(void){
    for(uint32_t i=0;i<_dyld_image_count();i++){ const char*nm=_dyld_get_image_name(i);
        if(nm&&strstr(nm,CAPNAME())){ g_base=(uintptr_t)_dyld_get_image_header(i); break; } }
    if(!g_base){ fprintf(stderr,"SR: no CEDAR image\n"); return 1; }
    uintptr_t lo=g_base+g_tlo, hi=g_base+g_thi;
    fprintf(stderr,"SR: base=%#lx text=[%#lx,%#lx)\n",g_base,lo,hi);
    uint64_t *best=0; size_t bestn=0; uintptr_t bestaddr=0;
    size_t cap=64u*1024*1024; uint8_t*buf=malloc(cap);
    mach_vm_address_t a=0; mach_vm_size_t sz=0; int regions=0, bigdistinct=0;
    for(;;){
        vm_region_basic_info_data_64_t info; mach_msg_type_number_t icnt=VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj; kern_return_t kr=mach_vm_region(mach_task_self(),&a,&sz,VM_REGION_BASIC_INFO_64,
                                                         (vm_region_info_t)&info,&icnt,&obj);
        if(kr!=KERN_SUCCESS) break;
        mach_vm_address_t ra=a; mach_vm_size_t rsz=sz;
        if((info.protection&VM_PROT_READ) && rsz>=64){
            mach_vm_size_t off=0;
            while(off<rsz){
                mach_vm_size_t chunk = (rsz-off > cap) ? cap : (rsz-off);
                mach_vm_size_t got=0;
                if(mach_vm_read_overwrite(mach_task_self(), ra+off, chunk, (mach_vm_address_t)buf, &got)==KERN_SUCCESS && got>=8){
                    size_t n=(size_t)got, distinct=0;
                    size_t runstart=0; int inrun=0;
                    for(size_t k=0;k+8<=n;k+=8){
                        uint64_t v=*(uint64_t*)(buf+k); int intxt=(v>=lo&&v<hi);
                        if(intxt){ distinct++; if(!inrun){inrun=1;runstart=k;} }
                        else if(inrun){ size_t len=(k-runstart)/8;
                            if((long)len>=g_minrun){ fprintf(stderr,"SR: run @ %#llx len=%zu first=%#llx\n",
                                 (unsigned long long)(ra+off+runstart),len,
                                 (unsigned long long)(*(uint64_t*)(buf+runstart)-g_base));
                              if(len>bestn){ bestn=len; bestaddr=(uintptr_t)(ra+off+runstart);
                                free(best); best=malloc(len*8);
                                for(size_t j=0;j<len;j++) best[j]=*(uint64_t*)(buf+runstart+j*8)-g_base; } }
                            inrun=0; }
                    }
                    if(inrun){ size_t len=(n-runstart)/8;
                        if((long)len>=g_minrun && len>bestn){ bestn=len; bestaddr=(uintptr_t)(ra+off+runstart);
                            free(best); best=malloc(len*8);
                            for(size_t j=0;j<len;j++) best[j]=*(uint64_t*)(buf+runstart+j*8)-g_base; } }
                    if(distinct>=150){ bigdistinct++;
                        fprintf(stderr,"SR: region %#llx+%#llx prot=%d DISTINCT in-text ptrs=%zu\n",
                                (unsigned long long)ra,(unsigned long long)rsz,info.protection,distinct); }
                }
                off+=chunk;
            }
            regions++;
        }
        a+=sz;
    }
    fprintf(stderr,"SR: scanned %d regions; dense regions=%d; best run @ %#lx len=%zu\n",
            regions,bigdistinct,bestaddr,bestn);
    if(best && g_out){ FILE*f=fopen(g_out,"wb"); if(f){ fwrite(best,8,bestn,f); fclose(f); } }
    return 0;
}
__attribute__((destructor)) static void at_exit_scan(void){
    g_tlo=getenv("TXTLO")?strtoull(getenv("TXTLO"),0,0):0x5040;
    g_thi=getenv("TXTHI")?strtoull(getenv("TXTHI"),0,0):(0x5040+0x1ccae20);
    g_out=getenv("OUT"); g_minrun=getenv("MINRUN")?atoi(getenv("MINRUN")):150;
    main_scan();
}

// Late dumper: resolve the CEDAR plugin at dlopen, then snapshot every segment's LIVE bytes +
// slide at process TEARDOWN (destructor) — the latest point, when all lazily-built bss
// structures are in their final state. Env CAPDIR = output dir; CAPNAME = substring (default CEDAR).
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static const struct mach_header_64 *g_hdr=0; static intptr_t g_slide=0; static int g_found=0;
static const char *CAPDIR(){ const char*e=getenv("CAPDIR"); return e?e:"/tmp"; }
static const char *CAPNAME(){ const char*e=getenv("CAPNAME"); return e?e:"CEDAR"; }

static void dump_image(void){
    if(!g_found) return;
    char path[1024]; FILE*mf;
    snprintf(path,sizeof path,"%s/manifest.txt",CAPDIR()); mf=fopen(path,"w");
    if(mf) fprintf(mf,"slide %#lx\nbase %#lx\n",(unsigned long)g_slide,(unsigned long)g_hdr);
    const uint8_t *p=(const uint8_t*)g_hdr; uint32_t ncmds=g_hdr->ncmds; const uint8_t*lc=p+sizeof(struct mach_header_64);
    int segidx=0;
    for(uint32_t i=0;i<ncmds;i++){ const struct load_command*c=(const struct load_command*)lc;
        if(c->cmd==LC_SEGMENT_64){ const struct segment_command_64*s=(const struct segment_command_64*)lc;
            if(s->filesize>0 && strcmp(s->segname,"__LINKEDIT")!=0){
                const void*live=(const void*)((uintptr_t)s->vmaddr + g_slide);
                snprintf(path,sizeof path,"%s/seg%02d_%s.bin",CAPDIR(),segidx,s->segname);
                FILE*f=fopen(path,"wb"); if(f){ fwrite(live,1,(size_t)s->vmsize,f); fclose(f); }
                if(mf) fprintf(mf,"seg %d name=%s vmaddr=%#llx vmsize=%#llx fileoff=%#llx filesize=%#llx initprot=%d\n",
                               segidx,s->segname,(unsigned long long)s->vmaddr,(unsigned long long)s->vmsize,
                               (unsigned long long)s->fileoff,(unsigned long long)s->filesize,s->initprot);
            }
            segidx++;
        }
        lc+=c->cmdsize;
    }
    if(mf) fclose(mf);
}
void *cap_dlopen(const char *path, int mode){
    void *h=dlopen(path,mode);
    if(!g_found && path && strstr(path,CAPNAME())){
        uint32_t c=_dyld_image_count();
        for(uint32_t i=0;i<c;i++){ const char*nm=_dyld_get_image_name(i);
            if(nm && strstr(nm,CAPNAME())){ g_hdr=(const struct mach_header_64*)_dyld_get_image_header(i);
                g_slide=_dyld_get_image_vmaddr_slide(i); g_found=1; break; } }
    }
    return h;
}
__attribute__((destructor)) static void at_exit_dump(void){ dump_image(); }
#define INTERPOSE(repl,orig) \
  __attribute__((used)) static struct { const void *r; const void *o; } \
  _ip_##orig __attribute__((section("__DATA,__interpose"))) = { (const void*)repl, (const void*)orig };
INTERPOSE(cap_dlopen, dlopen)

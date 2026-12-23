// audrv.m — dlopen a de-PACEd AU binary and DRIVE it: factory -> Open -> set format -> Initialize
// -> Render. Proves the plugin FUNCTIONS with PACE's init bypassed.   audrv <macho> <factorySym>
// DUMP_LO/DUMP_SZ/DUMP_OUT env: after dlopen (post-ctors, pre-Open) dump an image VA range and exit.
#import <AudioToolbox/AudioToolbox.h>
#import <AudioUnit/AudioUnit.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
static volatile long g_phase=0; // 0=none, >0 = ctor index+1
static void segv(int s, siginfo_t *si, void *uc){
    void *bt[48]; int n=backtrace(bt,48);
    fprintf(stderr,"\n*** SIG%d at fault_addr=%p  (phase/ctor#=%ld) ***\n", s, si->si_addr, g_phase);
    unsigned long slide=0;
    for(uint32_t i=0;i<_dyld_image_count();i++){const char*nm=_dyld_get_image_name(i);
        if(nm&&strstr(nm,"CEDAR")){ slide=(unsigned long)_dyld_get_image_vmaddr_slide(i);
            fprintf(stderr,"CEDAR image base=%p slide=%#lx\n",_dyld_get_image_header(i),slide);}}
    ucontext_t *u=(ucontext_t*)uc;
#if defined(__arm64__)
    if(u&&u->uc_mcontext){
        struct __darwin_arm_thread_state64 *ss=&u->uc_mcontext->__ss;
        unsigned long pc=(unsigned long)ss->__pc, lr=(unsigned long)ss->__lr;
        fprintf(stderr,"PC=%#lx (CEDAR+%#lx)  LR=%#lx (CEDAR+%#lx)  SP=%#llx\n",
                pc, pc-slide, lr, lr-slide, (unsigned long long)ss->__sp);
        for(int i=0;i<29;i++){ unsigned long v=(unsigned long)ss->__x[i];
            fprintf(stderr,"  x%-2d=%#018lx%s", i, v, (v>slide && v-slide<0x3000000)?" (CEDAR+?)":"");
            if(i%3==2) fprintf(stderr,"\n"); }
        fprintf(stderr,"\n");
    }
#elif defined(__x86_64__)
    if(u&&u->uc_mcontext){
        unsigned long pc=(unsigned long)u->uc_mcontext->__ss.__rip;
        unsigned long long rsp=(unsigned long long)u->uc_mcontext->__ss.__rsp;
        fprintf(stderr,"RIP=%#lx (CEDAR+%#lx)  RSP=%#llx\n", pc, pc-slide, rsp);
        fprintf(stderr,"  rdi=%#llx rsi=%#llx rdx=%#llx rax=%#llx rbx=%#llx rbp=%#llx\n",
            (unsigned long long)u->uc_mcontext->__ss.__rdi,(unsigned long long)u->uc_mcontext->__ss.__rsi,
            (unsigned long long)u->uc_mcontext->__ss.__rdx,(unsigned long long)u->uc_mcontext->__ss.__rax,
            (unsigned long long)u->uc_mcontext->__ss.__rbx,(unsigned long long)u->uc_mcontext->__ss.__rbp);
        fprintf(stderr,"  stack return-addrs in CEDAR (off):\n");
        unsigned long long *sp=(unsigned long long*)rsp;
        for(int i=0;i<256;i++){ unsigned long v=(unsigned long)sp[i];
            if(v>slide && v-slide<0x3000000) fprintf(stderr,"    [rsp+%#x] CEDAR+%#lx\n", i*8, v-slide); }
    }
#endif
    backtrace_symbols_fd(bt,n,2);
    _exit(139);
}
typedef OSStatus (*SetPropProc)(void *self, AudioUnitPropertyID, AudioUnitScope, AudioUnitElement, const void *, UInt32);
typedef OSStatus (*InitProc)(void *self);
typedef OSStatus (*RenderProc)(void *self, AudioUnitRenderActionFlags *, const AudioTimeStamp *, UInt32, UInt32, AudioBufferList *);
static OSStatus inCb(void *r, AudioUnitRenderActionFlags *f, const AudioTimeStamp *t, UInt32 b, UInt32 n, AudioBufferList *io){
    (void)r;(void)f;(void)t;(void)b;(void)n;
    for (UInt32 i=0;i<io->mNumberBuffers;i++){ float *p=io->mBuffers[i].mData; UInt32 c=io->mBuffers[i].mDataByteSize/4; for(UInt32 j=0;j<c;j++) p[j]=((float)random()/(float)RAND_MAX)*2-1; }
    return noErr;
}
int main(int argc, char **argv){
    setvbuf(stdout,NULL,_IONBF,0); setvbuf(stderr,NULL,_IONBF,0);
    if (argc<3){ fprintf(stderr,"usage: audrv <macho> <factorySym>\n"); return 1; }
    void *h = dlopen(argv[1], RTLD_NOW|RTLD_LOCAL);
    if (!h){ printf("dlopen FAIL: %s\n", dlerror()); return 2; }
    printf("dlopen OK\n");
    // install crash handlers AFTER dlopen: PACE's whitebox uses SIGSEGV/SIGTRAP/SIGBUS
    // during its own decrypt/init at load time; intercepting those breaks it.
    if (!getenv("NOSIG")){
        struct sigaction sa={0}; sa.sa_sigaction=segv; sa.sa_flags=SA_SIGINFO;
        sigaction(SIGSEGV,&sa,NULL); sigaction(SIGBUS,&sa,NULL); sigaction(SIGILL,&sa,NULL); sigaction(SIGTRAP,&sa,NULL);
    }
    if (getenv("DUMP_LO")){
        unsigned long long lo=strtoull(getenv("DUMP_LO"),0,0), sz=strtoull(getenv("DUMP_SZ"),0,0);
        for(uint32_t i=0;i<_dyld_image_count();i++){const char*nm=_dyld_get_image_name(i);
            if(nm&&strstr(nm,"CEDAR")){ uintptr_t b=(uintptr_t)_dyld_get_image_header(i);
                FILE*df=fopen(getenv("DUMP_OUT"),"wb"); fwrite((void*)(b+lo),1,sz,df); fclose(df);
                fprintf(stderr,"dumped baked [%#llx..+%#llx) base=%#lx\n",lo,sz,(unsigned long)b); break; }}
        return 0;
    }
    if (getenv("RELOC")){
        uintptr_t base=0;
        for(uint32_t i=0;i<_dyld_image_count();i++){const char*nm=_dyld_get_image_name(i);
            if(nm&&strstr(nm,"CEDAR")){ base=(uintptr_t)_dyld_get_image_header(i); break; }}
        FILE*rf=fopen(getenv("RELOC"),"rb"); unsigned long long slot,kind,val; long applied=0;
        while(fread(&slot,8,1,rf)==1 && fread(&kind,8,1,rf)==1 && fread(&val,8,1,rf)==1){
            *(volatile uint64_t*)(base+slot) = kind ? (uint64_t)(base+val) : (uint64_t)val; applied++;
        }
        fclose(rf);
        printf("RELOC applied %ld entries (base=%#lx)\n", applied, (unsigned long)base);
    }
    if (getenv("CTORS")){
        uintptr_t base=0;
        for(uint32_t i=0;i<_dyld_image_count();i++){const char*nm=_dyld_get_image_name(i);
            if(nm&&strstr(nm,"CEDAR")){ base=(uintptr_t)_dyld_get_image_header(i); break; }}
        extern char **environ;
        // engine sets an "init-active" flag around the ctor run; the 0x5d14 guard reads it
        unsigned long long fl = getenv("INITFLAG") ? strtoull(getenv("INITFLAG"),0,0) : 0;
        if (fl){ *(volatile unsigned char*)(base+fl) = 1; printf("INITFLAG set @%#llx\n", fl); }
        FILE*cf=fopen(getenv("CTORS"),"rb"); unsigned long long off; long k=0;
        typedef void (*CtorP)(int,char**,char**);
        while(fread(&off,8,1,cf)==1){ g_phase=++k; ((CtorP)(base+off))(0,NULL,environ); }
        fclose(cf); g_phase=0;
        if (fl && !getenv("KEEPFLAG")) *(volatile unsigned char*)(base+fl) = 0;
        printf("CTORS ran %ld (base=%#lx)\n", k, (unsigned long)base);
    }
    AudioComponentFactoryFunction fac = (AudioComponentFactoryFunction)dlsym(h, argv[2]);
    if (!fac){ printf("factory %s not found\n", argv[2]); return 3; }
    AudioComponentDescription desc = { kAudioUnitType_Effect, 'DClp', 'EDAR', 0, 0 };
    AudioComponentPlugInInterface *pi = fac(&desc);
    if (!pi){ printf("factory returned NULL\n"); return 4; }
    printf("factory OK, interface=%p\n", (void*)pi);
    OSStatus st = pi->Open(pi, (AudioComponentInstance)pi);
    printf("Open -> %d\n", (int)st);
    SetPropProc setp = (SetPropProc)pi->Lookup(kAudioUnitSetPropertySelect);
    InitProc    init = (InitProc)   pi->Lookup(kAudioUnitInitializeSelect);
    RenderProc  rend = (RenderProc) pi->Lookup(kAudioUnitRenderSelect);
    printf("Lookup set=%p init=%p render=%p\n", (void*)setp,(void*)init,(void*)rend);
    if (!setp||!init||!rend){ printf("missing method(s)\n"); return 5; }
    AudioStreamBasicDescription f = {0};
    f.mSampleRate=48000; f.mFormatID=kAudioFormatLinearPCM;
    f.mFormatFlags=kAudioFormatFlagIsFloat|kAudioFormatFlagIsPacked|kAudioFormatFlagIsNonInterleaved;
    f.mBitsPerChannel=32; f.mChannelsPerFrame=2; f.mFramesPerPacket=1; f.mBytesPerFrame=4; f.mBytesPerPacket=4;
    setp(pi, kAudioUnitProperty_StreamFormat, kAudioUnitScope_Input,  0, &f, sizeof(f));
    setp(pi, kAudioUnitProperty_StreamFormat, kAudioUnitScope_Output, 0, &f, sizeof(f));
    UInt32 mx=4096; setp(pi, kAudioUnitProperty_MaximumFramesPerSlice, kAudioUnitScope_Global, 0, &mx, sizeof(mx));
    AURenderCallbackStruct cb = { inCb, NULL };
    setp(pi, kAudioUnitProperty_SetRenderCallback, kAudioUnitScope_Input, 0, &cb, sizeof(cb));
    st = init(pi);
    printf("Initialize -> %d\n", (int)st);
    const UInt32 N=1024;
    AudioBufferList *abl = malloc(sizeof(AudioBufferList)+sizeof(AudioBuffer));
    abl->mNumberBuffers=2; float *L=malloc(N*4),*R=malloc(N*4);
    abl->mBuffers[0]=(AudioBuffer){1,N*4,L}; abl->mBuffers[1]=(AudioBuffer){1,N*4,R};
    AudioTimeStamp ts={0}; ts.mFlags=kAudioTimeStampSampleTimeValid;
    int ok=0;
    for (int k=0;k<200;k++){ AudioUnitRenderActionFlags fl=0; abl->mBuffers[0].mDataByteSize=N*4; abl->mBuffers[1].mDataByteSize=N*4;
        OSStatus rs = rend(pi, &fl, &ts, 0, N, abl); ts.mSampleTime+=N; if(rs==0) ok++; else if(k<3) printf("render rs=%d\n",(int)rs); }
    double acc=0; for (UInt32 i=0;i<N;i++) acc+=L[i]*L[i];
    printf("rendered %d/200 buffers rs=0, output energy=%.3f\n", ok, acc);
    printf(ok>=190 ? "RESULT: FUNCTIONS license-free\n" : "RESULT: render incomplete\n");
    return 0;
}

// Minimal spawn target for Frida ctor capture: dlopen the plugin (which runs the PACE ctor and,
// through it, the plugin's real C++ constructors) and exit. No rendering needed to see the ctors.
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv){
    if(argc<2){ fprintf(stderr,"usage: dlload <plugin>\n"); return 1; }
    void *h = dlopen(argv[1], RTLD_NOW);
    if(!h){ fprintf(stderr,"dlopen failed: %s\n", dlerror()); return 2; }
    printf("loaded %s\n", argv[1]); fflush(stdout);
    sleep(12);                 // stay alive so the Frida tracer can finish capturing + report
    return 0;
}

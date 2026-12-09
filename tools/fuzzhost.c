/* fuzzhost.c: the port's side of tools/fuzzasm.py, the differential fuzzing of single routines
   (docs/port.md, "Fuzzing single routines"). Not part of the port: fuzzasm.py compiles it with
   the port's flags and links it with the port's objects in place of the port's main ([fuzz]
   main), so the routines it calls are the port's own C and translations.

   The project's side is one C file, [fuzz] host_glue, included below (FUZZ_GLUE; UW2's is
   examples/uw2/port/fuzzhost-uw2.c). It defines:

     struct fuzz_region fuzz_regions[]; int fuzz_nregions;
                    the memory a case may set and the routines may change, each a block of
                    host memory at a linear DOS address (the far data, the code segments the
                    translated code reads as data, two scratch segments)
     int fuzz_init(const char *exe);
                    loads what the port loads from the user's EXE and maps the scratch segments
                    into the paragraph map; 0 when ready
     int fuzz_call(const char *kind, unsigned seg, unsigned off, uint32_t *c);
                    runs a call kind of its own (a C entry such as UW2's cSqRt, taking and
                    leaving its values in the emulated registers); 1 when it knew the kind

   tools/vectors.py links a second project file ([vectors] host_glue), compiled as port C so
   that it can include the game's headers, and defines FUZZ_VECTORS when it compiles this one.
   That file defines

     int fuzz_vector(const char *kind, unsigned char *block);
                    runs the routine kind names on the inputs in block (32-bit little-endian
                    words, in the order of the vector target's inputs), setting the globals
                    the routine reads, and writes its outputs as 32-bit words at block + 0x100;
                    1 when it knew the kind

   and a call kind fuzz_call does not know goes to it, with block the memory at seg:off (a
   region's).

   The glue may also define two macros, run around every call:

     FUZZ_BEFORE_CALL()   after the case's memory is set, before the call
     FUZZ_AFTER_CALL()    after the call (also when it halted), before the regions are compared

   for host objects that stand for a region's bytes but are not that memory themselves (BUMPY's
   assembly variables are C objects behind its DGROUP window): before, copy the region's bytes
   into them; after, copy them back, so the case sets them and the comparison sees them. And


     FUZZ_BEFORE_CASE()   at the start of each case, after the regions are put back, before the
                          case's memory is set

   to put back the rest of the host state that stands for DOS's memory (what no region holds), so
   that no case reads what an earlier one left: each case starts from the image, as on fuzzasm's
   DOS side. The page asm_segbase gives the segments no region holds is cleared there too.

   It then serves cases on its standard input, one at a time. Before each case every region is
   put back as it was after fuzz_init. A case is text lines:

     R eax ebx ecx edx esi edi ebp esp ds es ss fs gs flags   the registers (hex)
     M linear hexbytes                                       memory to set first (any number)
     C kind seg off retcs retip                              the call (near, far, int, or the glue's)

   and the answer is the registers in the same order after the call, `S status message` (0 the
   routine returned, 1 the port stopped: port_halt, as at a divide the port does not model), the
   memory that changed (`D linear hexbytes`, runs of changed bytes) and `E`. The kinds `near`
   and `far` call seg:off (an EXE paragraph and offset, as ASM_JMP takes them) through the
   translated code's machine (runtime/port/x86/asmrt.h): the translation there, or the
   hand-written C its glue sends the call to. */
#include <setjmp.h>
#include <signal.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "port.h"
#include "x86/asmrt.h"

struct fuzz_region { const char *name; unsigned char *p; uint32_t lin, size; unsigned char *saved; };

extern int asm_level;

/* what the port's main gives the rest of the port */
int port_trace;
void port_log(const char *fmt, ...) { (void)fmt; }
void port_fatal(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}
static sigjmp_buf halted;
static char halt_why[256];
void port_halt(const char *why)
{
    snprintf(halt_why, sizeof halt_why, "%s", why);
    siglongjmp(halted, 1);
}
/* a case that runs past FUZZ_CASE_SECONDS (default 60) is stopped as a halt "timeout": a fault
   that loops for ever in the port is reported, not a hung run (fuzzasm.py counts it as agreement
   only when DOS ran away too). */
static void on_alarm(int sig)
{
    (void)sig;
    snprintf(halt_why, sizeof halt_why, "timeout");
    siglongjmp(halted, 1);
}
void port_on_flip(void) {}

#ifndef FUZZ_GLUE
#error "compile with -DFUZZ_GLUE='\"path\"': the project's regions and call kinds ([fuzz] host_glue)"
#endif
#include FUZZ_GLUE

static unsigned char *at(uint32_t lin)
{
    int i;
    for (i = 0; i < fuzz_nregions; i++)
        if (lin >= fuzz_regions[i].lin && lin < fuzz_regions[i].lin + fuzz_regions[i].size)
            return fuzz_regions[i].p + (lin - fuzz_regions[i].lin);
    return NULL;
}

#ifdef FUZZ_VECTORS
int fuzz_vector(const char *kind, unsigned char *block);
#endif

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

/* The port writes a case makes, in order (port << 8 | value), for fuzzasm */
static uint32_t outs[1 << 20];   /* INs are logged too (song_tick passed 1 << 17) */
static int nouts;
static void log_out(uint16_t port, uint8_t v) { if (nouts < (1 << 20)) outs[nouts++] = (uint32_t)port << 8 | v; }
/* Every IN reads 0 but the display status ports (3DAh, 3BAh), which follow a retrace
   pattern counted per case (three reads out, three in: bit 3 on 3DAh, bit 7 on 3BAh), so a retrace wait ends; each
   read is logged among the port writes as port | 10000h (fuzzasm.py's on_in, the same) */
static int nin;
/* a case's scripted answers (fuzzasm.py's regs['ins'], `I port v1 v2 ...` lines after `R`): each
   port answers its values in order, the last one repeated */
#define IN_PORTS 16
#define IN_VALUES 0x14000   /* 81920: past a 65536-read wait (fuzzasm.py refuses more) */
static struct { unsigned port; int n, pos; uint8_t v[IN_VALUES]; } ins[IN_PORTS];
static int nins;
static int in_zero(uint16_t port)
{
    int v = 0, i;
    for (i = 0; i < nins; i++)
        if (ins[i].port == port) {
            v = ins[i].v[ins[i].pos < ins[i].n ? ins[i].pos : ins[i].n - 1];
            ins[i].pos++;
            if (nouts < (1 << 20)) outs[nouts++] = ((uint32_t)port | 0x10000u) << 8 | (uint32_t)v;
            return v;
        }
    if (port == 0x3DA || port == 0x3BA) v = (nin++ / 3) % 2 ? (port == 0x3DA ? 0x08 : 0x80) : (port == 0x3DA ? 0x80 : 0x08);   /* the other bit in the opposite phase */
    if (nouts < (1 << 20)) outs[nouts++] = ((uint32_t)port | 0x10000u) << 8 | (uint32_t)v;
    return v;
}

int main(int argc, char **argv)
{
    static char line[1 << 21];
    uint32_t r[14];
    int i;
    struct fuzz_region *R = fuzz_regions;
    unsigned case_seconds = getenv("FUZZ_CASE_SECONDS") ? (unsigned)atoi(getenv("FUZZ_CASE_SECONDS")) : 60;
    if (argc < 2) { fprintf(stderr, "usage: fuzzhost EXE\n"); return 2; }
    if (fuzz_init(argv[1])) return 1;
    for (i = 0; i < fuzz_nregions; i++) {
        R[i].saved = malloc(R[i].size);
        memcpy(R[i].saved, R[i].p, R[i].size);
    }
    asm_out_hook = log_out;         /* fuzzasm compares the routine's port writes (`O port value` lines) */
    asm_in_hook = in_zero;          /* and every IN reads 0, as on fuzzasm's DOS side */
    printf("READY\n");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        if (line[0] == 'R') {
            for (i = 0; i < fuzz_nregions; i++) memcpy(R[i].p, R[i].saved, R[i].size);
            asm_nowhere_clear();    /* And the page of the segments no region holds */
#ifdef FUZZ_BEFORE_CASE
            FUZZ_BEFORE_CASE();
#endif
            sscanf(line + 1, "%x %x %x %x %x %x %x %x %x %x %x %x %x %x", &r[0], &r[1], &r[2], &r[3], &r[4],
                   &r[5], &r[6], &r[7], &r[8], &r[9], &r[10], &r[11], &r[12], &r[13]);
            nins = 0;
            asm_stdin_n = asm_stdin_pos = 0;
        } else if (line[0] == 'S') {       /* DOS's standard input, hex bytes */
            char *q = line + 1, *e;
            for (;; q = e) {
                unsigned long v = strtoul(q, &e, 16);
                if (e == q || asm_stdin_n >= (int)sizeof asm_stdin) break;
                asm_stdin[asm_stdin_n++] = (uint8_t)v;
            }
        } else if (line[0] == 'I' && nins < IN_PORTS) {
            char *q = line + 2, *e;
            ins[nins].port = (unsigned)strtoul(q, &e, 16);
            ins[nins].n = 0; ins[nins].pos = 0;
            for (q = e; ins[nins].n < IN_VALUES; q = e) {
                unsigned long v = strtoul(q, &e, 16);
                if (e == q) break;
                ins[nins].v[ins[nins].n++] = (uint8_t)v;
            }
            if (ins[nins].n) nins++;
        } else if (line[0] == 'M') {
            uint32_t lin = (uint32_t)strtoul(line + 2, NULL, 16);
            char *h = strchr(line + 2, ' ');
            for (h = h ? h + 1 : line + strlen(line); h[0] && h[1] && h[0] != '\n'; h += 2, lin++) {
                unsigned char *p = at(lin);
                if (p) *p = (unsigned char)(hexval(h[0]) << 4 | hexval(h[1]));
            }
        } else if (line[0] == 'C') {
            char kind[64];
            unsigned seg, off, rcs, rip;
            int status = 0;
            uint32_t c = 0;
            sscanf(line + 2, "%63s %x %x %x %x", kind, &seg, &off, &rcs, &rip);
            EAX = r[0]; EBX = r[1]; ECX = r[2]; EDX = r[3]; ESI = r[4]; EDI = r[5]; EBP = r[6]; ESP = r[7];
            SET_DS(r[8]); SET_ES(r[9]); SET_SS(r[10]); SET_FS(r[11]); SET_GS(r[12]);
            asm_set_flags((uint16_t)r[13]);
            asm_level = 0;
            halt_why[0] = 0;
#ifdef FUZZ_BEFORE_CALL
            FUZZ_BEFORE_CALL();
#endif
            signal(SIGALRM, on_alarm);
            alarm(case_seconds);
            if (sigsetjmp(halted, 1)) status = 1;
            else if (!strcmp(kind, "near")) c = asm_call(ASM_JMP(seg, off), (uint16_t)rip);
            else if (!strcmp(kind, "far")) c = asm_callf(ASM_JMP(seg, off), (uint16_t)rcs, (uint16_t)rip);
            else if (!strcmp(kind, "int")) {
                /* An interrupt handler: the flags (the case's, as fuzzasm's DOS side
                   pushes them), then the far return address. It ends by an iret (the runtime's
                   run1 counts its flags), or by a retf after taking the flags itself: the runtime
                   sees that as the return of an outer call (SP 6 bytes up, not 4), and it is this
                   one's */
                uint16_t sp0 = SP;
                push16((uint16_t)(r[13] | 2));
                c = asm_callf(ASM_JMP(seg, off), (uint16_t)rcs, (uint16_t)rip);
                if (c && !ASM_IS_JMP(c) && ASM_RETKIND(c) == ASM_RETKIND(ASM_RETF) && SP == sp0) c = 0;
            }
            else if (!fuzz_call(kind, seg, off, &c)
#ifdef FUZZ_VECTORS
                     && !(at(seg * 16u + off) && fuzz_vector(kind, at(seg * 16u + off)))
#endif
                    ) {
                status = 1; snprintf(halt_why, sizeof halt_why, "unknown kind %s", kind);
            }
            if (!status && c) { status = 1; snprintf(halt_why, sizeof halt_why, "returned past the call (%08X)", c); }
            alarm(0);
#ifdef FUZZ_AFTER_CALL
            FUZZ_AFTER_CALL();
#endif
            printf("R %x %x %x %x %x %x %x %x %x %x %x %x %x %x\n", EAX, EBX, ECX, EDX, ESI, EDI, EBP, ESP,
                   asm_ds, asm_es, asm_ss, asm_fs, asm_gs, asm_flags());
            printf("S %d %s\n", status, halt_why);
            for (i = 0; i < fuzz_nregions; i++) {
                uint32_t k = 0;
                while (k < R[i].size) {
                    uint32_t e;
                    if (R[i].p[k] == R[i].saved[k]) { k++; continue; }
                    for (e = k; e < R[i].size && R[i].p[e] != R[i].saved[e]; e++) ;
                    printf("D %x ", R[i].lin + k);
                    for (; k < e; k++) printf("%02x", R[i].p[k]);
                    putchar('\n');
                }
            }
            for (i = 0; i < nouts; i++) printf("O %x %x\n", outs[i] >> 8, outs[i] & 0xFF);
            nouts = 0;
            nin = 0;
            printf("E\n");
            fflush(stdout);
        }
    }
    return 0;
}

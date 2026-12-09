r"""Differential fuzzing of single routines: the original's bytes against the port's C
(docs/port.md, "Fuzzing single routines").

    python3 tools/fuzzasm.py [--config PATH] [--quick | --deep] [--seed N] [--only NAME[,NAME...]] [--list]
                             [--coverage] [-v] [-j N]

The replay sessions test the routines the program reaches in them. This tests routines one at a
time, on inputs no session gives them: for each target ([fuzz] targets, a Python file of T()
definitions; UW2's is examples/uw2/port/fuzz_targets.py) it runs the routine's own bytes (from
the user's EXE, which the gate proves the matched sources build byte for byte) in an x86
emulator, Unicorn, and the port's code for the same routine (its translation by
tools/asm2c.py, or its hand-written C through the glue, or a C entry) in tools/fuzzhost.c, on
the same registers and memory, and compares what each leaves: the registers, the flags the
routine's callers read, and every byte of memory it changed. The inputs are random (seeded,
so a run is reproducible: the seed is printed, and --seed repeats it) and edge cases (0, 1,
-1, 7FFFh, 8000h, FFFFh, the boundaries each routine has). --quick (the default, a few
seconds) runs a few hundred cases of each target, --deep tens of thousands with a new seed.
A difference is reported with its inputs, and the run exits 1.

-j N (default: the machine's cores) spreads the targets over N processes, each with
its own emulator and fuzzhost; each target draws its cases from its own generator, as in the serial
run (-j 1), so the cases are the same and the report is the same but for the times. A case that left
state behind for later ones would make the verdicts depend on which targets ran before in the same
process: the two runs agreeing on a seed is the check that none does.

A case in which the original, stopped with an error, ran bytes of the program's code it had written
itself (BUMPY: UNPACK on a corrupted file, its output running over the program) is counted and
not compared: the port's code is C, not those bytes.

Both sides start each case from the same memory: the EXE's image loaded at the port's load
segment (LOAD, the targets file's, default 800h, the port's PORT_LOAD_SEG), so segment values
are the same on both sides, with two scratch segments, E000 for data and F000 for the stack.
A divide that faults stops both (Unicorn takes the interrupt; the port stops where DOS would
have run the handler), and that counts as agreement. Memory below the stack pointer at the
end is not compared: it is what the routine pushed and popped, which hand-written C does not
always reproduce; a target with stack=True compares it too (C that keeps the original's stack
bytes: a wrong return address pushed before a call shows only there). Memory the original changes outside the targets file's REGIONS (the memory the
port has) is reported.

Unicorn 2.1.4's emu_start, in 16-bit mode, takes a linear address and sets IP to it minus
CS's base, modulo 64 KB: pass the linear address (CS * 16 + IP), as this does. A caller that
passes the offset alone works only while CS's base is 0 modulo 64 KB (tools/ailcheck.py's
driver segment, 1000h).

The targets file imports this module (import fuzzasm) for T, the input helpers (base_regs,
setw, word, EDGE16) and the constants, and defines TARGETS (a list of T), REGIONS (the
[lo, hi) linear ranges the port has) and any constants it changes (LOAD, SCRATCH, STACK, MEMTOP).

A routine entered as an interrupt handler is called with kind 'int': the flags
(the case's), RET_CS and RET_IP pushed, as an int instruction leaves them; it ends at RET_CS:RET_IP
whether it leaves by an iret or, having taken the flags itself, by a retf (fuzzhost.c the same).

DOS's own services are not there: an int stops the case ('int N') unless the targets file lists it in
DOS_INTS, a set of (interrupt, AH): (0x21, 0x25) sets the vector of interrupt AL to
DS:DX and (0x21, 0x35) returns it in ES:BX, on the interrupt vector table at linear 0, as DOS does
(nothing else: no flags, no other register), and the routine goes on. The port must model the same
calls on its own vector table, and the host glue give that table as a region at linear 0.
(0x21, 0x0B), (0x21, 0x07) and (0x21, 0x08) are standard input: the case's
characters in regs['stdin'] (bytes), whose status 0Bh gives in AL (FFh: one waits; 0: none) and
which 07h and 08h read into AL; the port's asm_int answers them from the runtime's asm_stdin, which
fuzzhost fills (`S` line).

A case may script the answers of IN: the generator puts regs['ins'] = {port:
[values]} and the port's reads answer the values in order, the last one repeated (a device that
acknowledges, times out or passes a probe); any other port reads 0, or the retrace pattern on
3DAh/3BAh. Both sides answer the same, and every read is logged and compared with the port writes.

Needs Unicorn (pip install unicorn==2.1.4; tools/requirements.txt) and the port's objects
(tools/portbuild.py; --coverage uses the coverage build and writes a .profraw for
tools/coverage.py).
"""
import os, sys, re, time, zlib, random, struct, argparse, subprocess

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
EXHUME = os.path.dirname(here)
# the targets file imports this module by name, also when it runs as a script
sys.modules.setdefault('fuzzasm', sys.modules[__name__])
try:
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_INSN, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn import x86_const as X
except ImportError:
    sys.exit('fuzzasm.py: needs Unicorn (.venv/bin/pip install unicorn==2.1.4)')
import portcfg

CFG, ARGV = portcfg.cli()
root = CFG.root
EXE = CFG.exe_path
LOAD = 0x800                           # the port's PORT_LOAD_SEG
SCRATCH, STACK = 0xE000, 0xF000        # fuzzhost's scratch segments
MEMTOP = 0x110000
RET_NEAR = 0xFFF0                      # a near call's return address (in the routine's CS)
RET_CS, RET_IP = 0x0010, 0x0000        # a far call's (linear 100h, never code)
# the regions the port has (the host glue's fuzz_regions): memory outside them that the original
# changes is memory the port cannot model, and is reported; the targets file sets them
REGIONS = []
TARGETS = []
AUDIT_CODE = False                     # --audit-code
DOS_INTS = set()                       # (interrupt, AH) DOS calls modelled on the vector table
REGS = ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp', 'ds', 'es', 'ss', 'fs', 'gs', 'flags']
UREG = [X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX, X.UC_X86_REG_ESI,
        X.UC_X86_REG_EDI, X.UC_X86_REG_EBP, X.UC_X86_REG_ESP, X.UC_X86_REG_DS, X.UC_X86_REG_ES,
        X.UC_X86_REG_SS, X.UC_X86_REG_FS, X.UC_X86_REG_GS, X.UC_X86_REG_EFLAGS]
FLAGBITS = {'cf': 0, 'pf': 2, 'af': 4, 'zf': 6, 'sf': 7, 'df': 10, 'of': 11}
# The flags a target compares unless it names its own (T's flags): [fuzz] flags sets them for a
# project (BUMPY: PF and AF too, once its runtime set them), set before the targets load
ALLFLAGS = ('cf', 'zf', 'sf', 'of', 'df')
GPR = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp', 'ds', 'es', 'ss', 'fs', 'gs')


# ---- the two machines ------------------------------------------------------------------------

def load_image():
    """The EXE's load module at LOAD:0 with its relocations applied, as DOS loads it, in a 1 MB
    (and 64 KB) memory. The linear address is what Unicorn's 16-bit emu_start takes."""
    exe = open(EXE, 'rb').read()
    hdr = struct.unpack_from('<H', exe, 8)[0] * 16
    nrel, relat = struct.unpack_from('<H', exe, 6)[0], struct.unpack_from('<H', exe, 0x18)[0]
    img = bytearray(exe[hdr:])
    for i in range(nrel):
        off, seg = struct.unpack_from('<HH', exe, relat + 4 * i)
        lin = seg * 16 + off
        if lin + 2 <= len(img):
            struct.pack_into('<H', img, lin, (struct.unpack_from('<H', img, lin)[0] + LOAD) & 0xFFFF)
    mem = bytearray(MEMTOP)
    mem[LOAD * 16:LOAD * 16 + len(img)] = img
    return bytes(mem)


class Dos:
    """The original: Unicorn on the EXE's image."""

    def __init__(self, image=None):
        self.pristine = image or load_image()
        self.mu = Uc(UC_ARCH_X86, UC_MODE_16)
        self.mu.mem_map(0, MEMTOP)
        self.mu.mem_write(0, self.pristine)
        self.mu.hook_add(UC_HOOK_INTR, self.on_int)
        self.outs = []
        self.mu.hook_add(UC_HOOK_INSN, self.on_out, None, 1, 0, X.UC_X86_INS_OUT)
        self.mu.hook_add(UC_HOOK_INSN, self.on_in, None, 1, 0, X.UC_X86_INS_IN)
        self.nin = 0
        self.ins = {}; self.inpos = {}
        self.dirty = False
        self.touched = []

    def on_out(self, uc, port, size, v, ud):
        # The port writes, in order, a word as two bytes (as the port's asm_out16)
        for i in range(size): self.outs.append(((port + i) & 0xFFFF) << 8 | (v >> 8 * i) & 0xFF)

    def on_in(self, uc, port, size, ud):
        # Every IN reads 0 but the display status ports (3DAh colour, 3BAh mono),
        # which follow a retrace pattern counted per case: three reads out of retrace, three in (bit 3
        # on 3DAh, bit 7 on 3BAh), so a wait for the retrace ends; each read is logged among the port writes
        # (port | 10000h), so a wait loop removed or changed shows (fuzzhost.c the same)
        v = 0
        if port in self.ins:
            # a case's own answers (regs['ins'] = {port: [values]}, the last one repeated)
            seq = self.ins[port]; i = self.inpos.get(port, 0); self.inpos[port] = i + 1
            v = seq[min(i, len(seq) - 1)] & 0xFF
        elif port in (0x3DA, 0x3BA):
            on, off = (0x08, 0x80) if port == 0x3DA else (0x80, 0x08)
            v = on if (self.nin // 3) % 2 else off   # the other bit in the opposite phase: a wait on the wrong bit ends elsewhere
            self.nin += 1
        self.outs.append(((port | 0x10000) << 8) | v)
        return v

    def on_int(self, uc, n, ud):
        ah = uc.reg_read(X.UC_X86_REG_AH)
        if (n, ah) in DOS_INTS and n == 0x21 and ah in (0x25, 0x35):
            # DOS's set and get vector (Unicorn goes on after the int, with no frame pushed)
            v = uc.reg_read(X.UC_X86_REG_AL) * 4
            if ah == 0x25:
                uc.mem_write(v, struct.pack('<HH', uc.reg_read(X.UC_X86_REG_DX), uc.reg_read(X.UC_X86_REG_DS)))
            else:
                off, seg = struct.unpack('<HH', bytes(uc.mem_read(v, 4)))
                uc.reg_write(X.UC_X86_REG_BX, off); uc.reg_write(X.UC_X86_REG_ES, seg)
            return
        if (n, ah) in DOS_INTS and n == 0x21 and ah in (0x0B, 0x07, 0x08) and (ah == 0x0B or self.stdin):
            # Standard input, the case's characters (regs['stdin']): 0Bh says whether
            # one waits (AL FFh or 0), 07h and 08h read it; a read with none left would wait for
            # ever in DOS, and stops the case as an interrupt not modelled
            al = (0xFF if self.stdin else 0) if ah == 0x0B else self.stdin.pop(0)
            uc.reg_write(X.UC_X86_REG_AL, al)
            return
        self.intr = n
        uc.emu_stop()

    def run(self, regs, mem, kind, seg, off, watch=False):
        if getattr(self, 'fresh', False):
            # a machine stopped inside an interrupt does not always start cleanly again
            self.__init__(self.pristine)
            self.fresh = False    # Once (it stayed set: every later case made a new machine)
        mu = self.mu
        if self.dirty:
            # The pages the last case changed (the others are the image's already)
            for c in self.touched: mu.mem_write(c, self.pristine[c:c + 4096])
            # Unicorn keeps the code it translated from bytes the host then rewrites (a
            # write through mem_write is not a store the CPU sees), so after putting the image back it
            # would run what the last case left there, and after a case's own memory it would run what
            # was there before: the translations of every page the last case changed, and of every
            # range this case sets, are dropped (a case whose memory set code ran the image's code: an
            # int 8 case that set two bytes of song_tick's passed when its DOS run faults)
            for c in self.touched: mu.ctl_remove_cache(c, c + 4096)
        if getattr(self, 'flush', False):
            # the last case ended abnormally and may have written over code: Unicorn keeps the code it
            # translated from those bytes after the host's mem_write puts them back, so later cases ran
            # the damaged code (BUMPY: an UNPACK case running wild failed every case after it)
            mu.ctl_flush_tb()
            self.flush = False
        self.dirty = True
        for lin, b in mem:
            mu.mem_write(lin, bytes(b))
            if len(b) and lin < MEMTOP: mu.ctl_remove_cache(lin, min(lin + len(b), MEMTOP))
        r = dict(regs)
        ss, sp = r['ss'], r['esp'] & 0xFFFF
        if kind == 'int':
            # An interrupt's frame: the flags, then the return address
            sp = (sp - 6) & 0xFFFF
            mu.mem_write(ss * 16 + sp, struct.pack('<HHH', RET_IP, RET_CS, (r['flags'] | 2) & 0xFFFF))
            stop = RET_CS * 16 + RET_IP
        elif kind == 'far':
            sp = (sp - 4) & 0xFFFF
            mu.mem_write(ss * 16 + sp, struct.pack('<HH', RET_IP, RET_CS))
            stop = RET_CS * 16 + RET_IP
        else:
            sp = (sp - 2) & 0xFFFF
            mu.mem_write(ss * 16 + sp, struct.pack('<H', RET_NEAR))
            stop = (seg + LOAD) * 16 + RET_NEAR
        r['esp'] = (r['esp'] & 0xFFFF0000) | sp
        for k, u in zip(REGS, UREG):
            mu.reg_write(u, r[k] | (0x2 if k == 'flags' else 0))
        mu.reg_write(X.UC_X86_REG_CS, seg + LOAD)
        self.intr = None
        self.outs = []
        self.nin = 0
        self.ins = {p: list(v) for p, v in regs.get('ins', {}).items()}; self.inpos = {}
        self.stdin = list(regs.get('stdin', []))
        status = 'ret'
        hooks = []
        if AUDIT_CODE:
            # --audit-code: an instruction run from bytes this case's memory changed in
            # the program's code (below DGROUP): a generator that wrote over code the case runs
            lo, hi = LOAD * 16, LOAD * 16 + (CFG.dgroup_para or 0x1000) * 16
            # Not counted: a byte once the routine itself writes it (self-modifying code, such as the
            # blitters' patched opcode, which a case sets as an earlier call left it and the routine
            # rewrites before it runs).
            set_code = {lin + i for lin, b in mem for i, v in enumerate(bytes(b))
                        if lo <= lin + i < hi and v != self.pristine[lin + i]}
            self.ran_set = []
            def hit(uc, addr, size, ud):
                if any(addr + i in set_code for i in range(size)): self.ran_set.append(addr)
            def wrote(uc, acc, addr, size, value, ud):
                for i in range(size): set_code.discard(addr + i)
            for lin, b in mem:
                a0, a1 = max(lin - 15, lo), min(lin + len(b), hi)
                if a0 < a1 and any(lin + i in set_code for i in range(len(b))):
                    hooks.append(mu.hook_add(UC_HOOK_CODE, hit, None, a0, a1 - 1))
                    hooks.append(mu.hook_add(UC_HOOK_MEM_WRITE, wrote, None, a0, a1 - 1))
        if watch:
            # ran_own_code: every write into the code below DGROUP, and every instruction run there
            lo, hi = LOAD * 16, LOAD * 16 + (CFG.dgroup_para or 0x1000) * 16
            wrote, ran = set(), []
            def w_hook(uc, acc, addr, size, value, ud):
                for i in range(size): wrote.add(addr + i)
            def c_hook(uc, addr, size, ud):
                if not ran and any(addr + i in wrote for i in range(size)): ran.append(addr)
            hooks.append(mu.hook_add(UC_HOOK_MEM_WRITE, w_hook, None, lo, hi - 1))
            hooks.append(mu.hook_add(UC_HOOK_CODE, c_hook, None, lo, hi - 1))
        try:
            mu.emu_start((seg + LOAD) * 16 + off, stop, count=600_000_000)
        except UcError as e:
            status = f'error {e}'
        for h in hooks: mu.hook_del(h)
        if self.intr is not None:
            status = f'int {self.intr:X}'
            self.fresh = True
        elif status == 'ret' and (mu.reg_read(X.UC_X86_REG_CS) * 16 + mu.reg_read(X.UC_X86_REG_IP)) != stop:
            status = 'runaway'
        if status != 'ret':
            self.flush = True
        out = {k: mu.reg_read(u) for k, u in zip(REGS, UREG)}
        after = self.read_all()
        self.touched = [c for c in range(0, MEMTOP, 4096) if after[c:c + 4096] != self.pristine[c:c + 4096]]
        ch = changed(self.pristine, after, mem, self.touched)
        if watch: self.ran_own = bool(ran)
        return status, out, ch

    def read_all(self):
        """The machine's memory up to MEMTOP. Into one buffer kept for every case
        (Unicorn's mem_read makes and zeroes a new one each time, a megabyte a case)."""
        try:
            import ctypes
            from unicorn.unicorn_py3.unicorn import uclib
            if getattr(self, '_rbuf', None) is None: self._rbuf = ctypes.create_string_buffer(MEMTOP)
            if uclib.uc_mem_read(self.mu._uch, 0, self._rbuf, MEMTOP) == 0: return self._rbuf.raw
        except (ImportError, AttributeError):
            pass
        return bytes(self.mu.mem_read(0, MEMTOP))

    def ran_own_code(self, regs, mem, kind, seg, off, d):
        """Whether the original, stopped with an error, ran bytes of the program's code
        that this run wrote itself (UNPACK on a corrupted file: its output ran past the buffer, through
        the wrap at 1 MB, over the program and its own code, and then it ran them). The port's code is
        C, not those bytes, so it cannot follow, and such a case is not compared. Only a case that
        ended in an error after writing below DGROUP is run again, watched; the case's own memory is
        not this run's writing (a generator writing over code is still a difference)."""
        lo, hi = LOAD * 16, LOAD * 16 + (CFG.dgroup_para or 0x1000) * 16
        if not d[0].startswith('error') or not any(lo <= a < hi for a in d[2]): return False
        self.run(regs, mem, kind, seg, off, watch=True)
        return self.ran_own


def changed(before, after, preset, pages=None):
    """{linear: byte} of the bytes that differ, before being the image with the case's own
    memory laid over it. pages: the 4 KB pages where after differs from before, if known.
    Only those pages and the ones the case's memory falls in are looked at, and
    each a whole page at a time (the bytes that differ found in C, not one by one in Python): the
    same answer, for a fraction of the memory traffic that kept parallel runs from scaling."""
    C = 4096
    over = {}           # page -> the image's page with the case's memory laid over it, in order
    for lin, b in preset:
        b = bytes(b); hi = min(lin + len(b), MEMTOP)
        for c in range(lin - lin % C, hi, C):
            e = over.get(c)
            if e is None: e = over[c] = bytearray(before[c:c + C])
            s0, s1 = max(lin, c), min(hi, c + C)
            e[s0 - c:s1 - c] = b[s0 - lin:s1 - lin]
    if pages is None:
        pages = [c for c in range(0, MEMTOP, C) if after[c:c + C] != before[c:c + C]]
    out = {}
    for c in sorted(set(pages) | set(over)):
        x, y = over.get(c, before[c:c + C]), after[c:c + C]
        if x == y: continue
        d = (int.from_bytes(x, 'little') ^ int.from_bytes(y, 'little')).to_bytes(len(y), 'little')
        for m in _NONZERO.finditer(d): out[c + m.start()] = y[m.start()]
    return out


_NONZERO = re.compile(rb'[^\x00]')


IN_VALUES = 0x14000     # fuzzhost.c's IN_VALUES: the answers it holds per port


class Port:
    """The port: tools/fuzzhost.c, linked with the port's objects."""

    def __init__(self, exe):
        self.p = subprocess.Popen([exe, EXE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        if self.p.stdout.readline().strip() != 'READY': sys.exit('fuzzasm.py: fuzzhost did not start')

    def run(self, regs, mem, kind, seg, off):
        w = self.p.stdin
        w.write('R ' + ' '.join(f'{regs[k]:x}' for k in REGS) + '\n')
        for pt, seq in regs.get('ins', {}).items():
            if len(seq) > IN_VALUES or len(regs['ins']) > 16:
                sys.exit(f'fuzzasm.py: a case scripts {len(seq)} answers of port {pt:x} (fuzzhost holds {IN_VALUES} for 16 ports)')
            w.write(f'I {pt:x} ' + ' '.join(f'{v & 0xFF:x}' for v in seq) + '\n')
        if regs.get('stdin'):
            if len(regs['stdin']) > 256: sys.exit('fuzzasm.py: a case scripts more than 256 characters of standard input')
            w.write('S ' + ' '.join(f'{v & 0xFF:x}' for v in regs['stdin']) + '\n')
        for lin, b in mem:
            w.write(f'M {lin:x} {bytes(b).hex()}\n')
        rcs, rip = (RET_CS, RET_IP) if kind in ('far', 'int') else (0, RET_NEAR)
        w.write(f'C {kind} {seg:x} {off:x} {rcs:x} {rip:x}\n')
        w.flush()
        rl = self.p.stdout.readline().split()
        if not rl: sys.exit('fuzzasm.py: fuzzhost stopped (it crashed; run the case in a debugger)')
        out = {k: int(v, 16) for k, v in zip(REGS, rl[1:])}
        st = self.p.stdout.readline().rstrip('\n').split(' ', 2)
        status = 'ret' if st[1] == '0' else 'halt ' + (st[2] if len(st) > 2 else '')
        mem_out = {}
        base = {}
        for lin, b in mem:
            for i, v in enumerate(b): base[lin + i] = v
        self.outs = []
        while True:
            l = self.p.stdout.readline()
            if l.startswith('E') or not l: break
            if l.startswith('O'):
                _, a, v = l.split(); self.outs.append(int(a, 16) << 8 | int(v, 16)); continue
            _, a, h = l.split()
            a = int(a, 16); b = bytes.fromhex(h)
            for i, v in enumerate(b): mem_out[a + i] = v
        # fuzzhost reports changes against the image; the case's own memory is the baseline here
        for a, v in base.items():
            if a in mem_out and mem_out[a] == v: del mem_out[a]
            elif a not in mem_out and v != self.image_byte(a): mem_out[a] = self.image_byte(a)
        return status, out, mem_out

    image = None

    def image_byte(self, a): return Port.image[a]

    def close(self):
        self.p.stdin.close(); self.p.wait()


# ---- inputs ------------------------------------------------------------------------------------

EDGE16 = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x3FFF, 0x4000, 0x5A82, 0x7FFE, 0x7FFF, 0x8000, 0x8001,
          0xC000, 0xFF00, 0xFFFE, 0xFFFF]


def word(rng, k):
    return EDGE16[k] if k < len(EDGE16) else rng.getrandbits(16)


def base_regs(rng):
    """Random general registers (the routine must not depend on what it does not take), the
    scratch segment in DS and ES, the stack segment with SP near its top."""
    r = {k: rng.getrandbits(32) for k in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp')}
    r.update(esp=0xFF00, ds=SCRATCH, es=SCRATCH, ss=STACK, fs=SCRATCH, gs=SCRATCH,
             flags=rng.choice([0, 1, 0x40, 0x80, 0x800, 0x8C1]))
    return r


def setw(r, name, v):
    big = {'ax': 'eax', 'bx': 'ebx', 'cx': 'ecx', 'dx': 'edx', 'si': 'esi', 'di': 'edi', 'bp': 'ebp', 'sp': 'esp'}
    if name in big: r[big[name]] = (r[big[name]] & 0xFFFF0000) | (v & 0xFFFF)
    elif name in ('dh', 'bh', 'ch', 'ah'):
        e = 'e' + name[0] + 'x'; r[e] = (r[e] & ~0xFF00) | (v & 0xFF) << 8
    elif name in ('dl', 'bl', 'cl', 'al'):
        e = 'e' + name[0] + 'x'; r[e] = (r[e] & ~0xFF) | (v & 0xFF)
    else: r[name] = v


# ---- the targets ------------------------------------------------------------------------------

class T:
    """A routine: name, its code segment (EXE paragraph) and offset, how it is called in DOS
    (near, far) and in the port (the same, or a C entry's kind), its inputs (a function of the
    random generator and the case number giving registers and memory), and what to compare."""

    def __init__(self, name, seg, off, call, gen, port=None, regs=GPR, flags=None, what='',
                 mem=True, ignore=(), note='', heavy=False, ports=False, stack=False):
        self.name, self.seg, self.off, self.call, self.gen = name, seg, off, call, gen
        self.port = port or call
        self.regs, self.what, self.mem = regs, what, mem
        self.flags = ALLFLAGS if flags is None else flags      # [fuzz] flags, as load_targets set it
        self.ignore, self.note, self.heavy = ignore, note, heavy
        self.ports = ports      # Compare the port writes too (OUT, in order, value for value)
        self.stack = stack      # Compare the memory below the final SP too (what was pushed
                                # and popped: return addresses before calls), for C that keeps the stack bytes


# ---- running ---------------------------------------------------------------------------------

def build_host(coverage=False, vectors=None):
    """fuzzhost.c compiled with the project's glue ([fuzz] host_glue) and linked with the port's
    objects, in place of the port's main ([fuzz] main). vectors, tools/vectors.py's glue file
    ([vectors] host_glue), is compiled as port C (it may include the game's headers) and linked
    too, with fuzzhost.c compiled to pass it the call kinds it does not know (FUZZ_VECTORS):
    that host is build/vectors/fuzzhost."""
    import portbuild, portcheck, sources
    P = portcfg.port(CFG); F = portcfg.fuzz(CFG)
    if not F.host_glue: sys.exit('fuzzasm.py: [fuzz] host_glue is not set')
    out = portcfg.variant_out(CFG, 'cov' if coverage else '')
    exe = os.path.join(out, P.exe)
    if not os.path.exists(exe) and not os.path.exists(exe + '.exe'):      # .exe on Windows
        sys.exit(f'fuzzasm.py: build the port first (tools/portbuild.py{" --coverage" if coverage else ""})')
    game = portcfg.game_sources(CFG)
    objs = [os.path.join(out, sources.stem(p) + '.o') for p in game]
    for p in portbuild.port_sources():
        if p.endswith(os.sep + F.main.replace('/', os.sep)): continue
        objs.append(portbuild.port_object(out, p))
    _, libs, extra = portbuild.sound_deps()
    objs += [os.path.join(out, 'deps', os.path.basename(p)[:-2] + '.o') for p in extra]
    host = os.path.join(CFG.build, 'vectors' if vectors else 'fuzz' + ('-cov' if coverage else ''), 'fuzzhost')
    os.makedirs(os.path.dirname(host), exist_ok=True)
    src = os.path.join(here, 'fuzzhost.c')
    newest = max(os.path.getmtime(o) for o in objs + [src, F.host_glue] + ([vectors] if vectors else []))
    # what the host was built with: another glue file needs a new build whatever the times say
    stamp = host + '.glue'
    built = '\n'.join([F.host_glue, vectors or ''])
    old = open(stamp).read() if os.path.exists(stamp) else None
    if os.path.exists(host) and os.path.getmtime(host) >= newest and old == built: return host
    cov = ['-fprofile-instr-generate', '-fcoverage-mapping'] if coverage else []
    vec = ['-DFUZZ_VECTORS'] if vectors else []
    r = subprocess.run([portcheck.host_cc()] + portbuild.PORT_FLAGS + cov + vec + [f'-DFUZZ_GLUE="{F.host_glue}"', '-c', '-o', host + '.o', src],
                       capture_output=True, text=True)
    if r.returncode: sys.exit('fuzzasm.py: fuzzhost.c does not compile:\n' + r.stderr[-3000:])
    if vectors:
        cc = portcheck.host_cc()
        r = subprocess.run([cc] + portbuild.PORT_FLAGS + portcheck.layout_flags(cc) + ['-c', '-o', host + '-vectors.o', vectors],
                           capture_output=True, text=True, cwd=root)
        if r.returncode: sys.exit(f'fuzzasm.py: {vectors} does not compile:\n' + r.stderr[-3000:])
        objs = objs + [host + '-vectors.o']
    r = subprocess.run([portcheck.host_cc(), '-o', host] + (['-fprofile-instr-generate'] if coverage else []) + [host + '.o'] + objs +
                       portbuild.pkg_config('--libs') + libs, capture_output=True, text=True)
    if r.returncode: sys.exit('fuzzasm.py: fuzzhost does not link:\n' + r.stderr[-3000:])
    with open(stamp, 'w') as f: f.write(built)
    return host


def fmt_regs(r, keys):
    return ' '.join(f'{k}={r[k]:x}' for k in keys)


def compare(t, regs_in, mem_in, dos, port):
    """'' when they agree, else what differs."""
    ds, dr, dm = dos
    ps, pr, pm = port
    if ds.startswith('int ') and ps.startswith('halt'): return ''    # a fault in both
    if ds == 'runaway' and ps == 'halt timeout': return ''           # a loop in both (fuzzhost's FUZZ_CASE_SECONDS)
    if ds != 'ret' or ps != 'ret': return f'DOS {ds}, port {ps}'
    bad = []
    for k in t.regs:
        a, b = dr[k], pr[k]
        if k in ('ds', 'es', 'ss', 'fs', 'gs'): a &= 0xFFFF; b &= 0xFFFF
        if a != b: bad.append(f'{k} {a:x} against {b:x}')
    for f in t.flags:
        a, b = dr['flags'] >> FLAGBITS[f] & 1, pr['flags'] >> FLAGBITS[f] & 1
        if a != b: bad.append(f'{f.upper()} {a} against {b}')
    if t.mem:
        sp = dr['esp'] & 0xFFFF
        ss = dr['ss'] & 0xFFFF
        dead = (ss * 16, ss * 16 + sp)     # below the final SP: what was pushed and popped
        if t.stack: dead = (0, 0)          # stack=True: compared too
        def keep(a): return not (dead[0] <= a < dead[1]) and not any(lo <= a < hi for lo, hi in t.ignore)
        dk = {a: v for a, v in dm.items() if keep(a)}
        pk = {a: v for a, v in pm.items() if keep(a)}
        outside = [a for a in dk if not any(lo <= a < hi for lo, hi in REGIONS)]
        if outside: bad.append(f'DOS wrote outside the regions the port has: {min(outside):X}..{max(outside):X}')
        if dk != pk:
            diff = sorted(a for a in set(dk) | set(pk) if dk.get(a) != pk.get(a))
            bad.append(f'memory: {len(diff)} bytes differ, from {diff[0]:X} (DOS ' +
                       ' '.join(f'{dk.get(a, -1) & 0xFF:02x}' if a in dk else '--' for a in diff[:8]) + '; port ' +
                       ' '.join(f'{pk[a]:02x}' if a in pk else '--' for a in diff[:8]) + ')')
    return '; '.join(bad)


def load_targets():
    """[fuzz] targets: the project's file of T() definitions, which sets TARGETS and REGIONS and
    may change LOAD, SCRATCH, STACK and MEMTOP."""
    F = portcfg.fuzz(CFG)
    if not F.targets: sys.exit('fuzzasm.py: [fuzz] targets is not set')
    if F.flags is not None:
        bad = [f for f in F.flags if f not in FLAGBITS]
        if bad: sys.exit(f'fuzzasm.py: [fuzz] flags: {bad} not in {sorted(FLAGBITS)}')
        globals()['ALLFLAGS'] = tuple(F.flags)
    m = portcfg.load_module(F.targets, 'fuzz_targets')
    for k in ('REGIONS', 'LOAD', 'SCRATCH', 'STACK', 'MEMTOP', 'RET_NEAR', 'RET_CS', 'RET_IP', 'DOS_INTS'):
        if hasattr(m, k): globals()[k] = getattr(m, k)
    return m.TARGETS


def main(argv):
    targets_all = load_targets()
    ap = argparse.ArgumentParser(description='Differential fuzzing of single routines, DOS bytes against the port.')
    ap.add_argument('--quick', action='store_true')
    ap.add_argument('--deep', action='store_true')
    ap.add_argument('--cases', type=int)
    ap.add_argument('--seed', type=int)
    ap.add_argument('--only')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--coverage', action='store_true')
    ap.add_argument('-v', action='store_true')
    ap.add_argument('-j', '--jobs', type=int, default=os.cpu_count() or 1,
                    help='processes to spread the cases over (default: the cores, %(default)s); -j 1 runs them in this one')
    ap.add_argument('--audit-code', action='store_true', help='report each case that runs code from bytes its own memory '
                    'changed in the program\'s code (a generator writing over code); the port is not run')
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    if a.list:
        for t in targets_all: print(f'{t.name:22s} {t.seg:04X}:{t.off:04X} {t.call:4s}  {t.what}')
        return 0
    n = a.cases or (10000 if a.deep else 200)
    seed = a.seed if a.seed is not None else (random.SystemRandom().getrandbits(31) if a.deep else 1)
    jobs = max(1, a.jobs)
    targets = [t for t in targets_all if not a.only or any(t.name.startswith(o) for o in a.only.split(','))]
    host = build_host(a.coverage)
    env_cov = os.path.join(CFG.build, 'coverage', 'fuzz-%p.profraw')
    if a.coverage:
        os.makedirs(os.path.dirname(env_cov), exist_ok=True)
        os.environ['LLVM_PROFILE_FILE'] = env_cov
    t0 = time.time()
    if a.audit_code:
        global AUDIT_CODE
        AUDIT_CODE = True
        dos = Dos(); found = 0
        for t in targets:
            rng = random.Random(seed ^ zlib.crc32(t.name.encode()))
            nt = max(1, n // 5) if t.heavy and not a.cases else n
            hits = []
            for k in range(nt):
                regs, mem = t.gen(rng, k)
                dos.run(regs, mem, t.call, t.seg, t.off)
                if dos.ran_set: hits.append((k, dos.ran_set[0]))
            if hits:
                found += 1
                k, x = hits[0]
                print(f'{t.name:22s} AUDIT {len(hits)} of {nt} cases run code their memory changed; first case {k}, '
                      f'at {(x - LOAD * 16) >> 4 << 4:05X}+ (linear {x:X}, image offset {x - LOAD * 16:X})')
            elif a.v: print(f'{t.name:22s} ok   {nt} cases')
        print(f'fuzzasm --audit-code: {len(targets)} routines, {found} run code their cases changed, seed {seed}, {time.time() - t0:.1f} s')
        return 1 if found else 0
    print(f'fuzzasm: {len(targets)} routines, {n} cases each ({max(1, n // 5)} for the decoders), seed {seed}' +
          (' (--coverage)' if a.coverage else '') + (f', {jobs} processes' if jobs > 1 else ''))
    total_bad = 0; cases_run = 0
    for t, nt, st in (run_parallel(targets, n, a, seed, host, jobs) if jobs > 1 else run_serial(targets, n, a, seed, host)):
        cases_run += nt
        total_bad += st['bad']
        for _, line in sorted(st['lines']): print(line)
        bad, tf, wrote, own, first = st['bad'], st['tf'], st['wrote'], st['own'], st['first']
        print(f'{t.name:22s} {"ok  " if not bad else "DIFF"} {nt} cases{f", {tf} faulted in both" if tf else ""}'
              f'{f", {wrote} wrote memory" if wrote else ""}'
              f'{f", {own} ran over their own code in DOS (not compared)" if own else ""}'
              f'{f", {bad} differ; first {first}" if bad else ""}  ({st["secs"]:.1f} s)')
    print(f'fuzzasm: {len(targets)} routines, {cases_run} cases, {total_bad} differ, seed {seed}, '
          f'{time.time() - t0:.1f} s')
    return 1 if total_bad else 0


def cases_of(t, n, a):
    return max(1, n // 5) if t.heavy and not a.cases else n     # the decoders write up to 64 KB a case


def run_chunk(t, rng, k0, k1, dos, port, verbose):
    """Cases k0 to k1 - 1 of target t, rng as it stands before case k0: the counts, the first case
    that differs (the lowest) and, with verbose, a line for each case that differs."""
    st = dict(bad=0, tf=0, wrote=0, own=0, first=None, first_k=None, lines=[], secs=0.0)
    t1 = time.time()
    for k in range(k0, k1):
        regs, mem = t.gen(rng, k)
        d = dos.run(regs, mem, t.call, t.seg, t.off)
        if dos.ran_own_code(regs, mem, t.call, t.seg, t.off, d):
            st['own'] += 1
            if verbose: st['lines'].append((k, f'  {t.name} case {k}: DOS ran over its own code ({d[0]}), not compared'))
            continue
        p = port.run(regs, mem, t.port, t.seg, t.off)
        if d[0].startswith('int'): st['tf'] += 1
        sp_end = d[1]['ss'] * 16 + (d[1]['esp'] & 0xFFFF)
        if any(not (d[1]['ss'] * 16 <= x < sp_end) for x in d[2]): st['wrote'] += 1
        why = compare(t, regs, mem, d, p)
        if not why and t.ports and dos.outs != port.outs:
            n_ = next((i for i in range(min(len(dos.outs), len(port.outs))) if dos.outs[i] != port.outs[i]), min(len(dos.outs), len(port.outs)))
            f_ = lambda o: ' '.join(f'{x >> 8:x}<{x & 0xFF:02x}' for x in o[n_:n_ + 4]) or 'none'
            why = f'port writes: {len(dos.outs)} against {len(port.outs)}, from write {n_} (DOS {f_(dos.outs)}; port {f_(port.outs)})'
        if why:
            st['bad'] += 1
            if st['first'] is None:
                st['first_k'] = k
                st['first'] = f'case {k}: in {fmt_regs(regs, ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"))}' + \
                              (f', {sum(len(b) for _, b in mem)} bytes of memory' if mem else '') + f': {why}'
            if verbose: st['lines'].append((k, f'  {t.name} case {k}: {why}'))
    st['secs'] = time.time() - t1
    return st


def run_serial(targets, n, a, seed, host):
    """One process: every target's cases in order, one machine and one fuzzhost for all."""
    dos = Dos(); port = Port(host); Port.image = dos.pristine
    for t in targets:
        nt = cases_of(t, n, a)
        yield t, nt, run_chunk(t, random.Random(seed ^ zlib.crc32(t.name.encode())), 0, nt, dos, port, a.v)
    port.close()


# -j N, the targets spread over N processes, each with its own machine and fuzzhost.
# A worker runs a whole target, drawing its cases from the target's own generator as the serial run
# does (the cases are the same: drawing them is a large part of the work, about 6,500 s of BUMPY's
# 4-hour deep set, so it is done in the workers, not by the parent). The results come back in the
# targets' order.
_W = {}


def _w_init(host):
    import multiprocessing.util
    _W['targets'] = {t.name: t for t in (TARGETS or load_targets())}
    _W['dos'] = Dos(); _W['port'] = Port(host); Port.image = _W['dos'].pristine
    multiprocessing.util.Finalize(None, _W['port'].close, exitpriority=10)   # fuzzhost ends (coverage: its .profraw)


def _w_target(name, seed, nt, verbose):
    t = _W['targets'][name]
    return run_chunk(t, random.Random(seed ^ zlib.crc32(t.name.encode())), 0, nt, _W['dos'], _W['port'], verbose)


def run_parallel(targets, n, a, seed, host, jobs):
    import multiprocessing as mp
    from concurrent.futures import ProcessPoolExecutor
    ctx = mp.get_context('fork' if 'fork' in mp.get_all_start_methods() else 'spawn')
    with ProcessPoolExecutor(min(jobs, len(targets)), mp_context=ctx, initializer=_w_init, initargs=(host,)) as ex:
        work = [(t, cases_of(t, n, a), ex.submit(_w_target, t.name, seed, cases_of(t, n, a), a.v)) for t in targets]
        for t, nt, f in work:
            yield t, nt, f.result()


if __name__ == '__main__':
    sys.exit(main(ARGV))

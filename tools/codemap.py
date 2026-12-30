"""Which bytes of a program's code segments are instructions and which are data, from the EXE alone, and how that is known:
for tools/objasm.py, which writes them as assembler. It is asked of what tools/exeobj.py (P) leaves out of the C and the library.

That bytes decode says nothing: nearly any do. A byte is code only when something shows that the processor comes to it:

  function    exeobj.py found a function of the compiler's there (its head says how): its code, from its entry through its
              jumps and its switches. What none of its paths reaches is code too when the compiler made the function, since it
              writes nothing but code in front of a function's tables (cgdriver.c:62-66)
  library     a module of the library calls it, or the start-up does, by its tables too (`#pragma startup`)
  called      an instruction that is code calls it, or jumps to it, or runs on into it
  vector      it is put in an interrupt's vector: INT 21h, function 25h, or a store in segment 0
  table       it is in a table that an indirect jump or call reads, whose length a compare in front of the jump says
  likely      it is named by a far pointer in the data, by one that code keeps in memory, by a table that an indirect jump reads
              but whose length nothing says, or a word that the EXE relocates is where it is in `mov AX,PARAGRAPH; mov DS,AX` or in
              a far call of a known function; and it reads as code to every end it has. This is no proof, and is counted apart
  unseen      nothing names it and nothing seen comes to it, and from its first byte to its last it is routines, one behind the other:
              routines() says what that asks. It is no proof either, and never counted with what is shown or likely. How far it can be trusted
              is measured in each program: false_alarms() asks the same of the program's own data, where every yes is wrong

A path is followed as the processor would: it ends at a jump, a return, or what does not come back (INT 20h, INT 21h with 4Ch,
31h or 0). Behind a call it goes on, unless the routine takes its own return address, as one does that has its arguments
behind the call: then nothing shows what lies there. A path that comes to bytes that are no instruction of a program of these
years, or where a relocated word would be half in an instruction or in its opcode, was not one: what it had since its last
branch or call is no code. What registers hold is followed on the way, as far as numbers, paragraphs and table entries go: so
is an address that is pushed for a return, a jump through a register that a table loaded, by an index or by a table of tables,
and a number in an instruction that other code writes over.

All the rest is data, and says why:

  switch table   the compiler's, or one that the search above read
  used           an instruction reads or writes it, by its place in the code segment, or in a segment whose paragraph it loaded;
                 as many bytes as it takes, or with an index all up to the next place that something names
  pointer        a word that the EXE relocates
  padding        one byte, 90h or 0, that takes what is behind it to an even address, behind code that does not run on
  unknown        nothing says what it is. It may be code that nothing seen calls"""
import bisect, re, struct
from collections import defaultdict
import compiled
from iced_x86 import Code, CpuidFeature, Decoder, FlowControl as FC, MemorySizeExt, Mnemonic as M, OpKind, Register as R

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
CPU = {CpuidFeature.INTEL8086, CpuidFeature.INTEL186, CpuidFeature.INTEL286, CpuidFeature.INTEL386, CpuidFeature.FPU, CpuidFeature.FPU287, CpuidFeature.FPU387}
ENDS = {'_exit', '__exit', '_abort'}                             # of the library: they do not come back
HALF = {R.AL: (R.AX, 0), R.AH: (R.AX, 8), R.BL: (R.BX, 0), R.BH: (R.BX, 8), R.CL: (R.CX, 0), R.CH: (R.CX, 8), R.DL: (R.DX, 0), R.DH: (R.DX, 8)}
WORDS = (R.AX, R.BX, R.CX, R.DX, R.SI, R.DI, R.BP, R.DS, R.ES)
SHOWN = ('function', 'library', 'called', 'vector', 'table')     # and 'likely' and 'unseen', which are not
# what shows that no instruction lies behind one
STOPS = ('runs into what is no instruction', 'behind a call to a routine that takes its return address')
PREFIX = b'\x26\x2e\x36\x3e\x64\x65\x66\x67\xf0\xf2\xf3'; TEXT = re.compile(rb'[ -~]{8}')
# instructions that data read as code often have and routines hardly ever
ODD = {M.AAA, M.AAS, M.AAM, M.AAD, M.DAA, M.DAS, M.HLT, M.INTO, M.BOUND, M.SALC, M.LAHF, M.SAHF, M.CMC, M.INSB, M.INSW, M.OUTSB, M.OUTSW, M.INT1, M.INT3, M.ARPL}


def waits(b, a, emulated=None):
    """1 when the byte at a of b belongs to the instruction behind it: the wait of one of the 8087, or the NOP of an FWAIT as the emulator has it, else 0"""
    if emulated == 'FIWRQQ': return 1
    k = a + 1 + (b[a + 1:a + 2] in (b'\x26', b'\x2e', b'\x36', b'\x3e')); return int(b[a] == 0x9B and k < len(b) and 0xD8 <= b[k] <= 0xDF)


class Piece:
    """a run of bytes of one code segment that some object of the link has: [lo, hi) in the image, its paragraph, and whether its C is right"""
    __slots__ = ('lo', 'hi', 'para', 'name', 'c')
    def __init__(s, lo, hi, para, name, c=False): s.lo, s.hi, s.para, s.name, s.c = lo, hi, para, name, c
    org = property(lambda s: s.para * 16)


class CodeMap:
    """ins: {place: length} of the instructions; how: {place: what shows it}; tables: {place: [targets]} (0: an empty entry);
    used: {place: (bytes, the instruction that names it)}; names: [(place of the word, what kind, place it means, the instruction)] of the words
    of instructions that hold an address the EXE has no relocation for; data: [(from, to, why)] of what is no instruction in a piece"""

    def __init__(s, P, pieces, matched=()):
        s.P = P; s.pieces = sorted(pieces, key=lambda p: p.lo); s._lo = [p.lo for p in s.pieces]; s.img = P.image; s.matched = set(matched); s.right = {p.name for p in s.pieces if p.c}
        s.ins = {}; s.how = {}; s.tables = {}; s.table_of = {}; s.used = {}; s.names = {}; s.inner = {}; s.behind = {}; s.pads = set()
        s.calls_through = set(); s.kept = {}; s.jumps = []; s.eats = {}; s.table_ends = {}; s.far = {}; s.patched = {}; s.places = {P.dg + v for v in P.starts}; s._inside = {}; s._inside_n = 0
        s.relocated = sorted(P.rel)
        s.find(); s.unseen(); s.rest()

    # ---------------------------------------------------------------- places
    def piece(s, a):
        k = bisect.bisect_right(s._lo, a) - 1
        return s.pieces[k] if k >= 0 and a < s.pieces[k].hi else None

    def at(s, para, off):
        """the piece's place of an offset in a code segment, or None when it is in none of the program's"""
        a = para * 16 + (off & 0xFFFF); p = s.piece(a); return a if p and p.para == para else None

    def dec(s, a, org):
        return Decoder(16, s.img[a:a + 16], ip=a - org).decode()

    def bad(s, i, a, hi):
        """can the instruction i at a not be one of the program?"""
        if i.code == Code.INVALID or a + i.len > hi or i.mnemonic in (M.SALC, M.INVALID) or not all(f in CPU for f in i.cpuid_features()): return True
        if i.mnemonic == M.INT and i.immediate8 in range(0x34, 0x3E): return True              # the emulator's, which nothing has turned back: what is behind it reads otherwise
        k = bisect.bisect_left(s.relocated, a - 1)
        while k < len(s.relocated) and s.relocated[k] < a + i.len:
            r = s.relocated[k]; k += 1
            if r == a - 1 or r == a + i.len - 1: return True                                  # half in it
            d = Decoder(16, s.img[a:a + 16], ip=0); d.decode(); c = d.get_constant_offsets(i); ok = set()
            if c.has_immediate and c.immediate_size == 2: ok.add(a + c.immediate_offset)
            if c.has_immediate and c.immediate_size == 4: ok |= {a + c.immediate_offset, a + c.immediate_offset + 2}
            if c.has_immediate2: ok.add(a + c.immediate_offset2)
            if c.has_displacement and c.displacement_size == 2: ok.add(a + c.displacement_offset)
            if i.op_count and i.op0_kind == OpKind.FAR_BRANCH16: ok = {a + 3}
            if r not in ok: return True
        return False

    def takes_return(s, t):
        """does the routine at t take its own return address, as one with its arguments behind the call does? Its code up to
        the first branch: a POP with nothing of its own on the stack, the word above its saved BP, or [SP] through a register"""
        if t in s.eats: return s.eats[t]
        s.eats[t] = False; p = s.piece(t)
        if not p: return False
        a = t; deep = 0; bp = None; sp = {}
        for _ in range(40):
            i = s.dec(a, p.org)
            if s.bad(i, a, p.hi): break
            m = i.mnemonic; op = lambda k: i.op_register(k) if k < i.op_count and i.op_kind(k) == OpKind.REGISTER else None
            mem = any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count))
            if m == M.POP and deep <= 0: s.eats[t] = True; break
            if mem and i.memory_index == R.NONE and i.memory_base in ({R.BP} if bp is not None else set()) | set(sp) and i.memory_segment == R.SS and m != M.LEA:
                here = bp if i.memory_base == R.BP and R.BP not in sp else sp[i.memory_base]; d = i.memory_displacement & 0xFFFF; d -= (d & 0x8000) * 2
                if 0 <= d - here < 2: s.eats[t] = True; break
            if m in (M.PUSH, M.PUSHF): deep += 2
            elif m in (M.POP, M.POPF): deep -= 2
            elif m == M.MOV and op(1) == R.SP and op(0) is not None:
                sp[op(0)] = deep
                if op(0) == R.BP: bp = deep
            elif m in (M.PUSHA, M.POPA, M.LEAVE, M.ENTER) or op(0) == R.SP: break
            if i.flow_control != FC.NEXT and i.flow_control != FC.INTERRUPT: break
            a += i.len
        return s.eats[t]

    # ---------------------------------------------------------------- the paths
    def trace(s, start, why, state=None, sure=True):
        """follows the code from start. sure: what it finds is kept as it is found; else only when every path ends
        well, and then {place: length} of it. state: what is known of the registers there"""
        ins = {}; how = {}; todo = [(start, why, dict(state or {}), None)]; tables = []
        have = lambda a: a in s.ins or a in ins
        while todo:
            a, why, st, run = todo.pop(); p = s.piece(a); run = []; cs = p and ('seg', p.para)
            while p and not have(a):
                if a == p.hi:
                    q = s.piece(a)
                    if q and q.para == p.para: p = q                # it runs on into the next piece
                i = s.dec(a, p.org); n = i.len
                w = waits(s.img, a, s.P.fp.get(a)); n = w + s.dec(a + w, p.org).len
                if a >= p.hi or s.bad(i, a, p.hi) or w and s.bad(s.dec(a + 1, p.org), a + 1, p.hi) or not s.fits(a, n, ins):
                    if not sure: return None
                    if s.fits(a, n, ins) or a >= p.hi:
                        for x in run: ins.pop(x, None); how.pop(x, None); s.dropped(x)
                    s.behind.setdefault(run[-1] if run and run[-1] in ins else a, STOPS[0]); break
                ins[a] = n; how[a] = why; run.append(a); why = 'called' if why in SHOWN else why
                go, more, end = s.step(i, a, n, p, st, cs, sure)
                todo += [(t, 'called' if why in SHOWN else why, dict(st), None) for t in go]
                if sure: tables += more
                if end: break
                if go or i.flow_control in (FC.CALL, FC.INDIRECT_CALL): run = []
                a += n
            else:
                if not p and not sure: return None
                if p and sure: tables += s.again(a, p, st, cs, ins)
        if not sure: return ins
        s.ins.update(ins); s.how.update(how); s.jumps += tables; return ins

    def again(s, a, p, st, cs, ins):
        """a path that comes to code already followed, with other values in the registers: what the instructions up to the next branch do with them"""
        more = []
        for _ in range(10):
            n = ins.get(a) or s.ins.get(a)
            if not n: break
            i = s.dec(a, p.org); _, m, end = s.step(i, a, n, p, st, cs, True); more += m
            if end or i.flow_control != FC.NEXT: break
            a += n
        return more

    def dropped(s, a):
        for k in [k for k, v in s.names.items() if v[2] == a]: del s.names[k]
        for k in [k for k, v in s.used.items() if v[1] == a]: del s.used[k]

    def fits(s, a, n, more):
        """has [a, a + n) nothing of another instruction, unless it is the inside of one that jumps come into?"""
        return not any(x in s.ins or x in more for x in range(a + 1, a + n)) and not any((x in s.ins and x + s.ins[x] > a) or (x in more and x + more[x] > a) for x in range(max(0, a - 14), a)) and not any(x in s.table_of for x in range(a, a + n))

    def step(s, i, a, n, p, st, cs, sure):
        """what the instruction i at a says: (where it can go besides behind it, the indirect jumps, whether the path ends),
        and st, what the registers hold behind it: numbers, and segments as ('seg', paragraph) or ('dgroup',)"""
        go = []; more = []; m = i.mnemonic; fc = i.flow_control; P = s.P; end = False
        reg = lambda k: i.op_register(k) if k < i.op_count and i.op_kind(k) == OpKind.REGISTER else None
        c = None
        def field():
            d = Decoder(16, s.img[a:a + 16], ip=0); return d.get_constant_offsets(d.decode())
        def names(at, kind, to):
            if at not in P.rel: s.names[at] = kind, to, a
        def handler(v, seg, at):
            """an interrupt's: the offset v that the word at `at` holds, in the segment seg"""
            if isinstance(v, int) and isinstance(seg, tuple) and seg[0] == 'seg':
                t = s.at(seg[1], v)
                if t is not None: s.roots.append((t, 'vector', {})); at is not None and names(at, 'code', t)
        if fc in (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH, FC.CALL) and i.op_count:
            far = i.op0_kind == OpKind.FAR_BRANCH16
            if far: t = i.far_branch_selector * 16 + i.far_branch16 if a + 3 in P.rel else None; q = t is not None and s.piece(t); t = t if q and q.para == i.far_branch_selector else None
            else:
                t = s.at(p.para, i.near_branch_target)
                # (a near call to a routine of another segment, as an assembler makes of an `extrn X:far` inside a segment: the distance is right, CS is not)
                if t is None and s.P.far_code and s.piece(p.org + i.near_branch_target): t = p.org + i.near_branch_target
            if not far and i.near_branch_target != a + n - p.org: names(a + n - 2, 'near', p.org + i.near_branch_target) if n > 2 else None
            if t is not None:
                go.append(t)
            if fc == FC.UNCONDITIONAL_BRANCH: end = True
            if fc == FC.CALL:
                to = i.far_branch_selector * 16 + i.far_branch16 if far else p.org + i.near_branch_target
                if P.lib.get(to) in ENDS and not P.at.get(p.lo): end = True; s.behind[a] = 'behind a call that does not come back'
                elif t is not None and s.takes_return(t): end = True; s.behind[a] = STOPS[1]
                s.lost(st)
                # (a callee's DS is its own affair: what C calls has to give it back)
        elif fc in (FC.INDIRECT_BRANCH, FC.INDIRECT_CALL):
            more.append((a, p, dict(st))); end = fc == FC.INDIRECT_BRANCH
            if fc == FC.INDIRECT_CALL: s.lost(st)
        elif fc in (FC.RETURN, FC.EXCEPTION):
            end = True; top = st.get('stack', [])[::-1]
            # an address that the code itself put on the stack is where the return goes
            if m == M.RETF and len(top) > 1 or m == M.IRET and len(top) > 2: s.returns(top[0], top[1][0], names, st)
            elif m == M.RET and top: s.returns(top[0], cs, names, st)
        elif m == M.INT:
            v = i.immediate8; ah = s.half(st, R.AH)
            if v == 0x21 and ah == 0x25: handler(st.get(R.DX), st.get(R.DS), st.get('at DX'))
            if v in (0x20, 0x27) or v == 0x21 and ah in (0x4C, 0x31, 0): end = True; s.behind[a] = 'behind the end of the program'
            s.lost(st, (R.AX,))
        if c is None and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)) or m in (M.LEA,): s.memory(i, a, p, st, cs, field(), handler, names)
        # the registers
        if fc == FC.NEXT:
            r = reg(0); v = None; at = None
            if m == M.MOV and r is not None:
                if i.op1_kind in (OpKind.IMMEDIATE16, OpKind.IMMEDIATE8):
                    f = a + field().immediate_offset; v = s.segment(P.rel[f]) if f in P.rel else i.immediate(1) & (0xFFFF if i.op1_kind == OpKind.IMMEDIATE16 else 0xFF); at = f if f not in P.rel and i.op1_kind == OpKind.IMMEDIATE16 else None
                elif reg(1) == R.CS: v = cs
                elif reg(1) is not None: v = st.get(reg(1)) if reg(1) not in HALF else s.half(st, reg(1)); at = st.get(('at', reg(1)))
                elif i.op1_kind == OpKind.MEMORY and r in WORDS: v = s.entry(i, a, p, st)
            elif r in WORDS and (m == M.ADD and reg(1) in WORDS or m == M.SHL and i.op1_kind == OpKind.IMMEDIATE8): v, at = s.scaled(st, r, reg(1), i, a)
            elif m in (M.XOR, M.SUB) and r is not None and r == reg(1): v = 0
            elif m == M.LEA and i.memory_base == R.NONE and i.memory_index == R.NONE: v = i.memory_displacement & 0xFFFF; at = a + field().displacement_offset
            if m == M.PUSH:
                f = a + field().immediate_offset if i.op0_kind == OpKind.IMMEDIATE16 else None
                st['stack'] = st.get('stack', []) + [(cs, None) if r == R.CS else (st.get(r), st.get(('at', r))) if r is not None else (s.segment(P.rel[f]) if f in P.rel else i.immediate(0) & 0xFFFF, f) if f else (None, None)]
            elif m == M.PUSHF: st['stack'] = st.get('stack', []) + [(None, None)]
            elif m == M.POPF: st['stack'] = st.get('stack', [])[:-1]
            elif m == M.POP: v, at = (st.get('stack') or [(None, None)])[-1]; st['stack'] = st.get('stack', [])[:-1]
            if r is not None and m not in (M.PUSH, M.CMP, M.TEST, M.OUT): s.put(st, r, v, at)
            if m in (M.LDS, M.LES): s.put(st, R.DS if m == M.LDS else R.ES, None)
            if m in (M.MUL, M.IMUL, M.DIV, M.IDIV, M.CWD, M.CBW): s.lost(st, (R.AX, R.DX))
            if m in (M.LODSB, M.LODSW, M.XLATB, M.IN): s.lost(st, (R.AX,))
            if m in (M.LODSB, M.LODSW, M.MOVSB, M.MOVSW, M.STOSB, M.STOSW, M.CMPSB, M.CMPSW, M.SCASB, M.SCASW): s.lost(st, (R.SI, R.DI, R.CX))
            if m == M.XCHG and reg(1) is not None: s.put(st, reg(1), None)
            if m in (M.POPA, M.PUSHA, M.LEAVE, M.ENTER) or r == R.SP and m not in (M.PUSH, M.CMP): st['stack'] = []; s.lost(st, (R.AX, R.BX, R.CX, R.DX, R.SI, R.DI)) if m == M.POPA else None
        elif m == M.LOOP: s.lost(st, (R.CX,))
        if fc != FC.NEXT and fc != FC.CONDITIONAL_BRANCH and not end: st['stack'] = st.get('stack', []) if fc == FC.INTERRUPT or st.get('stack') is None else []
        s.pair(i, a, st, field, names)
        return go, more, end

    def returns(s, off, seg, names, st):
        v, at = off
        if isinstance(v, int) and at is not None and isinstance(seg, tuple) and seg[0] == 'seg':
            t = s.at(seg[1], v)
            if t is not None: s.roots.append((t, 'called', {k: x for k, x in st.items() if k == R.DS})); names(at, 'code', t)

    def pair(s, i, a, st, field, names):
        """a far address of code: two constants side by side, the paragraph of a code segment, which the EXE relocates, and an offset
        in it. s.far: {the place: (where the offset is, the instruction)}"""
        k = i.op_count - 1; now = None
        if i.mnemonic in (M.MOV, M.PUSH) and k >= 0 and i.op_kind(k) == OpKind.IMMEDIATE16: f = a + field().immediate_offset; now = f, s.P.rel.get(f), i.immediate(k) & 0xFFFF, a
        was, st['imm'] = st.get('imm'), now
        if now and was and (now[1] is None) != (was[1] is None):
            sg, off = (now, was) if now[1] is not None else (was, now); t = s.at(sg[1], off[2])
            if t is not None and sg[1] != s.P.r.dgroup: s.far.setdefault(t, (off[0], off[3]))

    @staticmethod
    def scaled(st, r, r1, i, a):
        """r += r1, or r <<= n, of what is not known but as so many times something, ('times', what, n); or of a number and that: ('from', the number, n)"""
        v = st.get(r); w = st.get(r1) if r1 is not None else None; n = lambda x: x[2] if isinstance(x, tuple) and x[0] == 'times' else 0
        if i.mnemonic == M.SHL: k = 1 << (i.immediate8 & 7); return (('times', v[1], n(v) * k) if n(v) else ('times', a, k) if v is None else None), None
        if r == r1: return (('times', v[1], n(v) * 2) if n(v) else ('times', a, 2) if v is None else None), None
        if n(v) and n(w) and v[1] == w[1]: return ('times', v[1], n(v) + n(w)), None
        for x, y, q in ((v, w, r), (w, v, r1)):
            if isinstance(x, int) and st.get(('at', q)) is not None and (n(y) or y is None): return ('from', x, n(y)), st[('at', q)]
        return None, None

    def entry(s, i, a, p, st):
        """what a register holds that is loaded from memory by an index: ('entry', the segment, where the table begins, the load,
        the register that is the index, the bytes from an entry to the next), or None. 'inner' for 'entry': by such an entry and an
        index, so from one of the tables that the entries of this one are the places of"""
        sg = ('seg', p.para) if i.memory_segment == R.CS else st.get(i.memory_segment) if i.memory_segment != R.SS else None; regs = [r for r in (i.memory_base, i.memory_index) if r != R.NONE]
        if not isinstance(sg, tuple) or sg[0] not in ('seg', 'dgroup') or not regs or MemorySizeExt.size(i.memory_size) != 2: return None
        d = i.memory_displacement & 0xFFFF if i.memory_displ_size else 0; fixed = [r for r in regs if isinstance(st.get(r), int) and st.get(('at', r)) is not None]
        outer = [st[r] for r in regs if isinstance(st.get(r), tuple) and st[r][0] == 'entry' and st[r][1] == sg]
        if len(outer) == 1 and d == 0: return ('inner', *outer[0][1:])
        since = st.get(regs[0]) if len(regs) == 1 else None
        if isinstance(since, tuple) and since[0] == 'from': return ('entry', sg, since[1] + d & 0xFFFF, a, None, since[2]) if since[2] > 1 and not since[2] & 1 else None
        if len(regs) == 2 and len(fixed) == 1: d += st[fixed[0]]; regs = [r for r in regs if r not in fixed]
        elif not i.memory_displ_size: return None
        return ('entry', sg, d & 0xFFFF, a, regs[0] if len(regs) == 1 else None, 2)

    def segment(s, para): return ('dgroup',) if para == s.P.r.dgroup else ('seg', para)
    @staticmethod
    def half(st, r):
        w, sh = HALF[r]; v = st.get(w); return st.get(r) if not isinstance(v, int) else v >> sh & 0xFF

    @staticmethod
    def put(st, r, v, at=None):
        if r in HALF:
            w, sh = HALF[r]; old = st.pop(w, None); st.pop(('at', w), None); other = next(x for x in HALF if HALF[x] == (w, 8 - sh))
            if isinstance(old, int): st[other] = old >> (8 - sh) & 0xFF
            st.pop(r, None)
            if v is not None: st[r] = v
            a, b = st.get(r), st.get(other)
            if isinstance(a, int) and isinstance(b, int): st[w] = a << sh | b << (8 - sh)
            return
        for h in HALF:
            if HALF[h][0] == r: st.pop(h, None)
        st.pop(r, None); st.pop(('at', r), None); st.pop('at DX', None) if r == R.DX else None
        if v is not None: st[r] = v
        if at is not None: st[('at', r)] = at; st.update({'at DX': at} if r == R.DX else {})

    @classmethod
    def lost(cls, st, regs=(R.AX, R.BX, R.CX, R.DX, R.ES, R.SI, R.DI)):
        for r in regs: cls.put(st, r, None)

    def memory(s, i, a, p, st, cs, c, handler, names):
        """the place an instruction reads or writes, when it is in one of the program's code segments; and what it keeps there"""
        P = s.P
        if i.mnemonic in (M.LODSB, M.LODSW, M.MOVSB, M.MOVSW, M.STOSB, M.STOSW, M.CMPSB, M.CMPSW, M.SCASB, M.SCASW, M.XLATB, M.INSB, M.INSW, M.OUTSB, M.OUTSW):
            # by a register that holds a number: from there on
            r, sg = (R.BX if i.mnemonic == M.XLATB else R.SI if i.mnemonic not in (M.STOSB, M.STOSW, M.SCASB, M.SCASW) else R.DI), None
            sg = cs if i.segment_prefix == R.CS else st.get(R.ES if r == R.DI or i.segment_prefix == R.ES else R.DS); v = st.get(r)
            if isinstance(v, int) and isinstance(sg, tuple) and sg[0] == 'seg':
                t = s.at(sg[1], v)
                if t is not None: s.used[t] = 0, a; ('at', r) in st and names(st[('at', r)], 'data', t)
            return
        sg = {R.CS: cs, R.DS: st.get(R.DS), R.ES: st.get(R.ES)}.get(i.memory_segment); free = i.memory_base == R.NONE and i.memory_index == R.NONE; d = i.memory_displacement & 0xFFFF
        size = MemorySizeExt.size(i.memory_size) if i.mnemonic != M.LEA else 0; at = a + c.displacement_offset if c.has_displacement and c.displacement_size == 2 else None
        if i.mnemonic == M.LEA: return
        zero = sg == 0; sg = sg if isinstance(sg, tuple) else None
        if sg == ('dgroup',) and at is not None and at not in P.rel:
            s.places.add(P.dg + d)
            if free: names(at, 'ds', d)
        if sg and sg[0] == 'seg' and at is not None and at not in P.rel:
            t = s.at(sg[1], d)
            if t is not None: s.used[t] = max(s.used.get(t, (0, 0))[0], size) if free and (t not in s.used or s.used[t][0]) else 0, a; names(at, 'data', t)
        elif sg and sg[0] == 'seg' and not i.memory_displ_size and i.memory_index == R.NONE and isinstance(st.get(i.memory_base), int) and st.get(R.SP) is None:
            t = s.at(sg[1], st[i.memory_base])
            if t is not None and t not in s.ins: s.used.setdefault(t, (0, a)); ('at', i.memory_base) in st and names(st[('at', i.memory_base)], 'data', t)
        # an address kept in memory: an offset, and its segment in the word behind it
        if i.mnemonic == M.MOV and i.op0_kind == OpKind.MEMORY and size == 2:
            f = a + c.immediate_offset if i.op1_kind == OpKind.IMMEDIATE16 else None; r = i.op1_register if i.op1_kind == OpKind.REGISTER else None
            v = s.segment(P.rel[f]) if f in P.rel else i.immediate(1) & 0xFFFF if f is not None else cs if r == R.CS else st.get(r)
            where = (sg if i.memory_segment != R.SS else None, i.memory_base, i.memory_index, d); one = st.setdefault('kept', {}); one = st['kept'] = dict(one); one[where] = v, f if f is not None and f not in P.rel else st.get(('at', r))
            if sg == cs and free and s.at(p.para, d) is not None:
                x = one[where]
                if isinstance(x[0], tuple) and x[0][0] in ('entry', 'inner') or isinstance(x[0], int) and x[1] is not None:
                    if x not in s.patched.setdefault(s.at(p.para, d), []): s.patched[s.at(p.para, d)].append(x)
            for lo, hi in ((where, (*where[:3], d + 2 & 0xFFFF)), ((*where[:3], d - 2 & 0xFFFF), where)):
                if lo in one and hi in one and isinstance(one[lo][0], int) and isinstance(one[hi][0], tuple) and one[hi][0][0] == 'seg':
                    if zero and i.memory_segment != R.SS and free and lo[3] < 0x400 and not lo[3] & 3: handler(one[lo][0], one[hi][0], one[lo][1])
                    elif free and s.at(one[hi][0][1], one[lo][0]) is not None: s.kept[(sg, lo[3])] = s.at(one[hi][0][1], one[lo][0]), one[lo][1], a

    # ---------------------------------------------------------------- tables of an indirect jump
    def bound(s, a, p, r):
        """how many entries the table has that the indirect jump at a reads by the register r, from the compare that lets no
        larger index come to it (`cmp r,N; ja DEFAULT`, or `jbe` over a jump), with or without the doubling between; or None"""
        def prev(x): return next((y for y in range(x - 1, max(p.lo, x - 15) - 1, -1) if y in s.ins and y + s.ins[y] == x), None)
        x = a; regs = {r}; doubled = False; most = None
        for _ in range(12):
            q = prev(x)
            if q is None: return None
            i = s.dec(q, p.org); m = i.mnemonic; two = i.op_count > 1; r0 = i.op0_register if i.op_count and i.op0_kind == OpKind.REGISTER else None; r1 = i.op1_register if two and i.op1_kind == OpKind.REGISTER else None
            k = i.immediate(1) & 0xFFFF if two and i.op1_kind in (OpKind.IMMEDIATE8, OpKind.IMMEDIATE16, OpKind.IMMEDIATE8TO16) else None; mine = r0 in regs or r0 in HALF and HALF[r0][0] in regs
            if most is not None:
                if m != M.CMP: return None                       # (what the jump asks of is right before it)
                if not mine or k is None: return None
                n = k + most; return n if doubled else (n + 1) // 2 if not most else k // 2 + 1        # indexes, or offsets
            if m == M.JMP and i.op0_kind == OpKind.NEAR_BRANCH16:
                j = prev(q); z = j is not None and s.dec(j, p.org)
                if not z or z.mnemonic not in (M.JBE, M.JB) or p.org + z.near_branch_target != x: return None
                most = int(z.mnemonic == M.JBE); q = j
            elif m in (M.JA, M.JAE): most = int(m == M.JA)
            elif i.flow_control != FC.NEXT: return None
            elif m == M.SHL and r0 in regs and k == 1 or m == M.ADD and r0 in regs and r1 == r0: doubled = True
            elif m == M.MOV and r0 in regs and r1 is not None: regs.add(r1)
            elif m == M.MOV and r0 in HALF and HALF[r0][0] in regs and r1 in HALF: regs.add(HALF[r1][0])
            elif r0 in HALF and HALF[r0] in ((y, 8) for y in regs) and (m in (M.XOR, M.SUB) and r1 == r0 or m == M.MOV and k == 0): pass      # its high half made 0
            elif mine and m not in (M.TEST, M.PUSH): return None
            x = q
        return None

    def through(s, a, p, st):
        """the tables that the indirect jump or call at a reads: [(where one begins, the instruction that reads it, its register,
        the bytes from an entry to the next, whether its entries are the places of tables)]"""
        i = s.dec(a, p.org); P = s.P; found = []
        if i.op0_kind == OpKind.REGISTER:
            e = st.get(i.op0_register); at = st.get(('at', i.op0_register)); found = [e]
            if at in s.patched:
                # a number that other code writes over: what it writes
                found = [v for v, f in s.patched[at]]
                for v, f in s.patched[at]:
                    t = s.at(p.para, v) if isinstance(v, int) else None
                    if t is not None: s.roots.append((t, 'called', {k: x for k, x in st.items() if k == R.DS})); s.names[f] = 'code', t, None
        elif MemorySizeExt.size(i.memory_size) == 4:
            sg = ('seg', p.para) if i.memory_segment == R.CS else st.get(i.memory_segment)
            if i.memory_base == R.NONE and i.memory_index == R.NONE: s.calls_through.add((sg, i.memory_displacement & 0xFFFF))
        else: found = [s.entry(i, a, p, st)]
        out = []
        for e in found:
            if not isinstance(e, tuple) or e[0] not in ('entry', 'inner'): continue
            _, sg, d, by, r, k = e; T = s.at(sg[1], d) if sg[0] == 'seg' else P.dg + d if P.user_data(d) else None
            if T is not None and T not in s.table_of: out.append((T, by, r, k, e[0] == 'inner'))
        return out

    def table(s, T, by, r, k, outer, st, p):
        """reads the table at T of near addresses in the segment of p, one each k bytes, and follows them; or of places of such tables"""
        P = s.P; mine = s.piece(T); hi = mine.hi if mine else P.dg + P.lib_data; out = []; n = s.bound(by, s.piece(by), r) if r and not outer else None
        taken = lambda x: x in P.rel or x in s.inside_of() or x in s.table_of
        if T in s.table_of or any(x in s.inside_of() for x in (T, T + 1)): return
        def code(t): return t in s.ins or s.reads(t, st) is not None
        while T + k * len(out) + 2 <= hi and (n is None or len(out) < n):
            w = T + k * len(out); v = W(s.img, w); t = s.at(p.para, v) if not outer else s.at(mine.para, v) if mine else P.dg + v if P.user_data(v) else None
            if taken(w) or taken(w + 1): break
            if n is None and out and (w in s.places or w in s.used or any(T < x <= w + 1 for x in out)): break
            if t is None: break
            if outer:
                if t & 1 != T & 1 or taken(t) and t not in s.tables: break
                t1 = s.at(p.para, W(s.img, t))
                if t1 is None or not W(s.img, t) or not code(t1): break
            elif n is None and v and not code(t): break
            out.append(t)
        while n is None and out and out[-1] == p.org: out.pop()                        # zeros behind the table
        if not out or n is not None and len(out) != n: return
        if n is None and not outer: out = [t if t != p.org or code(t) else 0 for t in out]
        s.tables[T] = out; s.table_of.update({T + k * j + b: T for j in range(len(out)) for b in (0, 1)}); s.names.update({T + k * j: ('data' if outer else 'code', t, None) for j, t in enumerate(out) if t})
        i = s.dec(by, s.piece(by).org)
        if not mine and i.memory_displacement & 0xFFFF == T - P.dg:
            # the instruction that reads it has its address
            c = Decoder(16, s.img[by:by + 16], ip=0); c = c.get_constant_offsets(c.decode()); at = by + c.displacement_offset
            if c.has_displacement and c.displacement_size == 2 and at not in P.rel: s.names[at] = 'ds', T - P.dg, by
        if k == 2: s.used[T] = 2 * len(out), by
        else: s.used.update({T + k * j: (2, by) for j in range(len(out))})
        for t in out:
            if t and outer: s.places.add(t); s.wait.setdefault(t, (t, by, None, 2, False, st, p))
            elif t: s.trace(t, 'table' if n is not None else 'likely', st)

    def reads(s, a, st):
        """{place: length} of the code from a when every path of it reads as code to its end, and None else; nothing of it is kept"""
        was = {k: dict(getattr(s, k)) for k in ('names', 'used', 'kept', 'behind', 'far')}, list(s.roots), set(s.places), set(s.calls_through)
        got = s.trace(a, 'likely', st, sure=False)
        for k, v in was[0].items(): setattr(s, k, v)
        s.roots, s.places, s.calls_through = was[1:]; return got

    def inside_of(s):
        """{byte: the instruction it is of}"""
        if s._inside_n != len(s.ins):
            for a in list(s.ins)[s._inside_n:]: s._inside.update({x: a for x in range(a, a + s.ins[a])})
            s._inside_n = len(s.ins)
        return s._inside

    # ---------------------------------------------------------------- all of it
    def find(s):
        P = s.P; s.roots = []; near = {R.DS: ('dgroup',)} if not P.huge else {}
        inside = lambda a: s.piece(a) is not None
        for f in P.fns:
            for j, t in (f.fn.tabat.items() if f.fn else ()):
                # (a search has its values in front of the targets)
                first = f.fn.search[j][1] if j in f.fn.search else t; s.tables[t] = list(f.fn.tables[j]); n = t + 2 * len(f.fn.tables[j]); s.table_of.update({x: t for x in range(first, n)}); s.table_ends[first] = n
        for f in P.fns: s.trace(f.start, 'function', near)
        for f in P.fns:
            # (a table that belongs to a jump of the function: exeobj.py has read it by the compare before the jump)
            for j, L in (f.fn.tables.items() if f.fn else ()):
                if j in s.ins:
                    for t in L: s.trace(t, 'table', near)
        for f in P.fns:
            # what no path reaches, in a function that the compiler made
            if not f.fn or f.start not in s.matched and s.not_compiled(f): continue
            p = s.piece(f.start); a = f.start
            while p and a < min(f.code_end, f.end):
                if a not in s.ins:
                    i = s.dec(a, p.org)
                    if s.bad(i, a, p.hi) or not s.fits(a, i.len, {}): break
                    s.trace(a, 'function', near)
                    if a not in s.ins: break
                a += s.ins[a]
        for a in sorted(P.libcode):
            if a not in P.at and inside(a): s.trace(a, 'library', near)
        for which, L in ((w, L) for m in getattr(P, 'rows', {}).values() for w, L in m):
            for r in L:
                if inside(r[3]): s.trace(r[3], 'library', near)
        s.follow(); tried = set()
        # what only a pointer names, one at a time: what the code of one says can show what the next is
        while True:
            named = {t: v for k, v in s.kept.items() for t in (v[0],) if k in s.calls_through and v[2] in s.ins} | {t: (t, *v) for t, v in s.far.items() if v[1] in s.ins}
            for r in P.rel:
                t = P.rel[r] * 16 + W(s.img, r - 2) if r >= 2 and P.c0_data <= r - P.dg < P.lib_data and r - 2 not in P.rel else None
                if t is not None and inside(t) and s.piece(t).para == P.rel[r]: named.setdefault(t, (t, None, None))
            for r in s.relocated if P.far_code else ():
                # a far address among the data of a segment of code
                if s.address(r): t = P.rel[r] * 16 + W(s.img, r - 2); s.piece(t) and s.piece(t).para == P.rel[r] and named.setdefault(t, (t, None, None))
            named.update({a: (a, None, None) for a in s.by_relocation()})
            left = [t for t in sorted(named) if t not in tried and t not in s.inside_of() and t not in s.used and t not in s.table_of]
            if not left: break
            tried.add(left[0])
            if s.reads(left[0], {}) is not None: s.trace(left[0], 'likely', {}); s.follow()
        for t, (at, a) in s.far.items():
            if a in s.ins and at not in P.rel: s.names.setdefault(at, ('code', t, a))
        for k, (t, at, a) in s.kept.items():
            if at is not None and at not in P.rel and a in s.ins: s.names.setdefault(at, ('code', t, a))
        s.names = {k: v for k, v in s.names.items() if v[2] is None or v[2] in s.ins}

    def routines(s, lo, hi, org, known):
        """the first bytes of the routines that [lo, hi) is, or []. Each byte is of an instruction, none an odd one, no two bytes 0 for one; every routine ends with a return or a jump, and the
        last one where the bytes end, but for a byte that aligns; every branch comes to an instruction of theirs, or to one of known(place), and a far one is relocated; and what a routine
        takes from the stack it has put there. Text and small numbers read as code too, and seldom have an opcode from 80h on, which is where a program's loads, stores, calls
        and ports are: a third of each routine's instructions, its ends apart, have one, and no eight characters in a row can be printed. Less than three instructions
        besides the ends are none, unless something goes to known code"""
        b = s.img; at = {}; out = []; start = a = lo; to = []; out_of = 0; depth = high = n = every = 0
        if TEXT.search(b, lo, hi): return []
        while a < hi:
            if a == start and out and b[a] in (0, 0x90) and (a + 1 == hi or (a + 1 - org) % 2 == 0): a += 1; start = a; continue
            i = s.dec(a, org); m = i.mnemonic; fc = i.flow_control; near = i.op_count and i.op0_kind == OpKind.NEAR_BRANCH16
            if s.bad(i, a, hi) or m in ODD or b[a:a + 2] == b'\0\0' or 0xD8 <= b[a] < 0xE0 or i.is_invalid: return []
            if fc in (FC.CALL, FC.UNCONDITIONAL_BRANCH, FC.CONDITIONAL_BRANCH) and near: to.append(org + i.near_branch_target)
            elif fc in (FC.CALL, FC.UNCONDITIONAL_BRANCH):
                if a + 3 not in s.P.rel: return []
                out_of += 1
            depth += 1 if m in (M.PUSH, M.PUSHF) else -1 if m in (M.POP, M.POPF) else 0
            if depth < 0: return []
            ends = fc in (FC.RETURN, FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH); op = next(x for x in b[a:a + i.len] if x not in PREFIX); n += not ends; high += not ends and op >= 0x80
            at[a] = i; a += i.len
            if ends and not any(a <= t < hi and t > start for t in to if t not in at):
                if high * 3 < n: return []
                out.append(start); start = a; every += n; depth = high = n = 0
        if start != hi or not out: return []
        for t in to:
            if t in at: continue
            if not known(t): return []
            out_of += 1
        return out if every >= 3 or out_of else []

    def gaps(s):
        """[(from, to, piece)] of what nothing comes to and nothing names, between instructions and the places that the code names"""
        named = {*s.used, *s.tables, *s.table_ends, *s.table_of, *(v[1] for v in s.names.values() if v[0] != 'ds')}; out = []; inner = s.inside_of()
        for p in s.pieces:
            if p.c: continue
            a = p.lo; last = None
            while a < p.hi:
                if a in s.ins: last = a; a += s.ins[a]; continue
                if a in named or a in inner:                    # (how long what is named is, nothing says)
                    while a < p.hi and a not in s.ins: a += 1
                    continue
                e = a
                while e < p.hi and e not in s.ins and e not in named: e += 1
                if s.behind.get(last) not in STOPS or last + s.ins[last] != a: out.append((a, e, p))
                a = e
        return out

    def unseen(s):
        s.stretches = [0, 0, 0]                                 # how many were asked, and how many are routines, and their bytes
        for a, e, p in s.gaps():
            got = s.routines(a, e, p.org, lambda t: t in s.ins or t in s.P.at or t in s.P.lib)
            s.stretches[0] += 1; s.stretches[1] += bool(got); s.stretches[2] += (e - a) * bool(got)
            for t in got: s.trace(t, 'unseen', {})
        s.follow()

    def false_alarms(s, most=4000):
        """(how many questions, how many of them wrong): the program's own data in DGROUP asked the same, from each place in it up to the next one that the code names, at most so many
        places, evenly; as it is, and with a return put behind it, as if the end of a routine lay there. Nothing there is code: each yes is wrong"""
        P = s.P; V = sorted({v for v in P.count if P.count[v] and P.user_data(v)} | set(P.strings)); org = P.dg; img = s.img; b = s.img = bytearray(img); asked = wrong = 0
        ask = [(org + v, org + z) for a, z in zip(V, V[1:]) if P.user_data(z - 1) and org + z < len(img) for v in range(a, z - 1)]          # (in huge the last variables can lie behind the image)
        for lo, hi in ask[::max(1, -(-len(ask) // most))]:
            for more in (0, 1):
                if more and {hi - 1, hi} & P.rel.keys(): continue
                was = b[hi]; b[hi] = 0xC3 if more else was; asked += 1; wrong += bool(s.routines(lo, hi + more, org, lambda t: False)); b[hi] = was
        s.img = img; return asked, wrong

    def address(s, r):
        """can the word that the EXE relocates at r be the segment half of a far address in the data of a segment of code?"""
        p = s.piece(r); return p is not None and p.lo <= r - 2 and r - 2 not in s.P.rel and not any(x in s.inside_of() for x in range(r - 2, r + 2)) and s.img[r - 3] not in (0x9A, 0xEA)

    def by_relocation(s):
        """the instructions that a relocation shows: the paragraph that a register is loaded with and a segment register from it, or
        the one of a far call to a known function. (A far pointer in data has its offset there)"""
        P = s.P; b = s.img; out = []
        for r in s.relocated:
            if s.piece(r) is None or r in s.inside_of() or r + 4 > len(b): continue
            if b[r - 1] & 0xF8 == 0xB8 and b[r + 2] == 0x8E and b[r + 3] & 0xC7 == 0xC0 | b[r - 1] & 7 and b[r + 3] >> 3 & 7 in (0, 3): out.append(r - 1)
            elif b[r - 3] == 0x9A and (lambda t: t in s.ins or t in P.at or t in P.libcode)(P.rel[r] * 16 + W(b, r - 2)): out.append(r - 3)
        return out

    def follow(s):
        """all that is found leads to, the tables of no known length last, and of those first the one that lies first: what is
        named behind it is where it ends"""
        s.wait = wait = {}; late = []; seen = 0
        while s.roots or s.jumps or wait or late and seen != sum(map(len, s.patched.values())):
            if s.roots: t, why, st = s.roots.pop(); s.trace(t, why, st)
            elif s.jumps or not wait:
                if not s.jumps: s.jumps, late, seen = late, [], sum(map(len, s.patched.values()))
                for a, p, st in s.jumps:
                    for x in s.through(a, p, st): wait.setdefault(x[0], (*x, st, p)); s.places.add(x[0])
                    late.append((a, p, st))
                s.jumps = []
            else:
                known = lambda x: x[2] and not x[4] and s.bound(x[1], s.piece(x[1]), x[2]) is not None
                T = min(wait, key=lambda T: (not known(wait[T]), T)); s.table(*wait.pop(T))
        s.jumps = late

    def not_compiled(s, f):
        """why_not of compiled.py, for a function with a frame too"""
        return compiled.why_not(s.P, f.fn, s.P.at)

    def rest(s):
        """what is no instruction, and why"""
        s.data = []; P = s.P; inner = {x for a, n in s.ins.items() for x in range(a + 1, a + n)}; s.inside = {}
        for a, n in s.ins.items():
            for x in range(a + 1, a + n): s.inside[x] = a
        named = sorted({*s.used, *s.tables, *s.table_ends}); marks = sorted({*named, *(v[1] for v in s.names.values() if v[0] != 'ds')})
        for p in s.pieces:
            a = p.lo
            while a < p.hi:
                if a in s.ins: a += s.ins[a]; continue
                e = a
                while e < p.hi and e not in s.ins: e += 1
                s.stretch(p, a, e, marks); a = e

    def stretch(s, p, a, e, marks):
        """the data [a, e) between two instructions"""
        P = s.P; why = {}
        for x in range(a, e):
            if x in s.table_of: why[x] = 'switch table'
        for t, (n, by) in s.used.items():
            if not a <= t < e or t in s.table_of: continue
            k = bisect.bisect_right(marks, t); stop = min(e, marks[k] if k < len(marks) else e) if not n else min(e, t + n)
            for x in range(t, stop): why.setdefault(x, 'used')
        for r in s.relocated:
            if a <= r < e:
                for x in range(r - 2 if r - 2 >= a and s.address(r) else r, r + 2): why[x] = 'pointer'
        last = next((x for x in range(a - 1, max(p.lo, a - 15) - 1, -1) if x in s.ins and x + s.ins[x] == a), None)
        if e - a == 1 and a not in why and s.img[a] in (0x90, 0) and (a + 1 - p.org) % 2 == 0: why[a] = 'padding'
        x = a
        while x < e:
            y = x
            while y < e and why.get(y) == why.get(x): y += 1
            s.data.append((x, y, why.get(x) or (s.behind.get(last) if x == a and s.behind.get(last) else 'unknown'))); x = y

    def count(s, lo, hi):
        """{what shows it or why it is data: bytes} of [lo, hi)"""
        out = defaultdict(int)
        for a, n in s.ins.items():
            if lo <= a < hi: out[s.how[a]] += n
        for a, e, why in s.data:
            if lo <= a < hi: out[why] += e - a
        return dict(out)

"""Lift one Turbo C++ 1.01 function to a C draft that keeps the original's order: the drafting half
of tools/cdraft.py (which finds the functions, compiles the drafts and judges them).

Turbo C++ 1.01 compiles a statement at a time, with little rearrangement: an expression's
operands are evaluated in a fixed order into AX, DX, BX and CX, each `if` is a compare and a
jump, and blocks come out in source order. So the draft is the machine code read back in
that order: each basic block is executed on symbolic registers, a store or an unused call is a
statement, and control flow stays where it was, written with `goto` (Turbo C gives a goto and
the if/while it stands for the same code). No name, type or structure is guessed beyond what
an instruction shows: a global is g_ and its DGROUP offset, a local v_ and its distance below
BP, a parameter a_ and its distance above; far fields are casts with a constant offset, which
the compiler folds into the same addressing mode as a struct member.

lift(ctx, start, end, rules) returns a Draft (the C text, the names it uses with their
addresses, its variants) or raises NoDraft with the reason.

RULES are the closed list of what is read back beyond the plain statement: each can be turned
off (cdraft.py --rules) and is documented where it is applied. What each one is for:

    dup       a block reached with a register or argument still pending on several paths is
              the compiler's merged tail (-O): it is written once per path
    ternary   two arms that only leave a value in the same register are `c ? a : b`
    embed     a register stored and then stored, tested or pushed again without a reload is an
              assignment inside an expression (`a = b = 0`, `if ((x = f()) != 1)`)
    step      a variable stepped while its old (or new) value is still used is `x++` (`++x`)
    long      32-bit compares, add/adc, sub/sbb, and the N_/F_ long arithmetic helpers
    switch    a jump through a table, and a search of a value table, are `switch`
    init      a block copied from the program's data to a local is that local's initialiser
    block     a forward branch is `if (c) { ... }`: the compiler still knows what the registers
              hold on the way in, and forgets it at the label a `goto` or `return` leaves there
    loop      a branch back is `do { ... } while (c)`: before a jump the compiler turns
              `if (c) goto back;` round into a jump past a jump, and leaves a loop's alone
    tail      a branch over a jump that a short branch could have made: the jump stands for
              statements merged with their copy elsewhere, written again there
    cond      two arms that both leave their value in the same register though nothing reads it
              are a `c ? a : b;` statement: as an `if`, neither would load it
    bits      `or`/`and` of one bit straight into a byte behind a far pointer sets a one-bit
              field: `p[i] |= 0x80` goes through AL
    order     `jcc X; jmp Y` is `if (!c) goto Y; goto X;`: the compiler turns a branch over a jump
              round, so the jump is the first statement's
    for       a statement that steps `x++` before it is finished stands in a `for (; c; here)`: as
              a statement of its own the compiler steps last
"""
import re, struct
from dataclasses import dataclass, field
from iced_x86 import Decoder, Mnemonic as M, OpKind, Register as R, FlowControl, Code

RULES = ('dup', 'ternary', 'embed', 'step', 'long', 'switch', 'init', 'block', 'loop', 'tail', 'cond', 'bits', 'order', 'for')


class NoDraft(Exception):
    pass


# ------------------------------------------------------------------ expressions
# an expression is a tuple (kind, width, ...): width in bytes (1, 2, 4)
#   ('c', w, v)               constant
#   ('m', w, addr)            memory; addr is
#        ('g', off)              DGROUP offset
#        ('gx', off, idx)        DGROUP offset + a byte index
#        ('l', disp)             BP + disp
#        ('lx', disp, idx)       BP + disp + a byte index
#        ('p', ptr, disp, idx)   through a 32-bit pointer expression (idx may be None)
#        ('n', ptr, disp)        through a near pointer (small and medium models)
#   ('r', w, name)            a register variable
#   ('b', w, op, a, b)        binary operator; signed variants carry 's' or 'u' in op ('/u')
#   ('u', w, op, a)           unary operator
#   ('z', w, a) ('s', w, a)   zero and sign extension
#   ('t', w, a)               the low part
#   ('h', 2, a, 1|0)          the high or low word of a 32-bit expression
#   ('a', 2, addr)            the near address of memory
#   ('A', 4, addr)            the far address of memory
#   ('seg', 2, 'ds'|'ss'|'cs'|'es')
#   ('call', w, target, args)
#   ('=', w, lhs, rhs)        assignment, ('op=', w, op, lhs, rhs), ('++', w, op, lhs, post)
#   ('?', w, cond, a, b)
def C_(v, w=2): return ('c', w, v & ((1 << (8 * w)) - 1))


def width(e): return e[1]


def walk(e):
    yield e
    for x in e[2:]:
        if isinstance(x, tuple):
            if x and isinstance(x[0], str) and len(x) > 1 and isinstance(x[1], int) and x[0] in KINDS:
                yield from walk(x)
            else:
                for y in x:
                    if isinstance(y, tuple) and y: yield from walk_any(y)


KINDS = {'c', 'm', 'r', 'b', 'u', 'z', 's', 't', 'h', 'a', 'A', 'seg', 'call', '=', 'op=', '++', '?', 'cond', 'copy'}


def walk_any(x):
    if isinstance(x, tuple) and x:
        if x[0] in KINDS and len(x) > 1 and isinstance(x[1], int): yield from walk(x)
        else:
            for y in x:
                if isinstance(y, tuple): yield from walk_any(y)


def effects(e):
    return any(x[0] in ('call', '=', 'op=', '++') for x in walk(e))


def subst(e, old, new):
    if e == old: return new
    if not isinstance(e, tuple): return e
    return tuple(subst(x, old, new) if isinstance(x, tuple) else x for x in e)


def addr_add(a, n):
    k = a[0]
    if k == 'g': return ('g', (a[1] + n) & 0xFFFF)
    if k == 'gx': return ('gx', (a[1] + n) & 0xFFFF, a[2])
    if k == 'l': return ('l', a[1] + n)
    if k == 'lx': return ('lx', a[1] + n, a[2])
    if k == 'p': return ('p', a[1], a[2] + n, a[3])
    if k == 'n': return ('n', a[1], a[2] + n)
    raise NoDraft('address')


def add(a, b):
    """a + b with constants folded to the right"""
    if b[0] == 'c':
        if a[0] == 'c': return C_(a[2] + b[2], a[1])
        if b[2] == 0: return a
        if a[0] == 'b' and a[2] == '+' and a[4][0] == 'c':
            return add(a[3], C_(a[4][2] + b[2], a[1]))
    return ('b', a[1], '+', a, b)


def halves(hi, lo, consts=False, dwords=()):
    """the 32-bit expression whose high word is hi and low word lo, or None"""
    if hi[0] == 'h' and lo[0] == 'h' and hi[2] == lo[2] and hi[3] == 1 and lo[3] == 0: return hi[2]
    if hi[0] == 'm' and lo[0] == 'm' and hi[1] == lo[1] == 2 and hi[2][0] == lo[2][0]:
        try:
            if addr_add(lo[2], 2) == hi[2]: return ('m', 4, lo[2])
        except NoDraft: return None
    for x, y, n in ((hi, lo, 1), (lo, hi, 0)):          # one half reloaded, the other still held
        if x[0] == 'h' and x[3] == n and x[2][0] == 'm' and y[0] == 'm' and y[1] == 2:
            try:
                if addr_add(x[2][2], 2 - 2 * n) == y[2]: return x[2]
            except NoDraft: return None
    if hi[0] == 'seg' and hi[2] == 'ds':
        if lo[0] == 'c': return ('A', 4, ('g', lo[2]))
        if lo[0] == 'b' and lo[2] == '+' and lo[4][0] == 'c': return ('A', 4, ('gx', lo[4][2], lo[3]))
    if hi[0] == 'seg' and hi[2] == 'ss' and lo[0] == 'a': return ('A', 4, lo[2])
    if hi[0] == '?' and lo[0] == '?' and hi[2] == lo[2]:
        a, b = halves(hi[3], lo[3], True), halves(hi[4], lo[4], True)
        if a and b: return ('?', 4, hi[2], a, b)
    if lo[0] == 'b' and lo[2] in ('+', '-') and hi[0] in ('h', 'm', 'seg'):
        p = halves(hi, lo[3])
        if p: return ('b', 4, 'p' + lo[2], p, lo[4])
        if lo[2] == '+':
            p = halves(hi, lo[4])
            if p: return ('b', 4, 'p+', p, lo[3])
    if hi == ('u', 2, 'signof', lo): return ('s', 4, lo)
    if consts and hi[0] == 'c' and lo[0] == 'c': return C_(hi[2] << 16 | lo[2], 4)
    if consts and hi == C_(0): return ('z', 4, lo)
    return None


@dataclass
class Stmt:
    e: tuple = None            # an expression statement
    kind: str = 'x'            # x expression, if, goto, return, label, switch
    cond: tuple = None
    target: object = None
    cases: list = None
    after: int = -1            # the address after the instruction that stored it


@dataclass
class Draft:
    name: str
    start: int
    end: int
    text: dict = field(default_factory=dict)      # variant -> C text
    names: dict = field(default_factory=dict)     # C name -> address ('DS:xxxx' or 'ssss:oooo')
    notes: list = field(default_factory=list)


LOW = {R.AL: 'ax', R.BL: 'bx', R.CL: 'cx', R.DL: 'dx'}
HIGH = {R.AH: 'ax', R.BH: 'bx', R.CH: 'cx', R.DH: 'dx'}
WORD = {R.AX: 'ax', R.BX: 'bx', R.CX: 'cx', R.DX: 'dx', R.SI: 'si', R.DI: 'di', R.ES: 'es'}
SEG = {R.DS: 'ds', R.SS: 'ss', R.CS: 'cs', R.ES: 'es'}
JCC = {M.JE: '==', M.JNE: '!=', M.JL: '<', M.JLE: '<=', M.JG: '>', M.JGE: '>=', M.JB: '<u', M.JBE: '<=u',
       M.JA: '>u', M.JAE: '>=u', M.JS: '<', M.JNS: '>='}
INV = {'==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>'}


def leaves(c):
    if c[0] in ('&&', '||'): yield from leaves(c[2]); yield from leaves(c[3])
    else: yield c


def invert(c):
    """the opposite condition"""
    k, op, a, b = c
    if k == '&&': return ('||', '||', invert(a), invert(b))
    if k == '||': return ('&&', '&&', invert(a), invert(b))
    if k == 'truth': return (k, {'==': '!=', '!=': '=='}[op], a, b)
    u = 'u' if op.endswith('u') else ''
    return (k, INV[op.rstrip('u')] + u, a, b)


# --------------------------------------------------------------- instructions
def halfset(reg):
    if reg in LOW: return {LOW[reg] + 'l'}
    if reg in HIGH: return {HIGH[reg] + 'h'}
    if reg in WORD: return {WORD[reg] + 'l', WORD[reg] + 'h'}
    return set()


class Fn:
    def __init__(s, ctx, start, end):
        s.ctx, s.start, s.end = ctx, start, end
        s.ins = {}; s.tables = {}; s.bpush = {}
        s.decode()
        s.prologue()
        s.blocks()

    # -------- decoding from the entry, through jumps and jump tables
    def decode(s):
        img = s.ctx.image; todo = [s.start]
        while todo:
            p = todo.pop()
            while p not in s.ins:
                if not s.start <= p < s.end: raise NoDraft(f'code leaves the function ({p:X})')
                i = next(iter(Decoder(16, img[p:p + 16], ip=p)))
                if i.code == Code.INVALID: raise NoDraft('undecodable')
                s.ins[p] = i; fc = i.flow_control
                if fc == FlowControl.UNCONDITIONAL_BRANCH: p = i.near_branch_target; continue
                if fc == FlowControl.CONDITIONAL_BRANCH: todo.append(i.near_branch_target)
                elif fc == FlowControl.RETURN: break
                elif fc == FlowControl.INDIRECT_BRANCH:
                    for t in s.jump_table(i): todo.append(t)
                    break
                p = i.next_ip
        # a branch too far for a short jump is the opposite branch over a jump
        for p in sorted(s.ins):
            i = s.ins.get(p)
            if i is None or i.flow_control != FlowControl.CONDITIONAL_BRANCH or i.mnemonic not in JCC: continue
            j = s.ins.get(i.next_ip)
            if j is None or j.flow_control != FlowControl.UNCONDITIONAL_BRANCH or i.near_branch_target != j.next_ip: continue
            T = j.near_branch_target
            if -128 <= T - i.next_ip <= 127: continue
            if any(x.near_branch_target == j.ip for x in s.ins.values() if x.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)): continue
            del s.ins[j.ip]; n = j.next_ip
            i.negate_condition_code(); i.near_branch16 = T; i.len += j.len; i.next_ip = n
        s.order = sorted(s.ins)

    def jump_table(s, i):
        """targets of `jmp cs:[bx+T]`: Turbo C puts the table after the function's code; its
        length is the bound of the compare before it. Addresses are offsets in the code segment"""
        if i.segment_prefix != R.CS or i.op0_kind != OpKind.MEMORY or i.memory_base != R.BX: raise NoDraft('indirect jump')
        prev = sorted(k for k in s.ins if k < i.ip)[-14:]
        w = lambda a: struct.unpack_from('<H', s.ctx.image, a)[0]
        T = i.memory_displacement
        for k in reversed(prev):
            j = s.ins[k]
            if j.mnemonic == M.CMP and j.op1_kind in (OpKind.IMMEDIATE16, OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8):
                n = j.immediate(1) + 1
                s.tables[i.ip] = [w(T + 2 * q) for q in range(n)]
                return s.tables[i.ip]
        raise NoDraft('jump table')

    # -------- the standard frame
    def prologue(s):
        o = s.order; k = 0; I = s.ins
        s.frame = 0; s.saved = []; s.bp = False; s.stkchk = False; s.body0 = []
        def at(n): return I[o[n]] if n < len(o) else None
        if at(0).mnemonic == M.ENTER:
            s.bp = True; s.frame = at(0).immediate(0); k = 1
        elif at(0).mnemonic == M.PUSH and at(0).op0_register == R.BP and at(1).mnemonic == M.MOV and at(1).op0_register == R.BP:
            s.bp = True; k = 2
            while at(k) and at(k).mnemonic == M.DEC and at(k).op0_register == R.SP: s.frame += 1; k += 1
            if at(k) and at(k).mnemonic == M.SUB and at(k).op0_register == R.SP: s.frame += at(k).immediate(1); k += 1
        while at(k) and at(k).mnemonic == M.PUSH and at(k).op0_register in (R.SI, R.DI):
            s.saved.append(WORD[at(k).op0_register]); k += 1
        # parameters kept in SI or DI are loaded here, before the stack check
        while at(k) and at(k).mnemonic == M.MOV and at(k).op0_register in (R.SI, R.DI) and at(k).memory_base == R.BP:
            s.body0.append(at(k)); k += 1
        j = at(k)
        if j is not None and j.mnemonic == M.CMP and j.op1_kind == OpKind.REGISTER and j.op1_register == R.SP:
            s.stkchk = True
            if at(k + 1).mnemonic not in (M.JA, M.JB) or at(k + 2).flow_control != FlowControl.CALL: raise NoDraft('stack check')
            k += 3
        elif s.body0: pass
        if k >= len(o): raise NoDraft('empty')
        s.entry = o[k]
        s.body = [p for p in o if p >= s.entry]
        # a function that falls or jumps into its own prologue is not one of the compiler's
        for p in s.body:
            i = I[p]
            if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH) and i.near_branch_target < s.entry:
                raise NoDraft('jump into the prologue')

    def is_epilogue(s, p):
        """p starts `pop di; pop si; mov sp,bp; pop bp; ret` (the parts this frame has)"""
        want = list(reversed(s.saved)); st = 0
        while p in s.ins:
            i = s.ins[p]
            if want and i.mnemonic == M.POP and WORD.get(i.op0_register) == want[0]: want.pop(0)
            elif i.mnemonic == M.LEAVE: st = 2
            elif i.mnemonic == M.MOV and i.op0_register == R.SP and i.op1_register == R.BP: st = 1
            elif i.mnemonic == M.POP and i.op0_register == R.BP and s.bp: st = 2
            elif i.flow_control == FlowControl.RETURN: return not want and (st == 2 or not s.bp)
            else: return False
            p = i.next_ip
        return False

    # -------- basic blocks
    def blocks(s):
        lead = {s.entry}; I = s.ins
        for p in s.body:
            i = I[p]
            if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
                lead |= {i.near_branch_target, i.next_ip}
            elif i.flow_control == FlowControl.INDIRECT_BRANCH: lead |= set(s.targets(i)) | {i.next_ip}
        s.epi = set()
        for p in s.body:
            if s.is_epilogue(p) and not any(q in s.epi for q in s.body if q < p and I[q].next_ip == p): s.epi.add(p)
        for p in list(s.epi): lead.add(p)
        s.blk = {}
        leads = sorted(p for p in lead if p in I)
        for n, p in enumerate(leads):
            nxt = leads[n + 1] if n + 1 < len(leads) else 1 << 30
            L = []; q = p
            while q in I and q < nxt:
                L.append(I[q])
                if q in s.epi: break
                if I[q].flow_control in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.RETURN, FlowControl.INDIRECT_BRANCH): break
                q = I[q].next_ip
            s.blk[p] = L
        s.succ = {}
        for p, L in s.blk.items():
            i = L[-1]; fc = i.flow_control
            if p in s.epi: s.succ[p] = []
            elif fc == FlowControl.CONDITIONAL_BRANCH: s.succ[p] = [i.near_branch_target, i.next_ip]
            elif fc == FlowControl.UNCONDITIONAL_BRANCH: s.succ[p] = [i.near_branch_target]
            elif fc == FlowControl.INDIRECT_BRANCH: s.succ[p] = list(dict.fromkeys(s.targets(i)))
            elif fc == FlowControl.RETURN: s.succ[p] = []
            else: s.succ[p] = [i.next_ip]
            for t in s.succ[p]:
                if t not in s.blk: raise NoDraft('a jump into an instruction')
        s.pred = {p: [] for p in s.blk}
        for p, ss in s.succ.items():
            for t in ss: s.pred[t].append(p)
        s.reach = {s.entry}; todo = [s.entry]
        while todo:
            for t in s.succ[todo.pop()]:
                if t not in s.reach: s.reach.add(t); todo.append(t)
        for p in s.pred: s.pred[p] = [q for q in s.pred[p] if q in s.reach]
        s.layout = [p for p in sorted(s.blk) if p in s.reach]

    def split(s, p, q):
        """block p in two at instruction q"""
        L = s.blk[p]; k = next(n for n, i in enumerate(L) if i.ip == q)
        s.blk[p], s.blk[q] = L[:k], L[k:]
        s.succ[q] = s.succ[p]; s.succ[p] = [q]; s.pred[q] = [p]; s.reach.add(q)
        for t in s.succ[q]: s.pred[t] = [q if x == p else x for x in s.pred[t]]
        s.layout = sorted(s.layout + [q]); s.liveness(s.exit_live)

    def targets(s, i):
        return s.tables.get(i.ip, [])

    # -------- liveness of register halves
    def usedef(s, i):
        m = i.mnemonic; u, d = set(), set()
        def mem():
            for r in (i.memory_base, i.memory_index):
                if r != R.NONE: u.update(halfset(r))
            if i.memory_segment == R.ES: u.update({'esl', 'esh'})
        kinds = [i.op_kind(k) for k in range(i.op_count)]
        if OpKind.MEMORY in kinds: mem()
        reg = lambda k: i.op_register(k) if k < i.op_count and kinds[k] == OpKind.REGISTER else None
        fc = i.flow_control
        if fc in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            if fc == FlowControl.INDIRECT_CALL and reg(0): u.update(halfset(reg(0)))
            h = s.ctx.helper(i)
            if h: u.update({r + x for r in h[1] for x in 'lh'})
            d.update({r + x for r in ('ax', 'bx', 'cx', 'dx', 'es') for x in 'lh'})
            return u, d
        if m in (M.MOV, M.LEA, M.POP):
            if reg(0): d.update(halfset(reg(0)))
            if m == M.MOV and reg(1): u.update(halfset(reg(1)))
            return u, d
        if m in (M.LES, M.LDS):
            d.update(halfset(reg(0)) | {'esl', 'esh'}); return u, d
        if m == M.PUSH:
            if reg(0): u.update({WORD[reg(0)] + 'l'} if reg(0) in WORD and s.bytepush(i) else halfset(reg(0)))
            return u, d
        if m in (M.XOR, M.SUB) and reg(0) and reg(0) == reg(1): return u, halfset(reg(0))
        if m in (M.CMP, M.TEST):
            for k in (0, 1):
                if reg(k): u.update(halfset(reg(k)))
            return u, d
        if m == M.CBW: return {'axl'}, {'axh'}
        if m == M.CWD: return {'axl', 'axh'}, {'dxl', 'dxh'}
        if m in (M.MUL, M.IMUL, M.DIV, M.IDIV) and i.op_count == 1:
            if reg(0): u.update(halfset(reg(0)))
            u.update({'axl', 'axh'})
            b = (reg(0) in LOW or reg(0) in HIGH) or (OpKind.MEMORY in kinds and i.memory_size == 1)
            if m in (M.DIV, M.IDIV) and not b: u.update({'dxl', 'dxh'})
            d.update({'axl', 'axh'} | (set() if b else {'dxl', 'dxh'})); return u, d
        if m == M.LOOP: return {'cxl', 'cxh'}, {'cxl', 'cxh'}
        for k in range(i.op_count):
            if reg(k): u.update(halfset(reg(k)))
        if reg(0): d.update(halfset(reg(0)))
        return u, d

    def bytepush(s, i):
        """a push of a byte argument: the register's last load was of its low half alone"""
        if i.ip not in s.bpush:
            s.bpush[i.ip] = False; r = WORD[i.op0_register]; seen = set()
            def back(p, q):
                """the last load of r before instruction q of block p (None: from its start)"""
                for j in reversed([j for j in s.blk[p] if q is None or j.ip < q]):
                    _, d = s.usedef(j)
                    if r + 'h' in d: return False
                    if r + 'l' in d: return True
                if p in seen: return False
                seen.add(p); return any(back(x, None) for x in s.pred[p])
            p = max(p for p in s.blk if p <= i.ip)
            s.bpush[i.ip] = back(p, i.ip)
        return s.bpush[i.ip]

    def liveness(s, exit_live):
        s.exit_live = exit_live
        s.livein = {p: set() for p in s.blk}
        ud = {p: [s.usedef(i) for i in L] for p, L in s.blk.items()}
        chg = True
        while chg:
            chg = False
            for p in reversed(s.layout):
                if p in s.epi: live = set(exit_live)
                else:
                    live = set().union(*[s.livein[t] for t in s.succ[p]]) if s.succ[p] else set()
                    for u, d in reversed(ud[p]): live = (live - d) | u
                if live != s.livein[p]: s.livein[p] = live; chg = True
        s.liveafter = {}
        for p in s.layout:
            if p in s.epi: continue
            live = set().union(*[s.livein[t] for t in s.succ[p]]) if s.succ[p] else set()
            for i, (u, d) in zip(reversed(s.blk[p]), reversed(ud[p])):
                s.liveafter[i.ip] = live; live = (live - d) | u

    # -------- the arguments a call leaves for its caller to drop
    def cleanup(s, ip):
        """bytes dropped after the call at ip (following a jump: the drop may be a shared tail),
        and the addresses of the instructions that drop them"""
        n = 0; at = []; p = ip; hops = 0
        while p in s.ins:
            i = s.ins[p]
            if i.mnemonic == M.INC and i.op0_register == R.SP: n += 1; at.append(p)
            elif i.mnemonic == M.ADD and i.op0_register == R.SP: n += i.immediate(1); at.append(p); break
            elif i.mnemonic == M.POP and i.op0_register == R.CX: n += 2; at.append(p)
            elif i.flow_control == FlowControl.UNCONDITIONAL_BRANCH and not n and hops < 4: p = i.near_branch_target; hops += 1; continue
            else: break
            p = i.next_ip
        return n, at


# ------------------------------------------------------------------- the lifter
class Lifter:
    def __init__(s, fn, rules, exit_live, info):
        s.fn, s.ctx, s.rules, s.info = fn, fn.ctx, rules, info
        s.exit_live = exit_live
        fn.liveness(exit_live)
        s.regvars()
        fn.liveness(exit_live)
        s.dwords = info.setdefault('dwords', set())

    def addressing(s, r):
        """SI or DI used only to address memory while BX holds another address: a temporary"""
        fn = s.fn; reg = {'si': R.SI, 'di': R.DI}[r]; n = 0
        for p in fn.layout:
            if p != fn.entry and p not in fn.epi and r + 'l' in fn.livein[p]: return False
            if p in fn.epi: continue
            for i in fn.blk[p]:
                ops = [i.op_register(k) if i.op_kind(k) == OpKind.REGISTER else None for k in range(i.op_count)]
                if reg in ops:
                    if ops[0] != reg or reg in ops[1:] or i.mnemonic not in (M.LES, M.MOV): return False
                    if i.mnemonic == M.MOV and 'bxl' not in fn.liveafter[i.ip]: return False
                    n += 1
        return n > 0

    # which registers hold variables: SI and DI (the compiler's own temporaries are AX, DX, BX,
    # CX and the stack, and SI or DI to address memory while BX is taken), and CX, DX, BX live round a loop (the compiler gives them to locals of a function without calls)
    def regvars(s):
        fn = s.fn; s.var = {}
        for i in fn.body0: s.var[WORD[i.op0_register]] = 2
        for r in ('si', 'di'):
            if (r in fn.saved or r in s.var) and not s.addressing(r):
                s.var[r] = 2
        for p in fn.layout:                     # a loop's header: a block reached from a later one
            if any(q >= p for q in fn.pred[p]):
                for r in ('cx', 'dx', 'bx'):
                    lo, hi = r + 'l' in fn.livein[p], r + 'h' in fn.livein[p]
                    if r == 'bx' and 'esl' in fn.livein[p]: continue      # a far pointer, not a variable
                    if hi: s.var[r] = 2
                    elif lo: s.var[r] = max(s.var.get(r, 1), 1)

        if any('cxl' in fn.livein[p] for p in fn.layout if p != fn.entry and p not in fn.epi):      # CX is never a statement's result
            s.var['cx'] = 2 if any('cxh' in fn.livein[p] for p in fn.layout if p != fn.entry) else 1
        for p in fn.layout:                     # a join: a value on its way there is in AX or DX:AX
            if p in fn.epi or len(fn.pred[p]) < 2: continue
            L = fn.livein[p]
            for r in ('cx', 'dx', 'bx'):
                if r + 'l' in L and 'axl' not in L and not (r == 'bx' and 'esl' in L): s.var[r] = max(s.var.get(r, 1), 2 if r + 'h' in L else 1)

    def rule(s, n): return n in s.rules

    # ---- symbolic state: regs {name: ('w', e16) | ('b', lo, hi)}, stack [(e, reg name)]
    def getw(s, r):
        if s.var.get(r) == 2: return ('r', 2, r)
        v = s.regs.get(r)
        if v is None: raise NoDraft(f'{r} read before it is set')
        if v[0] == 'w':
            e = v[1]
            if e[0] == 'stored' and e[3][0] == 'r' and s.rule('embed') and s.cur and s.cur[-1] is e[4]: return s.cur.pop().e
            return s.see(e)
        lo, hi = v[1], v[2]
        if hi is None:
            if s.var.get(r) == 1: return ('z', 2, ('r', 1, r + 'l'))
            return s.see(lo)              # only the low byte is meaningful
        if hi == C_(0, 1): return ('z', 2, s.see(lo))
        raise NoDraft(f'{r} of two bytes')

    def getb(s, r, high=False):
        if s.var.get(r) == 2 and r not in s.regs:
            return ('u', 1, 'hi8', ('r', 2, r)) if high else ('t', 1, ('r', 2, r))
        if s.var.get(r) == 1 and not high: return ('r', 1, r + 'l')
        v = s.regs.get(r)
        if v is None: raise NoDraft(f'{r} read before it is set')
        if v[0] == 'b':
            x = v[2] if high else v[1]
            if x is None: raise NoDraft('unset byte')
            return s.see(x)
        e = s.see(v[1])
        if high: return ('u', 1, 'hi8', e)
        if e[0] in ('z', 's') and width(e[2]) == 1: return e[2]
        if e[0] == 'c': return C_(e[2], 1)
        return ('t', 1, e) if width(e) == 2 else e

    def see(s, e):
        """a register's value read for an ordinary use: a value just stored reads as the variable"""
        if e[0] == 'stored':
            # a global or local loaded and stored through a pointer still names the register
            if e[3][0] == 'm' and e[3][2][0] == 'p' and e[2][0] == 'm' and e[2][2][0] in 'gl': return e[2]
            return e[3]
        if any(x and isinstance(x, tuple) and x[0] == 'stored' for x in e): return tuple(s.see(x) if isinstance(x, tuple) and x and x[0] == 'stored' else x for x in e)
        return e

    def direct(s, r, w):
        """the value of register r for a store, a test or a push. Rule embed: when r was the
        source of the last statement's store, the statement becomes part of this expression"""
        v = s.regs.get(r)
        if v and s.rule('embed') and s.var.get(r) is None:
            x = v[1]
            zx = None
            if v[0] == 'b' and v[2] is not None and w == 2:
                if v[2] != C_(0, 1): x = None
                else: zx = 'z'
            if x and x[0] in ('s', 'z') and x[2][0] == 'stored': zx = x[0]; x = x[2]
            cur = s.cur or s.before           # the last statement may stand before the shared tail
            if x and x[0] == 'stored' and cur and cur[-1] is x[4] and cur[-1].e is not None:
                e = cur.pop().e
                if e[0] == '=' and width(e) == 2 and w == 1: e = ('t', 1, e)
                return (zx, 2, e) if zx else e
        return s.getw(r) if w == 2 else s.getb(r)

    def setw(s, r, e):
        if s.var.get(r) == 2: s.assign(('r', 2, r), e, None); s.regs.pop(r, None)
        elif s.var.get(r) == 1: s.assign(('r', 1, r + 'l'), s.low(e), None)
        else: s.regs[r] = ('w', e)

    def low(s, e):
        if e[0] in ('z', 's') and width(e[2]) == 1: return e[2]
        if e[0] == 'c': return C_(e[2], 1)
        return ('t', 1, e)

    def setb(s, r, e, high=False):
        if s.var.get(r) == 1:
            if high:
                if e != C_(0, 1): raise NoDraft('high byte of a byte variable')
                s.regs[r] = ('b', ('r', 1, r + 'l'), e); return
            s.assign(('r', 1, r + 'l'), e, None); s.regs.pop(r, None); return
        if s.var.get(r) == 2: raise NoDraft('byte of a register variable')
        v = s.regs.get(r)
        if high:
            if v is None: raise NoDraft('high byte alone')
            lo = v[1] if v[0] == 'b' else s.low(v[1])
            s.regs[r] = ('b', lo, e)
        else:
            s.regs[r] = ('b', e, None)

    # ---- memory operands
    def mem(s, i, w):
        d = i.memory_displacement; b, x = i.memory_base, i.memory_index
        if d >= 0x8000 and b != R.NONE: sd = d - 0x10000
        else: sd = d
        seg = i.memory_segment
        if b == R.BP:
            if x == R.NONE: return ('m', w, ('l', sd))
            return ('m', w, ('lx', sd, s.getw(WORD[x])))
        if b == R.NONE and x == R.NONE:
            if seg != R.DS: raise NoDraft('absolute far address')
            return ('m', w, ('g', d))
        off = s.getw(WORD[b]) if b != R.NONE else s.getw(WORD[x])
        idx = s.getw(WORD[x]) if b != R.NONE and x != R.NONE else None
        if seg == R.DS:
            if idx is not None: raise NoDraft('two registers on DS')
            if s.ctx.near_data and (sd < 0x90): return ('m', w, ('n', off, sd))
            return ('m', w, ('gx', d, off))
        if seg == R.SS:
            a = s.lea_split(off)
            if a is None: raise NoDraft('stack address')
            return ('m', w, ('lx', a[0] + sd, a[1]) if a[1] is not None else ('l', a[0] + sd))
        if seg == R.ES:
            es = s.regs.get('es')
            if es is None: raise NoDraft('es unknown')
            p, ix = s.far(s.see(es[1]), off)
            if idx is not None: ix = idx if ix is None else ('b', 2, '+', ix, idx)
            if ix is not None and ix[0] == 'b' and ix[2] == 'i+': return ('m', w, ('p', p, 0, ('b', 2, 'i+', ix[3], C_(sd))))
            return ('m', w, ('p', p, sd, ix))
        raise NoDraft('segment override')

    def lea_split(s, e):
        """(BP displacement, index) of an address built from a local's address"""
        if e[0] == 'a' and e[2][0] == 'l': return e[2][1], None
        if e[0] == 'a' and e[2][0] == 'lx': return e[2][1], e[2][2]
        if e[0] == 'b' and e[2] == '+':
            for a, b in ((e[4], e[3]), (e[3], e[4])):
                x = s.lea_split(a)
                if x is not None:
                    if b[0] == 'c': return x[0] + (b[2] if b[2] < 0x8000 else b[2] - 0x10000), x[1]
                    return x[0], b if x[1] is None else ('b', 2, '+', x[1], b)
        return None

    def far(s, seg, off):
        """(32-bit pointer, byte index) of seg:off"""
        p = halves(seg, off)
        if p:
            if p[0] == 'b' and p[2] == 'p+': return p[3], p[4] if off[0] != 'b' or halves(seg, off[3]) else ('b', 2, 'i+', p[4], C_(0))
            return p, None
        if off[0] == 'b' and off[2] == '+':
            for a, b in ((off[3], off[4]), (off[4], off[3])):
                try: q, ix = s.far(seg, a)
                except NoDraft: continue
                return q, b if ix is None else ('b', 2, '+', ix, b)
        raise NoDraft('far address of unrelated halves')

    # ---- statements
    def pending(s, *used):
        """a call whose value is left in a register when the next statement starts (one not made
        of it) was a statement: what a later path finds there is nobody's value"""
        def fx(x, out):
            if isinstance(x, tuple) and x and x[0] != 'stored':
                if x[0] in ('call', '++', '=', 'op='): out.append(x)
                else:
                    for y in x: fx(y, out)
            return out
        inner = set()
        for x in used:
            for y in walk_any(x) if isinstance(x, tuple) else (): inner.add(y)
        for x in s.cur[-3:]: inner |= set(walk_any(x.e or ())) | {y for q in (x.cond or ()) for y in walk_any(q)}      # made already
        done = []
        for r in ('ax', 'dx', 'bx', 'cx'):
            if r not in s.regs or s.var.get(r): continue
            got = [y for v in s.regs[r][1:] for y in fx(v, [])]
            got = [y for y in got if y not in inner]
            if not got: continue
            del s.regs[r]
            for y in got:
                if y not in done: done.append(y); s.cur.append(Stmt(y))

    def settle(s, c, i):
        """after a condition, what it stepped or assigned is read as the variable, and a call it
        was made of is spent"""
        fx = {y for x in c[2:4] for y in walk_any(x) if y[0] in ('++', '=', 'op=', 'call')}
        if not fx: return
        nxt = s.need(i.near_branch_target) | s.need(i.next_ip)
        for r in list(s.regs):
            if s.var.get(r): continue
            v = s.regs[r]
            for y in fx:
                if not any(y in set(walk_any(q)) for q in v[1:] if isinstance(q, tuple) and q[0] != 'stored'): continue
                if y[0] == 'call':
                    if r not in nxt: s.regs.pop(r, None); break
                else: v = tuple(subst(q, y, y[2] if y[0] == '=' else y[3]) if isinstance(q, tuple) else q for q in v); s.regs[r] = v

    def emit(s, e):
        s.pending(e)
        st = Stmt(e, after=s.next); s.cur.append(st); return st

    def assign(s, lhs, rhs, reg):
        """lhs = rhs; reg: the register that still holds the value"""
        if width(lhs) == 2 and lhs[0] == 'm':
            for hi_first in (False, True):      # two words stored by consecutive instructions
                cur = s.cur or (s.before if s.before and s.before[-1].after in s.beforeat else None)
                if cur and (cur is s.before or cur[-1].after == s.at) and cur[-1].kind == 'x' and cur[-1].e and cur[-1].e[0] == '=' and cur[-1].e[2][0] == 'm' and width(cur[-1].e) == 2:
                    pl, pr = cur[-1].e[2], cur[-1].e[3]
                    try:
                        if hi_first and addr_add(lhs[2], 2) == pl[2]: lo, hi, a = rhs, pr, lhs[2]
                        elif not hi_first and addr_add(pl[2], 2) == lhs[2]: lo, hi, a = pr, rhs, pl[2]
                        else: continue
                    except NoDraft: continue
                    x = halves(s.see(hi), s.see(lo), a in s.dwords)
                    if x:
                        cur.pop(); s.dwords.add(a)
                        st = s.emit(('=', 4, ('m', 4, a), x)); st.after = -1; s.fix_long(st, x, reg, rhs); return
        st = s.emit(('=', width(lhs), lhs, rhs))
        if reg: s.mark(reg, lhs, rhs, st)

    def fix_long(s, st, x, reg, rhs):
        """after a 32-bit store the halves still in registers read as the variable"""
        a = st.e[2]
        if reg and s.regs.get(reg) == ('w', rhs): s.regs[reg] = ('w', ('stored', 2, rhs, ('m', 2, addr_add(a[2], 2 if halves(rhs, ('h', 2, x, 0)) or rhs == ('h', 2, x, 1) else 0)), st))
        for r, v in list(s.regs.items()):
            if v[0] != 'w': continue
            y = v[1]
            if y[0] == 'stored': y = y[2] if len(y) > 5 else y[2]
            if y[0] == 'h' and y[2] == x: s.regs[r] = ('w', ('stored', 2, y, ('h', 2, a, y[3]), st))
            elif x[0] == 'b' and x[2] == 'p+' and v[1][0] == 'stored':
                m = v[1][3]
                if m == ('m', 2, a[2]): s.regs[r] = ('w', ('stored', 2, y, ('h', 2, a, 0), st))
                elif m == ('m', 2, addr_add(a[2], 2)): s.regs[r] = ('w', ('stored', 2, y, ('h', 2, a, 1), st))

    def mark(s, reg, lhs, rhs, st):
        v = s.regs.get(reg)
        if v is None or s.var.get(reg): return
        x = ('stored', width(lhs), rhs, lhs, st)
        if width(lhs) == 1:
            if v[0] == 'b': s.regs[reg] = ('b', x, v[2])
            elif s.live and reg + 'l' in s.live and reg + 'h' not in s.live: s.regs[reg] = ('b', x, None)
        elif v[0] == 'w': s.regs[reg] = ('w', x)
        elif v[0] == 'b' and v[2] == C_(0, 1): s.regs[reg] = ('w', x)

    def still_used(s, i, lhs):
        """the registers live after i whose value reads lhs"""
        out = []
        for r, v in s.regs.items():
            if r + 'l' not in s.fn.liveafter[i.ip]: continue
            for k in (1, 2):
                if k < len(v) and isinstance(v[k], tuple) and v[k][0] != 'stored' and any(x == lhs for x in walk(v[k])): out.append((r, k))
        return out

    def step(s, i, lhs, op):
        """inc or dec of a variable. Rule step: if a register loaded from it before is still used,
        the step was part of that expression: x++"""
        n = ('++', width(lhs), op, lhs, True)
        if s.rule('step'):
            u = s.still_used(i, lhs)
            if len(u) == 1:
                r, k = u[0]; v = list(s.regs[r]); v[k] = subst(v[k], lhs, n); s.regs[r] = tuple(v); return
        # a second step of the same variable is `+= 2` and compiles the same either way
        s.emit(('++', width(lhs), op, lhs, True))

    # ---- one instruction
    def operand(s, i, k, w):
        kd = i.op_kind(k)
        if kd == OpKind.REGISTER:
            r = i.op_register(k)
            if r in LOW: return s.getb(LOW[r])
            if r in HIGH: return s.getb(HIGH[r], True)
            if r == R.ES: return s.see(s.regs['es'][1]) if 'es' in s.regs else ('seg', 2, 'es')
            if r in SEG: return ('seg', 2, SEG[r])
            if r in WORD: return s.getw(WORD[r])
            raise NoDraft('register operand')
        if kd == OpKind.MEMORY: return s.mem(i, w)
        return C_(i.immediate(k), w)

    def opw(s, i):
        k = i.op_kind(0)
        if k == OpKind.REGISTER: return 1 if i.op0_register in LOW or i.op0_register in HIGH else 2
        from iced_x86 import MemorySizeInfo
        return MemorySizeInfo(i.memory_size).size

    def put(s, i, e):
        """the result e of i's operation into its first operand (a register)"""
        r = i.op0_register
        if r in LOW: s.setb(LOW[r], e)
        elif r in HIGH: s.setb(HIGH[r], e, True)
        elif r in WORD: s.setw(WORD[r], e)
        else: raise NoDraft('result register')

    OPS = {M.ADD: '+', M.SUB: '-', M.AND: '&', M.OR: '|', M.XOR: '^', M.SHL: '<<', M.SHR: '>>u', M.SAR: '>>'}

    def one(s, i, rest):
        s.at, s.next = i.ip, i.next_ip; s.live = s.fn.liveafter.get(i.ip)
        m = i.mnemonic; fc = i.flow_control
        if m == M.NOP: return
        if m == M.MOV:
            w = s.opw(i)
            if i.op0_kind == OpKind.REGISTER:
                r = i.op0_register
                if r == R.ES: s.regs['es'] = ('w', s.operand(i, 1, 2)); return
                if r not in LOW and r not in HIGH and r not in WORD: raise NoDraft('segment register load')
                if i.op1_kind == OpKind.REGISTER and i.op1_register in WORD and r in WORD and not s.var.get(WORD[r]) and not s.var.get(WORD[i.op1_register]) and WORD[i.op1_register] in s.regs:
                    s.regs[WORD[r]] = s.regs[WORD[i.op1_register]]
                    if s.cur and s.cur[-1].after == i.ip: s.cur[-1].after = i.next_ip
                    return
                src = None
                if i.op1_kind == OpKind.REGISTER and s.isvar(r) and i.op1_register in WORD:
                    src = WORD[i.op1_register]; e = s.direct(src, 2)
                elif i.op1_kind == OpKind.REGISTER and s.isvar(r) and i.op1_register in LOW:
                    src = LOW[i.op1_register]; e = s.direct(src, 1)
                else: e = s.operand(i, 1, w)
                if src and s.isvar(r) and not s.var.get(src):
                    lhs = ('r', w, (WORD[r] if r in WORD else LOW[r] + 'l'))
                    e = s.stepped(i, lhs, e, src)
                    if e is None: return
                    st = s.emit(('=', w, lhs, e)); s.regs.pop(LOW.get(r, WORD.get(r)), None)
                    s.mark(src, lhs, e, st); return
                s.put(i, e); return
            lhs = s.mem(i, w)
            reg = None
            if i.op1_kind == OpKind.REGISTER and i.op1_register in LOW: reg = LOW[i.op1_register]; e = s.direct(reg, 1)
            elif i.op1_kind == OpKind.REGISTER and i.op1_register in WORD and i.op1_register != R.ES: reg = WORD[i.op1_register]; e = s.direct(reg, 2)
            else: e = s.operand(i, 1, w)
            if reg:
                e = s.stepped(i, lhs, e, reg)
                if e is None: return
            s.assign(lhs, e, reg); return
        if m == M.LEA:
            x = s.mem_addr(i); s.put(i, ('a', 2, x)); return
        if m == M.LES:
            x = s.mem(i, 4); s.setw(WORD[i.op0_register], ('h', 2, x, 0)); s.regs['es'] = ('w', ('h', 2, x, 1)); return
        if m == M.PUSH:
            if i.op0_kind == OpKind.REGISTER:
                r = i.op0_register
                if r == R.ES: s.stack.append((s.see(s.regs['es'][1]), 'es')); return
                if r in SEG: s.stack.append((('seg', 2, SEG[r]), 'seg')); return
                n = WORD[r]
                if s.var.get(n) == 2: s.stack.append((('r', 2, n), n)); return
                if s.var.get(n) == 1: s.stack.append((('r', 1, n + 'l'), n)); return
                v = s.regs.get(n)
                if v is None: raise NoDraft('push of an unset register')
                s.stack.append((s.direct(n, 1 if v[0] == 'b' and v[2] is None else 2), n)); return
            if i.op0_kind == OpKind.MEMORY: s.stack.append((s.mem(i, 2), 'mem')); return
            s.stack.append((C_(i.immediate(0)), 'imm')); return
        if m == M.POP:
            if not s.stack: raise NoDraft('pop of nothing')
            e, _ = s.stack.pop(); r = i.op0_register
            if r == R.ES: s.regs['es'] = ('w', e)
            elif width(e) == 1: s.regs[WORD[r]] = ('b', e, None)
            else: s.setw(WORD[r], e)
            return
        if fc in (FlowControl.CALL, FlowControl.INDIRECT_CALL): s.call(i, rest); return
        if m == M.INT: s.interrupt(i); return
        if m == M.CBW: s.regs['ax'] = ('w', ('s', 2, s.getb('ax'))); return
        if m == M.CWD: s.regs['dx'] = ('w', ('u', 2, 'signof', s.getw('ax'))); return
        if m in (M.IMUL, M.MUL) and i.op_count == 1:
            if s.opw(i) == 1: e = ('b', 2, '*', ('s' if m == M.IMUL else 'z', 2, s.getb('ax')), ('s' if m == M.IMUL else 'z', 2, s.operand(i, 0, 1)))
            else: e = ('b', 2, '*', s.getw('ax'), s.operand(i, 0, 2))
            s.regs['ax'] = ('w', e); s.regs.pop('dx', None); return
        if m == M.IMUL and i.op_count == 3:
            s.put(i, ('b', 2, '*', s.operand(i, 1, 2), C_(i.immediate(2)))); return
        if m in (M.DIV, M.IDIV):
            if s.opw(i) != 2: raise NoDraft('byte division')
            a = s.getw('ax'); b = s.operand(i, 0, 2); u = '' if m == M.IDIV else 'u'
            s.regs['ax'] = ('w', ('b', 2, '/' + u, a, b)); s.regs['dx'] = ('w', ('b', 2, '%' + u, a, b)); return
        if m in (M.XOR, M.SUB) and i.op0_kind == i.op1_kind == OpKind.REGISTER and i.op0_register == i.op1_register:
            s.put(i, C_(0, s.opw(i))); return
        if m in (M.CMP, M.TEST):
            w = s.opw(i)
            a = s.tested(i, 0, w); b = s.operand(i, 1, w)
            s.flags = ('cmp', a, b) if m == M.CMP else ('res', ('b', w, '&', a, b), w == 2 and a[0] in 'sz'); return
        if m in (M.OR, M.AND) and i.op0_kind == i.op1_kind == OpKind.REGISTER and i.op0_register == i.op1_register:
            w = s.opw(i); s.flags = ('res', s.tested(i, 0, w), w == 2); return
        if m == M.OR and i.op0_register == R.AX and i.op0_kind == OpKind.REGISTER:
            # or ax,dx / or ax,[m+2]: a 32-bit value tested for zero
            b = s.operand(i, 1, 2); a = s.direct('ax', 2) if not (s.regs.get('ax') or ('', ('',)))[1][0] == 'stored' else None
            if a is None:
                st = s.regs['ax'][1][4]; x = s.regs['ax'][1][3]
                if x[0] == 'h' and s.cur and s.cur[-1] is st and s.rule('embed') and b == ('h', 2, x[2], 1 - x[3]):
                    e = s.cur.pop().e; s.flags = ('res', e, False); s.regs.pop('ax'); return
                a = x
            x = halves(a, b) or halves(b, a)
            if x and 'axl' not in s.fn.liveafter[i.ip]: s.flags = ('res', x, False); s.regs.pop('ax', None); return
        if m in s.OPS:
            w = s.opw(i); op = s.OPS[m]
            if i.op0_kind == OpKind.MEMORY:
                lhs = s.mem(i, w); b = s.operand(i, 1, w) if op[:2] not in ('<<', '>>') else s.operand(i, 1, 1)
                if s.carry(i, [x for x in rest if x.flow_control != FlowControl.UNCONDITIONAL_BRANCH]): s.pend = (lhs, b, op); return
                s.emit(('op=', w, op, lhs, b)); s.flags = ('res', lhs, False); return
            sh = op[:2] in ('<<', '>>')
            a = s.operand(i, 0, w); b = s.operand(i, 1, 1 if sh else w)
            n = rest[0] if rest else None
            if s.rule('long') and n is not None and n.mnemonic in (M.ADC, M.SBB): s.pend = (a, b, op); s.pendi = i; return
            if op == '<<' and a[0] == 'b' and a[2] == op and a[4] == C_(3, 1) and b == C_(1, 1): e = ('b', w, op, a, b)   # one shift by 4 or more is made with CL
            elif sh and a[0] == 'b' and a[2] == op and a[4][0] == 'c' and b[0] == 'c' and a[4][2] + b[2] < 16 and not (a[3][0] == 'b' and a[3][2] == op): e = ('b', w, op, a[3], C_(a[4][2] + b[2], 1))
            elif op == '+': e = add(a, b)
            else: e = ('b', w, op, a, b)
            r = i.op0_register
            if s.isvar(r):
                s.emit(('op=', w, op, ('r', w, WORD[r] if r in WORD else LOW[r] + 'l'), b)); s.regs.pop(LOW.get(r, WORD.get(r)), None); s.flags = ('res', a, False); return
            s.put(i, e); s.flags = ('res', e, False); return
        if m in (M.ADC, M.SBB) and s.pend: s.wide(i); return
        if m in (M.INC, M.DEC):
            w = s.opw(i); op = '+' if m == M.INC else '-'
            if i.op0_kind == OpKind.MEMORY:
                lhs = s.mem(i, w); s.step(i, lhs, op); s.flags = ('res', lhs, False); return
            r = i.op0_register
            if s.isvar(r):
                lhs = ('r', w, WORD[r] if r in WORD else LOW[r] + 'l'); s.step(i, lhs, op); s.flags = ('res', lhs, False); return
            a = s.operand(i, 0, w); e = add(a, C_(1 if op == '+' else -1, w)); s.put(i, e); s.flags = ('res', e, False); return
        if m in (M.NEG, M.NOT):
            w = s.opw(i)
            if i.op0_kind == OpKind.MEMORY: raise NoDraft('neg of memory')
            e = ('u', w, '-' if m == M.NEG else '~', s.operand(i, 0, w)); s.put(i, e); s.flags = ('res', e, False); return
        raise NoDraft('instruction ' + str(i).split()[0])

    def isvar(s, r):
        return s.var.get(WORD.get(r, '')) == 2 or (r in LOW and s.var.get(LOW[r]) == 1)

    def tested(s, i, k, w):
        """an operand of a compare or test (rule embed applies)"""
        if i.op_kind(k) == OpKind.REGISTER:
            r = i.op_register(k)
            if r in LOW: return s.direct(LOW[r], 1)
            if r in WORD and r != R.ES:
                v = s.regs.get(WORD[r])
                return s.direct(WORD[r], 2)
        return s.operand(i, k, w)

    def stepped(s, i, lhs, e, reg):
        """rule step: `mov r,x; inc r; mov x,r` with r still used is ++x"""
        if s.rule('step') and lhs[0] != 'r' and e[0] == 'b' and e[2] == '+' and e[3] == lhs and e[4] in (C_(1, width(lhs)), C_(-1, width(lhs))) and reg + 'l' in s.fn.liveafter[i.ip]:
            n = ('++', width(lhs), '+' if e[4][2] == 1 else '-', lhs, False)
            v = s.regs[reg]; s.regs[reg] = (v[0], n) + tuple(v[2:]); return None
        return e

    def mem_addr(s, i):
        d = i.memory_displacement; sd = d - 0x10000 if d >= 0x8000 else d
        if i.memory_base == R.BP:
            if i.memory_index == R.NONE: return ('l', sd)
            return ('lx', sd, s.getw(WORD[i.memory_index]))
        if i.memory_base == R.NONE: return ('g', d)
        return ('gx', d, s.getw(WORD[i.memory_base]))

    def wide(s, i):
        """add/adc and sub/sbb: one 32-bit operation (rule long)"""
        lhs, b, op = s.pend; s.pend = None; w = 2
        hi = s.operand(i, 1, 2)
        if i.op0_kind == OpKind.MEMORY:
            a = lhs[2]; s.dwords.add(a)
            v = halves(hi, b, True)
            if v is None: raise NoDraft('32-bit operand')
            s.emit(('op=', 4, op, ('m', 4, a), v)); return
        ah = s.operand(i, 0, 2); x = halves(ah, lhs, True); y = halves(hi, b, True)
        if x is None or y is None: raise NoDraft('32-bit operands')
        e = ('b', 4, op, x, y); lo = s.pendi.op0_register
        s.setw(WORD[lo], ('h', 2, e, 0)); s.setw(WORD[i.op0_register], ('h', 2, e, 1))

    # ---- calls
    def group(s, items):
        """argument words, the first argument last, into [(expression, type)]"""
        args = []; items = list(items)
        while items:
            lo, rl = items.pop()
            if items and width(lo) == 2:
                hi, rh = items[-1]
                # a long constant is pushed from two registers (AX, DX), two ints from AX twice
                k = rl == 'dx' and rh == 'ax' and hi[0] == 'c'
                x = halves(hi, lo, k) if width(hi) == 2 else None
                if x is None and k: x = halves(hi, lo, True)
                if x: items.pop(); args.append(x); continue
            args.append(lo)
        return args

    def call(s, i, rest):
        fc = i.flow_control
        h = s.ctx.helper(i)
        if h: s.helper(i, h[0]); return
        n, at = s.fn.cleanup(i.next_ip)
        far = False
        if s.stack and s.stack[-1][0] == ('seg', 2, 'cs') and s.ctx.far_code: s.stack.pop(); far = True
        if n // 2 > len(s.stack): raise NoDraft('arguments from another path')
        items = s.stack[len(s.stack) - n // 2:] if n else []
        if n: del s.stack[len(s.stack) - n // 2:]
        s.skip |= set(at)
        args = tuple(s.group(items)); s.pending(*args, *[x for x, _ in s.stack])
        if fc == FlowControl.INDIRECT_CALL:
            t = ('ptr', s.operand(i, 0, 2))
            if i.op0_kind == OpKind.MEMORY and s.opw(i) == 4: t = ('ptr', s.mem(i, 4))
        else: t = ('fn', s.ctx.target(i))
        live = s.fn.liveafter[i.ip]
        for r in ('ax', 'bx', 'cx', 'dx', 'es'):
            if not s.var.get(r): s.regs.pop(r, None)
        if 'dxl' in live:
            e = ('call', 4, t, args); s.regs['ax'] = ('w', ('h', 2, e, 0)); s.regs['dx'] = ('w', ('h', 2, e, 1))
        elif 'axh' in live: s.regs['ax'] = ('w', ('call', 2, t, args))
        elif 'axl' in live: s.regs['ax'] = ('b', ('call', 1, t, args), None)
        else: s.emit(('call', 0, t, args))
        s.info.setdefault('calls', []).append((t, args))

    def helper(s, i, name):
        base = name.split('_', 1)[-1].rstrip('@')
        if base == 'OVERFLOW': return
        pop4 = lambda: s.pop32()
        if base in ('LDIV', 'LUDIV', 'LMOD', 'LUMOD') and s.rule('long'):
            a = pop4(); b = pop4(); op = {'LDIV': '/', 'LUDIV': '/u', 'LMOD': '%', 'LUMOD': '%u'}[base]
            e = ('b', 4, op, a, b)
        elif base == 'LXMUL' and s.rule('long'):
            c, b = s.regs.get('cx'), s.regs.get('bx'); x = None
            if s.rule('embed') and c and b and c[0] == b[0] == 'w' and c[1][0] == b[1][0] == 'stored' and s.cur and c[1][4] is b[1][4] is s.cur[-1] and s.cur[-1].e[1] == 4: x = s.cur.pop().e
            x = x or halves(s.getw('cx'), s.getw('bx'), True); y = halves(s.getw('dx'), s.getw('ax'), True)
            if not x or not y: raise NoDraft('long multiply operands')
            e = ('b', 4, '*', x, y)
        elif base in ('LXLSH', 'LXRSH', 'LXURSH') and s.rule('long'):
            y = halves(s.getw('dx'), s.getw('ax'), True)
            if not y: raise NoDraft('long shift operand')
            e = ('b', 4, {'LXLSH': '<<', 'LXRSH': '>>', 'LXURSH': '>>u'}[base], y, s.getb('cx'))
        elif base == 'PCMP' and s.rule('long'):
            a = halves(s.getw('dx'), s.getw('ax'), True); b = halves(s.getw('cx'), s.getw('bx'), True)
            if not a or not b: raise NoDraft('pointer compare operands')
            s.flags = ('cmp', a, b); return
        elif base in ('PADD', 'PSUB') and s.rule('long'):
            a = halves(s.getw('dx'), s.getw('ax'), True); b = halves(s.getw('cx'), s.getw('bx'), True)
            if not a or not b: raise NoDraft('huge pointer operands')
            e = ('b', 4, 'h' + ('+' if base == 'PADD' else '-'), a, b)
        elif base == 'SCOPY' and s.rule('init'):
            n = s.getw('cx')
            src = s.pop32(); dst = s.pop32()
            if n[0] != 'c': raise NoDraft('structure copy')
            # a declaration's: the target's address was pushed first, and only constants went into
            # other locals before it (their own initialisers)
            if dst[0] == src[0] == 'A' and dst[2][0] == 'l' and src[2][0] == 'g' and not s.out and s.declared(i):
                for x in s.cur: s.info.setdefault('inits', {})[x.e[2][2][1]] = x.e[3]
                s.cur.clear()
                s.info.setdefault('inits', {})[dst[2][1]] = (n[2], src[2][1])
            else: s.emit(('copy', 0, n[2], dst, src))
            return
        else: raise NoDraft('helper ' + name)
        for r in ('bx', 'cx', 'es'): s.regs.pop(r, None)
        s.regs['ax'] = ('w', ('h', 2, e, 0)); s.regs['dx'] = ('w', ('h', 2, e, 1))

    def declared(s, i):
        L = [x for x in s.fn.blk[s.fn.entry] if x.ip < i.ip][-7:]
        if not any(x.mnemonic == M.PUSH and x.op0_register == R.SS and y.mnemonic == M.LEA for x, y in zip(L, L[1:])): return False
        return all(x.kind == 'x' and x.e[0] == '=' and x.e[2][0] == 'm' and x.e[2][2][0] == 'l' and x.e[3][0] == 'c' for x in s.cur)

    def pop32(s):
        if len(s.stack) < 2: raise NoDraft('helper arguments')
        (lo, _), (hi, _) = s.stack.pop(), s.stack.pop()
        x = halves(hi, lo, True)
        if not x: raise NoDraft('32-bit argument')
        return x

    def interrupt(s, i):
        """int N with the registers just set: Turbo C's pseudo-registers and geninterrupt"""
        for r in ('ax', 'bx', 'cx', 'dx'):
            v = s.regs.get(r)
            if not v or s.var.get(r): continue
            e = s.see(v[1]) if v[0] == 'w' else s.getw(r) if v[2] is not None else s.see(v[1])
            s.emit(('=', width(e), ('r', width(e), {1: '_' + r[0].upper() + 'L', 2: '_' + r.upper()}[width(e)]), e))
            s.regs.pop(r)
        s.emit(('int', 0, i.immediate(0)))
        s.regs['ax'] = ('w', ('r', 2, '_AX'))

    # ---- conditions
    def condition(s, i):
        """('cmp'|'truth', op, a, b) of the jump i taken"""
        op = JCC.get(i.mnemonic); f = s.flags
        if op is None or f is None: raise NoDraft('condition')
        if f[0] == 'cmp': return ('cmp', op, f[1], f[2])
        e = f[1]
        if op in ('==', '!='): return ('truth', op, e, f[2])
        return ('cmp', op, e, C_(0, width(e)))

    # ---- blocks
    def state(s):
        return ({r: v for r, v in s.regs.items()}, list(s.stack))

    def need(s, p):
        """registers block p reads that no block variable holds"""
        return {r for r in ('ax', 'bx', 'cx', 'dx', 'es', 'si', 'di') if (r + 'l' in s.fn.livein[p] or r + 'h' in s.fn.livein[p]) and not s.var.get(r)}

    def run(s):
        """[(block address, statements)] in the original's order; a block is lifted once a path to
        it is known, the lowest address first"""
        fn = s.fn; s.pend = None; s.skip = set(); s.cur = []; s.instances = 0; s.shared = s.before = s.leaving = None; s.beforeat = ()
        s.preds = {p: list(v) for p, v in fn.pred.items()}
        s.incoming = {fn.entry: ({}, [])}; got = {}; s.out = got
        while True:
            todo = [p for p in s.incoming if p not in got]
            if not todo: break
            p = min(todo); got[p] = s.block(p, s.incoming[p])
        return sorted(got.items())

    def carry(s, i, rest):
        """the next instruction uses this one's carry: here, or first in the tail this block
        shares with others"""
        if rest: return s.rule('long') and rest[0].mnemonic in (M.ADC, M.SBB)
        j = s.fn.ins.get(i.next_ip); hops = 0
        while j is not None and j.flow_control == FlowControl.UNCONDITIONAL_BRANCH and hops < 4: j = s.fn.ins.get(j.near_branch_target); hops += 1
        return s.rule('long') and j is not None and j.mnemonic in (M.ADC, M.SBB)

    def block(s, p, st, depth=0):
        """the statements of block p entered in state st, with those of the tails merged into it"""
        fn = s.fn
        s.instances += 1
        if s.instances > 400: raise NoDraft('too many paths')
        regs0, stack0 = st
        s.regs, s.stack = dict(regs0), list(stack0)
        s.cur = []; s.flags = None; s.before = s.shared; s.shared = None
        out = s.cur
        if p in fn.epi:
            x = s.ret(); out.append(x); return out
        L = fn.blk[p]
        for k, i in enumerate(L):
            if i.ip in s.skip: continue
            if depth and k and s.cur and not s.stack and not s.pend and i.flow_control not in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH) \
                    and i.mnemonic not in (M.ADC, M.SBB) and not any(x[:2] not in s.var for x in fn.liveafter[L[k - 1].ip]):
                # what this path brought is used up: the rest is common to the paths
                fn.split(p, i.ip); s.preds = {q: list(v) for q, v in fn.pred.items()}; s.incoming.setdefault(i.ip, ({}, []))
                out.append(Stmt(kind='goto', target=i.ip)); return out
            if i.mnemonic == M.INC and i.op0_register == R.SP: raise NoDraft('stack adjusted')
            fc = i.flow_control
            if fc == FlowControl.CONDITIONAL_BRANCH:
                if i.mnemonic in (M.LOOP, M.JCXZ): raise NoDraft('loop instruction')
                c = s.condition(i); s.pending(c[2], c[3], *[x for x, _ in s.stack]); s.settle(c, i)
                return s.branch(p, i, c, out, depth)
            if fc == FlowControl.UNCONDITIONAL_BRANCH: break
            if fc == FlowControl.INDIRECT_BRANCH: raise NoDraft('jump table without its bound')
            if fc == FlowControl.RETURN: raise NoDraft('return without the frame')
            s.one(i, L[k + 1:])
        t = fn.succ[p][0]
        s.leaving = L[-1].ip; x = s.go(p, t, s.state(), depth, True); out += x
        return out

    def go(s, p, t, st, depth, only=False):
        """what stands for going from block p to t in state st: nothing or a goto, or, when t
        reads a register or argument this path leaves (rule dup), t's own statements"""
        fn = s.fn; need = s.need(t)
        if t in fn.epi:
            if len(st[1]): raise NoDraft('arguments left')
            keep, s.regs, s.stack = (s.regs, s.stack), dict(st[0]), []
            r = s.ret(only); s.regs, s.stack = keep
            return [r]
        if not need and not st[1] and not s.pend:
            s.incoming.setdefault(t, ({}, []))
            return [Stmt(kind='goto', target=t)]
        if len(fn.pred[t]) == 1 and not s.pend:
            s.incoming.setdefault(t, st)
            return [Stmt(kind='goto', target=t)]
        # the same value on every path: nothing pending, the block may be shared
        if not s.rule('dup'): raise NoDraft('a value crosses a join')
        if depth > 12: raise NoDraft('a loop with a pending value')
        keep = (s.regs, s.stack, s.cur, s.flags); s.shared = s.cur if only else None; s.beforeat = (s.leaving, t)
        x = s.block(t, ({r: v for r, v in st[0].items() if r in need}, st[1]), depth + 1)
        s.regs, s.stack, s.cur, s.flags = keep
        return x

    def branch(s, p, i, c, out, depth):
        fn = s.fn; T, F = i.near_branch_target, i.next_ip
        st = s.state()
        if s.rule('switch'):
            x = s.switch(p, i, c)
            if x: out.append(x); return out
        if s.rule('ternary'):
            x = s.diamond(p, T, F, c, st) or s.joined(p, T, F, c, st)
            if x:
                j, st2 = x              # the join's instructions go on with this block's
                return out + s.go(p, j, st2, depth)
        if s.rule('cond'):
            x = s.deadvalue(i, T, F, c, st)
            if x: s.pending(x[1]); out.append(Stmt(x[1])); return out + s.go(p, x[0], ({}, list(st[1])), depth)
        if s.rule('long'):
            x = s.cmp32(p, i, c)
            if x: c, T, F = x
        if s.rule('tail') and depth < 6:
            # F is a lone jump although T is what follows it: a short branch would have done
            L = fn.blk.get(F)
            if L and F not in fn.epi and len(L) == 1 and L[0].flow_control == FlowControl.UNCONDITIONAL_BRANCH and T == L[0].next_ip and len(fn.pred[F]) == 1:
                t = L[0].near_branch_target
                if t not in fn.epi and t > p and not s.need(t) and not st[1] and -120 < t - p < 120:
                    keep = (s.regs, s.stack, s.cur, s.flags); s.incoming.setdefault(t, ({}, []))
                    try: x = s.block(t, ({}, []), depth + 1)
                    finally: s.regs, s.stack, s.cur, s.flags = keep
                    out.append(Stmt(kind='ifb', cond=invert(c), target=x)); return out + s.go(p, T, st, depth)
        if s.rule('order'):
            L = fn.blk.get(F)
            if L and F not in fn.epi and len(L) == 1 and L[0].flow_control == FlowControl.UNCONDITIONAL_BRANCH and len(fn.pred[F]) == 1 and T != L[0].next_ip and T > p:
                a = s.go(F, L[0].near_branch_target, st, depth); b = s.go(p, T, st, depth)
                if len(a) == 1 and a[0].kind in ('goto', 'return'): out.append(Stmt(kind='if', cond=invert(c), target=a[0])); return out + b
        then = s.go(p, T, st, depth); other = s.go(p, F, st, depth)
        if len(then) == 1 and then[0].kind in ('goto', 'return'):
            out.append(Stmt(kind='if', cond=c, target=then[0])); out += other
        elif len(other) == 1 and other[0].kind in ('goto', 'return'):
            out.append(Stmt(kind='if', cond=invert(c), target=other[0])); out += then
        else:
            out.append(Stmt(kind='ifb', cond=invert(c), target=other)); out += then
        return out

    def joined(s, p, T, F, c, st):
        """rule ternary with a condition of several compares: `a && b ? x : y`, `a || b ? x : y`"""
        fn = s.fn; seen = 0; keep = (s.regs, s.stack, s.cur, s.flags)
        try:
            while seen < 6:
                q = F; L = fn.blk.get(q)
                if not L or q in fn.epi or len(fn.pred[q]) != 1 or L[-1].flow_control != FlowControl.CONDITIONAL_BRANCH: return None
                s.regs, s.stack, s.cur, s.flags = dict(st[0]), list(st[1]), [], None
                for k, i in enumerate(L[:-1]): s.one(i, L[k + 1:])
                if s.cur: return None
                d = s.condition(L[-1]); T2, F2 = L[-1].near_branch_target, L[-1].next_ip; seen += 1
                # c goes to T; here d goes to T2
                if T2 == T: c = ('||', '||', c, d); F = F2
                elif F2 == T: c = ('||', '||', c, invert(d)); F = T2
                else:                       # c goes to where the arms of d start: `c || d'`
                    x = [y for y in (T2, F2) if y != T]
                    return None
                a = s.arm(F, st)
                if a is None: continue
                n = len(fn.pred[T]); fn.pred[T] = fn.pred[T][:1]
                try: return s.diamond(p, T, F, c, st) if n == seen + 1 else None
                finally: fn.pred[T] = s.preds[T][:]
            return None
        except NoDraft: return None
        finally: s.regs, s.stack, s.cur, s.flags = keep

    def arm(s, q, st):
        """the state after block q if it only computes a value: (block it goes to, state)"""
        fn = s.fn
        if q in fn.epi or len(fn.pred[q]) != 1: return None
        L = fn.blk[q]; keep = (s.regs, s.stack, s.cur, s.flags, set(s.skip)); pend = s.pend
        s.regs, s.stack, s.cur, s.flags = dict(st[0]), list(st[1]), [], None
        r = None
        try:
            for k, i in enumerate(L):
                fc = i.flow_control
                if fc == FlowControl.UNCONDITIONAL_BRANCH: break
                if fc == FlowControl.CONDITIONAL_BRANCH:
                    c = s.condition(i)
                    x = s.diamond(q, i.near_branch_target, i.next_ip, c, s.state())
                    if x and not s.cur: r = x
                    return r
                if fc in (FlowControl.RETURN, FlowControl.INDIRECT_BRANCH): return None
                s.one(i, L[k + 1:])
            if not s.cur: r = (fn.succ[q][0], s.state())
        except NoDraft: r = None
        finally: s.regs, s.stack, s.cur, s.flags, s.skip = keep; s.pend = pend
        return r

    def diamond(s, p, T, F, c, st):
        """rule ternary: both arms only load the same register and meet: c ? a : b"""
        a = s.arm(F, st); b = s.arm(T, st)
        # an arm may be the join itself: `c ? x : 3` with x already loaded
        if not a or not b or a[0] != b[0]: return None
        j = a[0]; need = s.need(j)
        ra, rb = a[1][0], b[1][0]
        if len(a[1][1]) != len(b[1][1]) or a[1][1][:len(st[1])] != st[1]: return None
        diff = [r for r in ('ax', 'dx', 'bx', 'cx') if ra.get(r) != rb.get(r) and r in need]
        stackdiff = a[1][1] != b[1][1]
        if stackdiff or not diff: return None
        nc = invert(c); regs = dict(st[0])
        for r in need:
            if r in ra and ra.get(r) == rb.get(r): regs[r] = ra[r]
        for r in diff:
            va, vb = ra.get(r), rb.get(r)
            if va is None or vb is None: return None
            if va[0] == vb[0] == 'b' and va[2] is None and vb[2] is None: regs[r] = ('b', ('?', 1, nc, s.see(va[1]), s.see(vb[1])), None)
            else:
                k = (s.regs, s.var)
                try:
                    s.regs = {r: va}; x = s.getw(r); s.regs = {r: vb}; y = s.getw(r)
                except NoDraft: return None
                finally: s.regs = k[0]
                if width(x) != width(y): return None
                regs[r] = ('w', ('?', width(x), nc, x, y)) if width(x) == 2 else ('b', ('?', 1, nc, x, y), None)
        return j, (regs, list(st[1]))

    def deadvalue(s, i, T, F, c, st):
        """rule cond: (where both arms go, the conditional expression)"""
        fn = s.fn; arms = []; proof = False
        for q in (F, T):
            if q in fn.epi or len(fn.pred[q]) != 1 or len(fn.succ[q]) != 1: return None
            L = [x for x in fn.blk[q] if x.flow_control != FlowControl.UNCONDITIONAL_BRANCH]
            if not L or any(x.flow_control != FlowControl.NEXT for x in L): return None
            keep = (s.regs, s.stack, s.cur, s.flags, set(s.skip)); s.regs, s.stack, s.cur, s.flags = dict(st[0]), list(st[1]), [], None
            try:
                for k, x in enumerate(L): s.one(x, L[k + 1:])
                cur, ax = s.cur, s.regs.get('ax')
            except NoDraft: return None
            finally: s.regs, s.stack, s.cur, s.flags, s.skip = keep; s.pend = None
            if len(cur) != 1 or cur[0].kind != 'x' or cur[0].e[0] not in ('=', 'op=', '++') or ax is None: return None
            e = cur[0].e; lhs = e[2] if e[0] == '=' else e[3]
            z = L[-1]; v = ax[1]
            if z.mnemonic != M.MOV or z.op0_kind == OpKind.MEMORY and z.op1_kind != OpKind.REGISTER: return None
            if z.op0_kind == OpKind.REGISTER:             # the value loaded after the store
                if v != lhs and not (v[0] == 'stored' and v[3] == lhs): return None
                proof = True
            elif v[0] != 'stored': return None
            elif e[3][0] == 'c': proof = True
            arms.append((fn.succ[q][0], e))
        if not proof or arms[0][0] != arms[1][0] or width(arms[0][1]) != width(arms[1][1]): return None
        if arms[0][0] not in fn.epi and s.need(arms[0][0]) & {'ax', 'dx'}: return None
        if arms[0][0] in fn.epi and s.info.get('ret'): return None
        return arms[0][0], ('?', width(arms[0][1]), invert(c), arms[0][1], arms[1][1])

    def cmp32(s, p, i, c):
        """a 32-bit compare: the high words, then the low ones (rule long). Turbo C's shapes are
        `cmp hi; jl/jb F; jg/ja T; cmp lo; jcc` and, for equality, `cmp hi; jne; cmp lo; jcc`"""
        fn = s.fn
        if s.flags is None or s.flags[0] != 'cmp': return None
        a1, b1 = s.flags[1], s.flags[2]
        if width(a1) != 2: return None
        def lone(q, n):
            """the compare in block q (n instructions: cmp and jcc, or only jcc)"""
            L = fn.blk.get(q)
            if L is None or q in fn.epi or len(L) != n or len(fn.pred[q]) != 1: return None
            return L
        F = i.next_ip; T1 = i.near_branch_target
        def low(L):
            keep = (dict(s.regs), list(s.stack), s.cur, s.flags); s.cur = []
            try:
                s.one(L[0], L[1:]); f = s.flags; n = len(s.cur)
            except NoDraft: return None
            finally: s.regs, s.stack, s.cur, s.flags = keep
            return None if n or not f or f[0] != 'cmp' else (f[1], f[2])
        def pair(lo):
            x = halves(a1, lo[0], True); y = halves(b1, lo[1], True)
            if x and x[0] == 'm': s.dwords.add(x[2])
            return (x, y) if x and y else None
        L = lone(F, 2)
        if i.mnemonic == M.JNE and L and L[1].mnemonic in (M.JNE, M.JE):
            f = low(L); x = pair(f) if f else None
            if not x: return None
            T2, F2 = L[1].near_branch_target, L[1].next_ip
            if L[1].mnemonic == M.JNE and T2 == T1: return ('cmp', '!=', x[0], x[1]), T1, F2
            if L[1].mnemonic == M.JE and F2 == T1: return ('cmp', '==', x[0], x[1]), T2, F2
            return None
        L1 = lone(F, 1)
        if L1 and i.mnemonic in (M.JL, M.JG, M.JB, M.JA) and L1[0].mnemonic in (M.JL, M.JG, M.JB, M.JA):
            q = L1[0].next_ip; L2 = lone(q, 2)
            if not L2: return None
            f = low(L2); x = pair(f) if f else None
            if not x: return None
            sg = '' if i.mnemonic in (M.JL, M.JG) else 'u'
            op = JCC.get(L2[1].mnemonic, '').rstrip('u'); t, e = L2[1].near_branch_target, L2[1].next_ip
            less, more = (T1, L1[0].near_branch_target) if i.mnemonic in (M.JL, M.JB) else (L1[0].near_branch_target, T1)
            want = {'<': (t, e), '<=': (t, e), '>': (e, t), '>=': (e, t)}.get(op)
            if want != (less, more): return None
            return ('cmp', op + sg, x[0], x[1]), t, e
        return None

    def switch(s, p, i, c):
        """rule switch: the value stays in AX through a tree of `cmp ax,K; je; jg`, and may go to
        BX for a bounds check and a jump table. The Stmt has the value, {case: target}, default"""
        fn = s.fn
        if c[0] != 'cmp' or c[3][0] != 'c' or width(c[2]) != 2: return None
        cases = {}; defaults = set(); nodes = 0
        L0 = fn.blk[p]; j = L0[-2] if len(L0) > 1 else None
        if j is None or j.mnemonic != M.CMP or j.op0_kind != OpKind.REGISTER or j.op1_kind == OpKind.REGISTER: return None
        base = 0
        if j.op0_register == R.BX:              # the value was moved to BX and rebased there
            e = c[2]
            if e[0] == 'b' and e[2] == '+' and e[4][0] == 'c': base = (-e[4][2]) & 0xFFFF; value = e[3]
            else: value = e
        elif j.op0_register == R.AX: value = c[2]
        else: return None
        def tail(q):
            """`shl bx,1; jmp cs:[bx+T]`"""
            L = fn.blk.get(q)
            return L and len(L) == 2 and L[0].mnemonic == M.SHL and L[1].flow_control == FlowControl.INDIRECT_BRANCH and L[1]
        def test(q, L, b, first):
            """the compare and jump that end block q; b: what BX holds is the value less b"""
            nonlocal nodes
            nodes += 1
            if nodes > 200: raise NoDraft('switch')
            k, jc = L[-2], L[-1]
            K = k.immediate(1); T, F = jc.near_branch_target, jc.next_ip
            if k.op0_register == R.BX:
                over, inside = (T, F) if jc.mnemonic == M.JA else (F, T) if jc.mnemonic == M.JBE else (None, None)
                t = tail(inside) if inside is not None else None
                if not t: return False
                for n, a in enumerate(fn.tables[t.ip]):
                    if a != thread(over): cases.setdefault((b + n) & 0xFFFF, a)
                defaults.add(thread(over)); return True
            if jc.mnemonic == M.JE: cases[K] = T; return node(F, K)
            if jc.mnemonic == M.JNE: cases[K] = F; return node(T, K)
            return False
        def thread(q):
            """past a lone jump"""
            for _ in range(4):
                L = fn.blk.get(q)
                if L and q not in fn.epi and len(L) == 1 and L[0].flow_control == FlowControl.UNCONDITIONAL_BRANCH: q = L[0].near_branch_target
                else: break
            return q
        def node(q, K):
            """the tree below: another compare of AX, the second jump of a compare, or a leaf"""
            L = fn.blk.get(q)
            live = q not in fn.epi and s.need(q) & {'ax', 'bx'}
            if q in fn.epi or not L: defaults.add(q); return True
            if len(L) == 1 and L[0].mnemonic in (M.JG, M.JL, M.JA, M.JB) and len(fn.pred[q]) == 1:
                return node(L[0].near_branch_target, K) and node(L[0].next_ip, K)
            if not live: defaults.add(thread(q)); return True
            if len(fn.pred[q]) != 1: return False
            b = 0; ok = True; n = 0
            while n < len(L) - 2:
                x = L[n]
                if x.mnemonic == M.MOV and x.op0_register == R.BX and x.op1_kind == OpKind.REGISTER and x.op1_register == R.AX: b = 0
                elif x.op0_kind == OpKind.REGISTER and x.op0_register == R.BX and x.mnemonic == M.DEC: b += 1
                elif x.op0_kind == OpKind.REGISTER and x.op0_register == R.BX and x.mnemonic == M.INC: b -= 1
                elif x.op0_kind == OpKind.REGISTER and x.op0_register == R.BX and x.mnemonic in (M.SUB, M.ADD): b += x.immediate(1) * (1 if x.mnemonic == M.SUB else -1)
                else: ok = False
                n += 1
            if not ok or len(L) < 2 or L[-2].mnemonic != M.CMP or L[-2].op0_kind != OpKind.REGISTER or L[-2].op0_register not in (R.AX, R.BX) or L[-2].op1_kind == OpKind.REGISTER: return False
            return test(q, L, b, False)
        if j.op0_register == R.AX:
            # a lone compare is an if: the value must be read again below
            F = i.next_ip if i.mnemonic == M.JE else i.near_branch_target
            q = F; L = fn.blk.get(q)
            if L and len(L) == 1 and L[0].mnemonic in (M.JG, M.JL, M.JA, M.JB): q = L[0].next_ip if s.need(L[0].next_ip) else L[0].near_branch_target
            if q in fn.epi or 'ax' not in s.need(q): return None
        if not test(p, L0, base, True) or len(defaults) != 1: return None
        d = defaults.pop()
        for t in set(cases.values()) | {d}:
            if t not in fn.epi:
                if s.need(t): return None
                s.incoming.setdefault(t, ({}, []))
        return Stmt(kind='switch', e=value, cases=sorted(cases.items()), target=d)

    def ret(s, only=False):
        """the return at an exit: with the value in AX (and DX) when the function returns one.
        only: no other path shares the statements before it, so rule embed applies"""
        w = s.info.get('ret', 0)
        if not w: return Stmt(kind='return')
        if w == 4:
            if 'ax' not in s.regs and 'dx' not in s.regs: return Stmt(kind='return')
            x = halves(s.getw('dx'), s.getw('ax'), True)
            if not x: raise NoDraft('32-bit return value')
            return Stmt(kind='return', e=x)
        if 'ax' not in s.regs: return Stmt(kind='return')
        e = s.direct('ax', w) if only else s.getb('ax') if w == 1 else s.getw('ax')
        return Stmt(kind='return', e=e)



# ------------------------------------------------------------------- C text
CTYPE = {'uc': 'unsigned char', 'sc': 'signed char', 'i': 'int', 'u': 'unsigned', 'p': 'unsigned char *',
         'l': 'long', 'ul': 'unsigned long', 'v': 'void'}
SIZE = {'uc': 1, 'sc': 1, 'i': 2, 'u': 2, 'p': 4, 'l': 4, 'ul': 4}
PREC = {'*': 13, '/': 13, '%': 13, '+': 12, '-': 12, '<<': 11, '>>': 11, '<': 10, '>': 10, '<=': 10, '>=': 10,
        '==': 9, '!=': 9, '&': 8, '^': 7, '|': 6}


def scale(e):
    """(index, factor) of a byte index"""
    if e[0] == 'b' and e[2] == '<<' and e[4][0] == 'c': return e[3], 1 << e[4][2]
    if e[0] == 'b' and e[2] == '*' and e[4][0] == 'c': return e[3], e[4][2]
    return e, 1


class Render:
    """The C text of lifted blocks. Types come from the instructions alone: a byte is unsigned char
    unless it is sign-extended, a word int unless only unsigned instructions use it, 32 bits a
    pointer unless long arithmetic uses them; any other use of the same place is a cast."""

    def __init__(s, fn, blocks, info, var, rules=RULES):
        s.rules = rules; s.fn, s.ctx, s.blocks, s.info, s.var = fn, fn.ctx, blocks, info, var
        s.names = {}; s.g = {}; s.loc = {}; s.regname = {}; s.funcs = {}
        s.base = 6 if s.ctx.far_code else 4
        s.collect()

    def exprs(s):
        for p, sts in s.blocks: yield from s.stexprs(sts)

    def stexprs(s, sts):
        for st in sts:
            if st.e: yield st.e
            if st.cond:
                for x in st.cond[2:]:
                    if isinstance(x, tuple): yield x
            if st.kind == 'ifb': yield from s.stexprs(st.target)
            if isinstance(st.target, Stmt): yield from s.stexprs([st.target])

    def conds(s, sts):
        for st in sts:
            if st.cond: yield from leaves(st.cond)
            if st.kind == 'ifb': yield from s.conds(st.target)
            for e in s.stexprs([st]):
                for x in walk(e):
                    if x[0] == '?': yield from leaves(x[2])

    # ---- what each place is used as
    def collect(s):
        votes = {}
        def note(a, w, k, n=0):
            if a[0] in ('g', 'gx'): s.g.setdefault(a[1], []).append((k, w, n))
            else: s.loc.setdefault(a[1], []).append((k, w, n))
        def vote(e, t):
            if e[0] == 'm' and e[2][0] in ('g', 'gx', 'l', 'lx'): votes.setdefault((e[2][0][0], e[2][1]), []).append(t)
            if e[0] == 'r': votes.setdefault(('r', e[2]), []).append(t)
        s.vote = votes
        for e in s.exprs():
            for x in walk(e):
                k = x[0]
                a = x[2] if k in ('m', 'a', 'A') else None
                if k == 'm' and a[0] in ('g', 'l'): note(a, x[1], 's')
                elif k == 'm' and a[0] in ('gx', 'lx'):
                    f = scale(a[2])[1]; note(a, x[1], 'x', f // x[1] if f % x[1] == 0 else 0)
                elif k in ('a', 'A') and a[0] in ('g', 'l'): note(a, 0, 'a')
                elif k in ('a', 'A'): note(a, 0, 'ax')
                elif k == 's' and width(x[2]) == 1: vote(x[2], 'sc')
                elif k == 'z' and width(x[2]) == 1: vote(x[2], 'uc')
                elif k == 'b' and x[2] in ('>>u', '/u', '%u'): vote(x[3], 'u')
                elif k == 'b' and x[2] in ('>>', '/', '%'): vote(x[3], 'i')
                elif k == 'p': pass
                if k == 'm' and a[0] == 'p': vote(a[1], 'p')
                if k in ('b', 'op=') and x[1] == 4:
                    if x[2][0] in 'ph' and k == 'b': vote(x[3], 'p')
                    else:
                        for y in x[3:5]: vote(y, 'l')
                if k == 's' and x[1] == 4: vote(x[2], 'i')
                if k == '=' and x[1] == 4 and (x[3][0] in ('c', 's', 'z') or x[3][0] == 'b' and x[3][2][0] not in 'ph'): vote(x[2], 'l')
        for p, sts in s.blocks:
            for c in s.conds(sts):
                if c[0] != 'cmp' or c[1] in ('==', '!='): continue
                for y in c[2:4]:
                    if isinstance(y, tuple):
                        w = width(y); vote(y, {1: 'uc', 2: 'u', 4: 'ul'}[w] if c[1].endswith('u') else {1: 'sc', 2: 'i', 4: 'l'}[w])
        s.slots()

    def pick(s, key, w):
        v = [t for t in s.vote.get(key, []) if SIZE[t] == w]
        if w == 1: return 'sc' if 'sc' in v and 'uc' not in v else 'uc'
        if w == 2: return 'u' if 'u' in v and 'i' not in v else 'i'
        if 'p' in v: return 'p'
        return 'l' if 'l' in v else 'ul' if 'ul' in v else 'p'

    def slots(s):
        """locals and parameters: each distance from BP that is used, with its size; a place whose
        address is taken or that is indexed is an array up to the next one"""
        s.vars = {}                      # disp -> (type, elements or None)
        frame = s.fn.frame
        locs = dict(s.loc)
        for d, q in s.info.get('inits', {}).items(): locs.setdefault(d, []).append(('s', q[1], 0) if q[0] == 'c' else ('init', *q))
        for r in s.fn.body0:                          # a parameter kept in a register
            d = r.memory_displacement; d -= 0x10000 if d >= 0x8000 else 0
            locs.setdefault(d, []).append(('s', 2, 0)); s.regname[WORD[r.op0_register]] = d
        ds = sorted(d for d in locs if d < 0)
        end = {d: (ds[k + 1] if k + 1 < len(ds) else 0) for k, d in enumerate(ds)}
        own = {}; k = 0
        while k < len(ds):
            # the compiler gives a local nothing uses no room: bytes nothing uses lie in an object
            # whose address was taken, with the places used between
            d = ds[k]; m = k
            if any(x[0] in ('a', 'init') for x in locs[d]):
                for q in range(k, len(ds)):
                    e = ds[q]; top = e + max([x[1] for x in locs[e]] + [1])
                    if q > k and any(x[0] in ('a', 'x', 'ax', 'init') for x in locs[e]): break
                    if q > k and end[e] - top > 1: m = q
                if m > k: own[d] = end[ds[m]]
            k = m + 1
        s.owned = {d: n for d, n in own.items()}
        for d in ds:
            if any(a < d < b for a, b in own.items()): continue
            u = locs[d]; room = own.get(d, end[d]) - d
            if d in own: s.vars[d] = ('uc', room); continue
            arr = [x for x in u if x[0] in ('a', 'x', 'ax', 'init')]
            if arr:
                ini = s.info.get('inits', {}).get(d)
                if ini and ini[0] == 'c': ini = None
                if ini and ini[0] % 4 == 0 and ini[0] <= room and all(ini[1] + q in s.ctx.reldata for q in range(2, ini[0], 4)):
                    s.vars[d] = ('p', ini[0] // 4); continue
                # an array of words lies at an even distance, so what is odd is padding above it
                if room > 1 and all(x[0] in ('a', 's') or x[0] == 'x' and x[1] == 2 for x in arr) and any(x[0] == 'x' for x in arr) and d % 2 == 0: s.vars[d] = ('i', room // 2)
                else: s.vars[d] = ('uc', ini[0] if ini and ini[0] <= room else max(room, 1))
                continue
            w = max(x[1] for x in u)
            if w > room: w = max(x for x in (1, 2, 4) if x <= max(room, 1))
            s.vars[d] = (s.pick(('l', d), w), None)
        s.params = []
        ps = sorted(d for d in locs if d >= s.base); p = s.base
        for d in ps:
            if d < p: continue                        # a part of the parameter before it
            while p < d: s.params.append((p, 'i')); p += 2
            w = max([x[1] for x in locs[d] if x[1]] or [2])
            t = s.pick(('l', d), w); s.vars[d] = (t, None); s.params.append((d, t)); p = d + (4 if w == 4 else 2)

    def lname(s, d): return f'a_{d:X}' if d >= 0 else f'v_{-d:X}'

    def slot(s, d):
        """the variable that holds BP+d: (its place, offset in it)"""
        for v, (t, n) in s.vars.items():
            size = n * SIZE[t] if n else SIZE[t]
            if v <= d < v + size: return v, d - v
        raise NoDraft('a local outside the frame')

    def gname(s, off):
        n = f'g_{off:04X}'; s.names[n] = f'DS:{off:04X}'; return n

    def gtype(s, off):
        """(type, inner dimension or None) a global is declared with"""
        u = s.g.get(off, [])
        x = [(w, n) for k, w, n in u if k == 'x' and n]
        if x:
            w, n = max(set(x), key=lambda y: (x.count(y), y)); return s.pick(('g', off), w), n
        if any(k in ('a', 'ax', 'x') for k, w, n in u) : return 'uc', 1
        ws = [w for k, w, n in u]
        return (s.pick(('g', off), max(set(ws), key=lambda y: (ws.count(y), y))), None) if ws else ('uc', 1)

    # ---- expressions: (text, precedence, type)
    def cast(s, t, x, p): return f'({CTYPE[t]}){x if p >= 14 else "(" + x + ")"}'

    def const(s, v, w, signed=False):
        if signed and v >= 1 << (8 * w - 1): return f'-{(1 << 8 * w) - v}'
        x = str(v) if v < 10 else f'0x{v:X}'
        return x + 'L' if w == 4 else x

    def place(s, addr, w, t=None):
        """an lvalue of w bytes at addr: (text, type)"""
        k = addr[0]; t = t or {1: 'uc', 2: 'i', 4: 'p'}[w]
        if k == 'g':
            gt, n = s.gtype(addr[1]); name = s.gname(addr[1])
            if SIZE[gt] == w: return (name if n is None else f'{name}[0]' if n == 1 else f'{name}[0][0]'), gt
            return f'*({CTYPE[t]} *){"&" if n is None else ""}{name}', t
        if k == 'gx':
            ix, f = scale(addr[2]); gt, n = s.gtype(addr[1]); name = s.gname(addr[1])
            if f % w == 0 and SIZE[gt] == w and n == f // w:
                return f'{name}[{s.x(ix)}]' + ('[0]' if n > 1 else ''), gt
            return s.element(f'{"&" if n is None else ""}{name}', w, t, addr[2]), t
        if k == 'l':
            v, o = s.slot(addr[1]); vt, n = s.vars[v]; name = s.lname(v)
            if n and vt != 'uc':
                if w == SIZE[vt] and o % w == 0: return f'{name}[{o // w}]', vt
                name = f'((unsigned char *){name})'
            if n is None and o == 0 and SIZE[vt] == w: return name, vt
            if n and w == 1: return f'{name}[{o}]', 'uc'
            b = name if n else f'(char *)&{name}' if o else f'&{name}'
            return f'*({CTYPE[t]} *)' + (f'({b} + {o})' if o else b), t
        if k == 'lx':
            v, o = s.slot(addr[1]); vt, n = s.vars[v]; b = s.lname(v)
            if n and vt != 'uc':
                ix, f = scale(addr[2])
                if f == w == SIZE[vt] and not o: return f'{b}[{s.x(ix)}]', vt
                b = f'((unsigned char *){b})'
            if n is None: b = f'(unsigned char *)&{b}'
            if o: b = f'({b} + {o})'
            return s.element(b, w, t, addr[2]), t
        if k == 'p':
            ptr, disp, idx = addr[1], addr[2], addr[3]
            b = s.pointer(ptr)
            if disp: b = f'({b} {"+" if disp > 0 else "-"} {self_const(abs(disp))})'
            if idx is not None and idx[0] == 'b' and idx[2] == 'i+':
                # the index was reckoned first and the pointer added to it: p[i + 8], where
                # (p + 8)[i] loads the pointer and adds the index
                off, n = idx[3], idx[4][2]; n -= 0x10000 if n >= 0x8000 else 0; ix, f = scale(off)
                if n % f or f != w: ix, f = off, 1
                if n: j = f'{s.e(ix, 12)} {"+" if n > 0 else "-"} {self_const(abs(n // f))}'
                elif w == f: return f'*({s.e(ix, 12)} + ' + (b if w == 1 else f'({CTYPE[t]} *){b}') + ')', t if w > 1 else 'uc'
                else: j = s.x(ix)
                if f == w == 1: return f'{b}[{j}]', 'uc'
                if f == w: return f'(({CTYPE[t]} *){b})[{j}]', t
                return f'*({CTYPE[t]} *)&{b}[{j}]', t
            if idx is None:
                if w == 1: return f'{b}[0]' if disp or b[0] != '(' else f'*{b}', 'uc'
                return f'*({CTYPE[t]} *){b}', t
            return s.element(b, w, t, idx), t
        if k == 'n':
            b = s.x(addr[1]); d = addr[2]
            return f'*({CTYPE[t]} *)((unsigned char *)({b})' + (f' + {d})' if d else ')'), t
        raise NoDraft('place')

    def element(s, b, w, t, idx):
        """the w-byte element of b (a byte address) at a byte index"""
        ix, f = scale(idx); T = CTYPE[t]
        if f == w == 1: return f'{b}[{s.x(ix)}]' if not b.startswith('&') else f'((unsigned char *){b})[{s.x(ix)}]'
        if f == w: return f'(({T} *){b})[{s.x(ix)}]'
        if f > 1 and f % w == 0: return f'(({T} (*)[{f // w}]){b})[{s.x(ix)}][0]'
        if f > w: return f'*({T} *)((unsigned char (*)[{f}]){b})[{s.x(ix)}]'
        return f'*({T} *)((unsigned char *){b} + {s.e(idx, 12)})'

    def pointer(s, e):
        """a 32-bit expression as an unsigned char *"""
        x, p, t = s.t(e)
        if t != 'p': x = s.cast('p', x, p); p = 14
        return x if p >= 15 else f'({x})'

    def x(s, e): return s.t(e)[0]

    def e(s, e, prec):
        x, p, t = s.t(e)
        return x if p > prec else f'({x})'

    def rt(s, r):
        """a register variable's name and type"""
        if r in s.regname: return s.lname(s.regname[r]), s.pick(('r', r), 2)
        if r[0] == '_': return r, 'u' if r[-1] == 'X' else 'uc'
        return r + '_', s.pick(('r', r), 1 if r[-1] == 'l' and r not in WORD.values() else 2)

    def t(s, e):
        x, p, t = s.t0(e); return x, p, 'i' if t == 'z' else t

    def t0(s, e):
        k, w = e[0], e[1]
        if k == 'c': return s.const(e[2], w), 16, {1: 'uc', 2: 'u' if e[2] >= 0x8000 else 'i', 4: 'l'}[w]
        if k == 'm':
            if e[2][0] in ('g', 'gx', 'l', 'lx'): pt = s.pick((e[2][0][0], e[2][1]), w)
            else: pt = None
            x, t = s.place(e[2], w, pt); return x, 14 if x[0] == '*' else 15, t
        if k == 'r':
            n, t = s.rt(e[2]); return n, 16, t
        if k == 'z':
            x, p, t = s.t(e[2])
            if w == 4: return s.cast('ul', s.cast('u', x, p), 14), 14, 'ul'
            if t == 'uc' and p >= 14: return x, p, 'z'
            return s.cast('uc', x, p), 14, 'z'
        if k == 's':
            x, p, t = s.t0(e[2])
            if w == 4: return s.cast('l', x if t not in 'uz' else s.cast('i', x, p), p if t not in 'uz' else 14), 14, 'l'
            if t == 'sc' and p >= 14: return x, p, 'i'
            return s.cast('sc', x, p), 14, 'i'
        if k == 't':
            x, p, t = s.t(e[2]); return s.cast('uc', x, p), 14, 'uc'
        if k == 'h':
            a = e[2]
            if a[0] == 'm' and a[2][0] in ('g', 'gx', 'l', 'lx', 'p'):
                x, t = s.place(addr_add(a[2], 2 * e[3]), 2, 'i') if a[2][0] != 'l' else s.place(addr_add(a[2], 2 * e[3]), 2, 'i')
                return x, 14 if x[0] == '*' else 15, t
            x, p, t = s.t(a)
            if t == 'p': x = s.cast('l', x, p); p = 14
            if e[3]: return f'(int)({x} >> 16)' if p > 11 else f'(int)(({x}) >> 16)', 14, 'i'
            return s.cast('i', x, p), 14, 'i'
        if k == 'a': return s.cast('u', s.addr(e[2]), 14), 14, 'u'
        if k == 'A': x = s.addr(e[2]); return x, 14 if x[0] == '&' else 16 if x.isidentifier() else 12, 'p'
        if k == 'seg': return '_' + e[2].upper(), 16, 'u'
        if k == 'u':
            if e[2] == 'hi8': return f'(unsigned char)({s.e(e[3], 11)} >> 8)', 14, 'uc'
            if e[2] == 'signof': return f'({s.e(e[3], 10)} < 0 ? -1 : 0)', 16, 'i'
            x, p, t = s.t(e[3]); return e[2] + (x if p >= 14 and x[0] != '-' else f'({x})'), 14, t
        if k == 'b': return s.binary(e)
        if k == '=':
            lt = s.t(e[2]); return f'{lt[0]} = {s.value(e[3], lt[2])}', 2, lt[2]
        if k == 'op=':
            lt = s.t(e[3]); op = e[2].rstrip('u'); r = s.t(e[4])
            if 'bits' in s.rules and w == 1 and e[3][0] == 'm' and e[3][2][0] == 'p' and e[4][0] == 'c' and op in '|&':
                m = e[4][2] if op == '|' else e[4][2] ^ 0xFF
                if m and m & (m - 1) == 0:
                    s.bits = True; return f'((struct BITS *){s.addrof(e[3][2])})->b{m.bit_length() - 1} = {int(op == "|")}', 2, 'uc'
            v = r[0]
            if lt[2] == 'p' and op not in '+-': return f'*(long *)&{lt[0]} {op}= {v}', 2, 'l'
            if e[4][0] == 't' and width(e[4]) == 1: v = s.t(e[4][2])[0]
            if e[4][0] == 'z' and e[1] == 4: v = s.cast('u', *s.t(e[4][2])[:2])
            return f'{lt[0]} {op}= {v}', 2, lt[2]
        if k == '++':
            x, p, t = s.t(e[3]); o = e[2] * 2
            x = x if p >= 15 else f'({x})'
            return (x + o if e[4] else o + x), 14, t
        if k == '?':
            if w == 2 and e[3] == C_(1) and e[4] == C_(0): return s.cond(e[2]), 4, 'i'
            a, b = s.t(e[3]), s.t(e[4])
            x = f'{s.cond(e[2], 4)} ? {s.e(e[3], 3)} : {s.e(e[4], 2)}'
            return x, 3, a[2] if e[3][0] != 'c' else b[2]
        if k == 'call': return s.callt(e)
        if k == 'int': return f'geninterrupt(0x{e[2]:X})', 15, 'v'
        if k == 'copy':
            n = e[2]; q = f'struct S{n}'; s.copies.add(n)
            return f'*({q} *){s.e(e[3], 13)} = *({q} *){s.e(e[4], 13)}', 2, 'v'
        raise NoDraft('expression ' + k)

    copies = None; bits = False

    def addrof(s, a):
        """the address of a byte behind a far pointer"""
        b = s.pointer(a[1]); b = f'{b} + {s.e(a[3], 12)}' if a[3] else b
        return f'({b} + {a[2]})' if a[2] else f'({b})'

    def binary(s, e):
        w, op, a, b = e[1:5]
        if op[0] in 'ph' and len(op) == 2:
            x = s.pointer(a); q = '(unsigned char huge *)' if op[0] == 'h' else ''
            return f'{q}{x} {op[1]} {s.e(b, 12)}', 12, 'p'
        un = op.endswith('u') and op != 'u'; o = op.rstrip('u'); P = PREC[o]
        # adding a constant that is negative as a signed word: a - k
        if o == '+' and b[0] == 'c' and w < 4 and b[2] >= 1 << (8 * w - 1): o = '-'; b = C_(-b[2], w)
        if w == 1 and o in '+-&|^': a, b = [y[2] if y[0] == 't' and y[2][0] == '?' else y for y in (a, b)]
        (xa, pa, ta), (xb, pb, tb) = s.t(a), s.t(b)
        if o in ('>>', '/', '%') and w == 2:
            if un and ta != 'u' and tb != 'u': xa = s.cast('u', xa, pa); pa = 14; ta = 'u'
            if not un and ta == 'u': xa = s.cast('i', xa, pa); pa = 14; ta = 'i'
        if w == 4:
            if ta == 'p': xa = s.cast('l', xa, pa); pa = 14; ta = 'l'
            if tb == 'p': xb = s.cast('l', xb, pb); pb = 14; tb = 'l'
            if un and ta != 'ul': xa = s.cast('ul', xa, pa); pa = 14; ta = 'ul'
            if not un and o in ('>>', '/', '%') and ta == 'ul': xa = s.cast('l', xa, pa); pa = 14; ta = 'l'
        xa = xa if pa >= P else f'({xa})'; xb = xb if pb > P else f'({xb})'
        t = {1: 'uc', 2: 'u' if 'u' in (ta, tb) and o not in ('<<', '>>') or un else 'i', 4: 'ul' if 'ul' in (ta, tb) else 'l'}[w]
        return f'{xa} {o} {xb}', P, t

    def addr(s, a):
        """the address of a, as an unsigned char * where C lets it be one"""
        k = a[0]
        if k == 'g':
            t, n = s.gtype(a[1]); x = s.gname(a[1]); return x if n == 1 and t == 'uc' else f'(unsigned char *){"&" if n is None else ""}{x}'
        if k == 'gx':
            t, n = s.gtype(a[1]); ix, f = scale(a[2]); x = s.gname(a[1])
            if f == SIZE[t] * (n or 0): return f'(unsigned char *){"" if n and n > 1 else "&"}{x}[{s.x(ix)}]'
            if f > 1: return f'((unsigned char (*)[{f}]){"&" if n is None else ""}{x})[{s.x(ix)}]'
            return f'(unsigned char *){"&" if n is None else ""}{x} + {s.e(a[2], 12)}'
        if k == 'l':
            v, o = s.slot(a[1]); t, n = s.vars[v]; x = s.lname(v)
            x = (x if t == 'uc' else f'(unsigned char *){x}') if n else f'(unsigned char *)&{x}'
            return f'{x} + {o}' if o else x
        if k == 'lx':
            v, o = s.slot(a[1]); t, n = s.vars[v]; x = s.lname(v); ix, f = scale(a[2])
            x = (x if t == 'uc' else f'(unsigned char *){x}') if n else f'(unsigned char *)&{x}'
            if f > 1: return f'((unsigned char (*)[{f}])({x}{f" + {o}" if o else ""}))[{s.x(ix)}]'
            return f'{x} + {s.e(a[2], 12)}' + (f' + {o}' if o else '')
        raise NoDraft('address')

    def value(s, e, t):
        """e as the right side of a store into (or an argument of) type t"""
        if e[0] == 't' and SIZE[t] == 1: return s.value(e[2], 'i')
        x, p, u = s.t(e)
        if t == 'p' and u != 'p': return s.cast('p', x, p)
        if t in ('l', 'ul') and u == 'p': return s.cast('l', x, p)
        if SIZE.get(t) == 2 and u == 'p': return s.cast('u', x, p)
        return x if p > 1 else f'({x})'

    def callt(s, e):
        w, tgt, args = e[1:4]
        sig = tuple({1: 'uc', 2: 'i', 4: None}[width(a)] or ('p' if s.t(a)[2] == 'p' else 'l') for a in args)
        rt = {0: 'v', 1: 'uc', 2: 'i', 4: 'p'}[w]
        if tgt[0] == 'fn':
            name = s.ctx.fname(tgt[1]); f = s.funcs.setdefault(name, [rt, sig]); s.names[name] = s.ctx.address(tgt[1])
            if name == s.ctx.fname(s.fn.start): f[1] = tuple(t for _, t in s.params)
            if f[0] == 'v': f[0] = rt
            sig = f[1]
            if len(sig) != len(args):
                if not hasattr(s, 'loose'): s.loose = set()
                s.loose.add(name); sig = tuple({1: 'uc', 2: 'i', 4: 'p'}[width(a)] for a in args)
            head = name; rt = f[0] if f[0] != 'v' else rt
        else:
            x, p, _ = s.t(tgt[1])
            head = f'(*({CTYPE[rt]} (*)({", ".join(CTYPE[t] for t in sig) or "void"}))({x}))'
        return f'{head}({", ".join(s.value(a, t) for a, t in zip(args, sig))})', 15, rt

    # ---- conditions and statements
    def cond(s, c, prec=0):
        k, op, a, b = c
        if k in ('&&', '||'):
            y = ' '.join((s.cond(a, 5), k, s.cond(b, 5)))
            return y if prec < 4 else f'({y})'
        if k == 'truth':
            x, p, t = s.t(a)
            if b and a[0] not in ('=', '?', '++', 'call'):             # the value was widened or loaded, then tested
                y = '!' + (x if p >= 14 else f'({x})'); y = y if op == '==' else '!' + y
                return y
            if b and a[0] == 'z':
                y = '!' + (x if p >= 14 else f'({x})'); return y if op == '==' else '!' + y
            y = f'{x if p > 9 else "(" + x + ")"} {op} 0'
            return y if prec < 9 else f'({y})'
        o = op.rstrip('u'); un = op.endswith('u')
        (xa, pa, ta), (xb, pb, tb) = s.t(a), s.t(b); w = width(a)
        if o not in ('==', '!='):
            if w == 1 and not un:
                if ta != 'sc' and a[0] != 'c': xa = s.cast('sc', xa, pa); pa = 14
                if tb != 'sc' and b[0] != 'c': xb = s.cast('sc', xb, pb); pb = 14
                if b[0] == 'c': xb = s.const(b[2], 1, True)
            elif w == 2 and un and ta != 'u' and tb != 'u': xa = s.cast('u', xa, pa); pa = 14
            elif w == 2 and not un:
                if ta == 'u' and a[0] != 'c': xa = s.cast('i', xa, pa); pa = 14
                if b[0] == 'c': xb = s.const(b[2], 2, True)
                elif tb == 'u': xb = s.cast('i', xb, pb); pb = 14
            elif w == 4 and un and 'p' not in (ta, tb) and 'ul' not in (ta, tb): xa = s.cast('ul', xa, pa); pa = 14
        if w == 4 and (ta == 'p') != (tb == 'p'):
            if ta == 'p': xa = s.cast('l', xa, pa); pa = 14
            else: xb = s.cast('l', xb, pb); pb = 14
        P = PREC[o]
        y = f'{xa if pa > P else "(" + xa + ")"} {o} {xb if pb > P else "(" + xb + ")"}'
        return y if prec < P else f'({y})'

    def lab(s, p):
        return f'L{p:04X}'

    def stmt(s, st, ind, nxt, used, last):
        P = '    ' * ind
        if st.kind == 'x': return [f'{P}{s.x(st.e)};']
        if st.kind == 'return':
            if st.e is None: return [] if last and nxt is None else [f'{P}return;']
            return [f'{P}return {s.value(st.e, s.rettype)};']
        if st.kind == 'goto':
            if last and st.target == nxt: return []
            used.add(st.target); return [f'{P}goto {s.lab(st.target)};']
        if st.kind == 'if':
            g = s.stmt(st.target, 0, None if st.target.kind == 'goto' else 0, used, False)
            return [f'{P}if ({s.cond(st.cond)}) {g[0]}']
        if st.kind == 'ifb':
            out = [f'{P}if ({s.cond(st.cond)}) {{']
            for x in st.target: out += s.stmt(x, ind + 1, 0, used, False)
            return out + [P + '}']
        raise NoDraft('statement')

    def nest(s, shape):
        """rules block and loop, and a switch's extent: which branches are written as braces.
        [(start, end, kind, statement)], positions being (block number, statement number); a span
        that would cross another stays a goto. shape 'r': a branch to the exit stays a return"""
        B = s.blocks; at = {p: n for n, (p, _) in enumerate(B)}; END = (len(B), -2); want = []
        for n, (p, sts) in enumerate(B):
            for k, st in enumerate(sts):
                if st.kind == 'switch':
                    inside = [t for _, t in st.cases if at.get(t, -1) > n]
                    stop = [m for m in range(n + 1, len(B)) if B[m][0] > max(inside, default=p)]
                    want.append((0, (n, k), (stop[0], -2) if stop else END, 'switch', st))
                if st.kind != 'if' or s.back(B, n, k): continue
                t = st.target.target if st.target.kind == 'goto' else None
                if 'block' in s.rules and t is not None and at.get(t, -1) > n: want.append((2, (n, k), (at[t], -2), 'if', st))
                if 'block' in s.rules and shape != 'r' and st.target.kind == 'return' and st.target.e is None and s.rettype == 'v': want.append((2, (n, k), END, 'if', st))
        if 'loop' in s.rules:
            last = {}
            for n, (p, sts) in enumerate(B):
                for k in range(len(sts)):
                    t = s.back(B, n, k)
                    if t is not None and t in at: last[t] = (n, k)
            want += [(1, (at[t], -1), (n, k), 'do', B[n][1][k]) for t, (n, k) in last.items()]
        got = []
        for pr, a, b, kind, st in sorted(want, key=lambda x: (x[0], x[1], tuple(-y for y in x[2]))):
            if not any(a < x < b < y or x < a < y < b or b == y and 'do' in (kind, q) or a == x for x, y, q, _ in got): got.append((a, b, kind, st))
        return got

    def back(s, B, n, k):
        """the earlier block that statement k of block n loops to: `if (c) goto it`, or
        `if (c) goto on; goto it` where the loop was too long for a short jump"""
        p, sts = B[n]; st = sts[k]
        if 'loop' not in s.rules or st.kind != 'if' or st.target.kind != 'goto': return None
        if st.target.target <= p: return st.target.target
        if k == len(sts) - 2 and sts[-1].kind == 'goto' and sts[-1].target <= p: return sts[-1].target
        return None

    def body(s, shape):
        """the statements' lines"""
        fn = s.fn; used = set(); blocks = s.blocks; case = {}; lines = []
        spans = s.nest(shape)
        opened = {a: (kind, st) for a, b, kind, st in spans if kind != 'do'}
        dos = {}; ends = {}
        gone = set()
        for a, b, kind, st in spans:
            if kind == 'do': dos.setdefault(a[0], []).append(b); 
            else: ends[b[0]] = ends.get(b[0], 0) + 1
        doend = {b: a for a, b, kind, st in spans if kind == 'do'}
        fors = {}
        if 'for' in s.rules:
            for a, b, kind, st in spans:
                n, k = b; m = a[0]
                if kind != 'do' or k or n != m + 1 or m == 0 or st.target.target != blocks[m][0]: continue
                (p0, before), (p1, body) = blocks[m - 1], blocks[m]
                z = before[-1] if before else None
                if z is None or z.kind != 'goto' or z.target != blocks[n][0] or [x.kind for x in body] != ['x', 'goto']: continue
                e = body[0].e
                if e[0] != '++' and any(x[0] == '++' and x[4] for x in walk(e)): fors[m] = e; gone.add(id(z)); doend[b] = ('for', e); dos[m].remove(b)
        for n, (p, sts) in enumerate(blocks):
            nxt = blocks[n + 1][0] if n + 1 < len(blocks) else None
            if n in fors:
                lines += [('label', p)]; continue
            L = ['}'] * ends.get(n, 0) + [('do', p)] * len(dos.get(n, ())) + [('label', p)]
            skip = False
            for k, st in enumerate(sts):
                if skip: break
                last = k == len(sts) - 1
                if last and id(st) in gone: continue
                if (n, k) in doend and doend[n, k][0] == 'for':
                    L.append(f'for (; {s.cond(st.cond)}; {s.x(doend[n, k][1])}) ;')
                elif (n, k) in doend:
                    if st.target.target <= p: L.append(f'}} while ({s.cond(st.cond)});')
                    else:
                        L.append(f'}} while ({s.cond(invert(st.cond))});'); skip = True
                        L += s.stmt(st.target, 0, nxt, used, True)
                elif (n, k) in opened and st.kind == 'if':
                    L.append(f'if ({s.cond(invert(st.cond))}) {{')
                elif st.kind == 'switch':
                    later = [q for q, _ in blocks[n + 1:]]
                    L.append(f'switch ({s.x(st.e)}) {{')
                    ts = {}
                    for v, t in st.cases: ts.setdefault(t, []).append(v)
                    inside = [t for t in ts if t in later]
                    for t in ts:
                        lb = [f'case {s.const(v, 2, True)}:' for v in ts[t]]
                        if t in inside and t not in case: case[t] = lb
                        else: L += lb + s.stmt(s.jump(t), 0, 0, used, False)
                    if st.target in later and (st.target in inside or st.target < max(inside, default=0)):
                        case.setdefault(st.target, []).append('default:')
                    else: L += ['default:'] + s.stmt(s.jump(st.target), 0, 0, used, False)
                    if (n, k) not in opened: raise NoDraft('a switch across another block')
                else: L += s.stmt(st, 0, nxt, used, last)
            lines += L
        lines += ['}'] * ends.get(len(blocks), 0)
        out = []; ind = 1
        for y in lines:
            if isinstance(y, tuple):
                if y[0] == 'do': out.append('    ' * ind + 'do {'); ind += 1
                else:
                    if y[1] in used: out.append(f'{s.lab(y[1])}:')
                    out += ['    ' * (ind - 1) + z for z in case.get(y[1], [])]
                continue
            y = y.strip()
            if y[0] == '}':
                ind -= 1
                if out and out[-1].endswith(':'): out.append('    ' * (ind + 1) + ';')
            c = y.startswith(('case ', 'default:'))
            out.append('    ' * (ind - c) + y)
            if y[-1] == '{': ind += 1
        if out and out[-1].endswith(':'): out.append('    ;')
        return out

    def text(s, order=None, shape=''):
        """the whole source file. order: the register variables' order of declaration; shape: see nest"""
        fn = s.fn; s.copies = set(); s.loose = set(); s.names = {}; s.funcs = {}
        s.rettype = {0: 'v', 1: 'uc', 2: 'i', 4: 'p'}[s.info.get('ret', 0)]
        if s.rettype == 'p' and any(st.kind == 'return' and st.e and s.t(st.e)[2] != 'p' for st in s.returns()): s.rettype = 'l'
        out = s.body(shape)
        # declarations
        decl = s.locals()
        head = []
        for n in sorted(s.copies): head.append(f'struct S{n} {{ unsigned char b[{n}]; }};')
        if s.bits: head.append('struct BITS { unsigned char ' + ', '.join(f'b{n}:1' for n in range(8)) + '; };')
        me = s.ctx.fname(fn.start)
        for name, (rt, sig) in sorted(s.funcs.items()):
            if name == me: continue
            sg = '' if name in s.loose else ', '.join(CTYPE[t] for t in sig) or 'void'
            head.append(f'{CTYPE[rt]} {name}({sg});')
        for n, a in sorted(s.names.items()):
            if not a.startswith('DS:') : continue
            t, k = s.gtype(int(a[3:], 16)); T = CTYPE[t]; T += '' if T.endswith('*') else ' '
            head.append(f'extern {T}{n}' + ('' if k is None else '[]' if k == 1 else f'[][{k}]') + ';')
        ps = []
        for d, t in s.params:
            r = 'register ' if d in s.regname.values() else ''
            T = CTYPE[t]; T += '' if T.endswith('*') else ' '
            ps.append(f'{r}{T}{s.lname(d)}')
        regs = [r for r in ('si', 'di', 'dx', 'cx', 'bx') if s.var.get(r) and r not in s.regname]
        if order == 'reverse': regs.reverse()
        rd = []
        for r in regs:
            n = r + 'l' if s.var[r] == 1 else r
            rd.append(f'    register {CTYPE[s.rt(n)[1]]} {s.rt(n)[0]};')
        T = CTYPE[s.rettype]; T += '' if T.endswith('*') else ' '
        inc = ['#include <dos.h>'] if any('geninterrupt(' in y for y in out) else []
        return '\n'.join(inc + head + ['', f'{T}{me}({", ".join(ps) or "void"})', '{'] + decl + rd + ([''] if decl or rd else []) + out + ['}', ''])

    def returns(s):
        def f(sts):
            for st in sts:
                yield st
                if isinstance(st.target, Stmt): yield st.target
                if st.kind == 'ifb': yield from f(st.target)
        for p, sts in s.blocks: yield from f(sts)

    def jump(s, t):
        if t in s.fn.epi: return Stmt(kind='return')
        return Stmt(kind='goto', target=t)

    def locals(s):
        """the declarations, nearest BP first: Turbo C places locals downward in that order, a
        word at an even distance; bytes nothing uses are filled so that the rest stays in place"""
        out = []; at = 0; n = 0
        inits = s.info.get('inits', {})
        for d in sorted((d for d in s.vars if d < 0), reverse=True):
            t, k = s.vars[d]; size = (k or 1) * SIZE[t]
            top = d + size
            gap = at - top
            if gap > 0 and not (gap == 1 and size > 1 and d % 2 == 0):
                out.append(f'    unsigned char pad{n}[{gap}];' if gap > 1 else f'    unsigned char pad{n};'); n += 1
            T = CTYPE[t]; T += '' if T.endswith('*') else ' '
            if d in inits and inits[d][0] == 'c': out.append(f'    {T}{s.lname(d)} = {s.x(inits[d])};')
            elif d in inits: out.append(s.initial(d, k, *inits[d]))
            else: out.append(f'    {T}{s.lname(d)}' + (f'[{k}]' if k else '') + ';')
            at = d
        rest = s.fn.frame + at
        if rest > 1 or rest == 1 and at == 0: out.append(f'    unsigned char pad{n}[{rest}];')
        return out

    def initial(s, d, k, n, src):
        """rule init: the bytes the program copies into the local; relocated words are addresses"""
        b = s.ctx.data[src:src + n]; rel = [o for o in range(0, n - 1) if src + o in s.ctx.reldata]
        if s.vars[d][0] == 'p':
            return f'    unsigned char *{s.lname(d)}[{k}] = {{ {", ".join(s.addr(("g", struct.unpack_from("<H", b, 4 * q)[0])) for q in range(n // 4))} }};'
        if rel: raise NoDraft('an initialiser with addresses')
        return f'    unsigned char {s.lname(d)}[{k}] = {{ {", ".join(s.const(x, 1) for x in b[:k])} }};'


def self_const(v): return str(v) if v < 10 else f'0x{v:X}'


def lift(ctx, start, end, rules=RULES, ret=None):
    """The Draft of the function at start (offsets in the code segment). ret: how many bytes of
    AX (DX:AX) its callers read; None when no caller tells, and its own code is asked"""
    fn = Fn(ctx, start, end)
    tries = [ret] if ret is not None else [0]
    info = {}
    for _ in range(2):                    # the second pass knows which places hold 32 bits
        dw = info.get('dwords', set()); info = {'dwords': dw, 'ret': ret or 0}
        live = {0: set(), 1: {'axl'}, 2: {'axl', 'axh'}, 4: {'axl', 'axh', 'dxl', 'dxh'}}[ret or 0]
        l = Lifter(fn, set(rules), live, info); blocks = l.run()
    r = Render(fn, blocks, info, l.var, rules)
    d = Draft(ctx.fname(start), start, end)
    two = len([x for x in l.var if x not in r.regname]) > 1
    odd = [x for x, (t, n) in r.vars.items() if t == 'uc' and n and n > 1 and n % 2 and x % 2 == 0]
    for size in ('', 'e') if odd else ('',):
        # an array the frame gives an odd number of bytes may be one shorter
        if size: r.vars.update({x: ('uc', r.vars[x][1] - 1) for x in odd})
        for shape in ('', 'r'):
            d.text['a' + shape + size] = r.text(None, shape)
            if two: d.text['b' + shape + size] = r.text('reverse', shape)
    d.names = dict(r.names); d.names[d.name] = ctx.address(start)
    d.fn = fn; d.calls = info.get('calls', [])
    return d

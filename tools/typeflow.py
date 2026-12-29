"""Which constants of a small-, compact- or large-model Turbo C++ 1.01 program are addresses, by what becomes
of them: a value keeps its C type wherever it goes. tools/exeobj.py asks when what is next to a constant
does not tell.

Why it holds. In C a variable, a parameter, a member of a structure and the result of a function have
one type each. So all that is stored in one of them is of that type, and so is what is read from it:
a constant kept in a member that some other function follows as a pointer is an address, and one kept
where a product or a signed comparison takes the value is a number. The compiler converts between
an int and a pointer only where the source has a cast.

How. Every word a function computes, and every place that holds one, is a node; an instruction that
copies or compares a value joins two nodes into one (no order, no direction). What a pointer points to
is an object with a node for each offset something is read from or written to:

    a register      follows the code through its blocks; where two paths meet, their values are joined
                    if the register is still needed there
    [bp+n]          a place of the function's frame; the ones above BP are its parameters, linked with
                    what each call pushes
    [address]       a place of DGROUP
    [reg+n]         the member at n of what reg points to. p + n points to the same object, n further

Two nodes that are linked are of one kind, pointer, code or number, but are not one node: a function
may get pointers to several objects, even of several types (`free(void *)`). Each member it uses is then
linked with the member at that place in every object it gets.

A node is a pointer when something reads or writes through it, when it goes with DS as the two halves
of a far pointer, or when a function of the library whose prototype, or format string, has a pointer
there gets it; code
when it is called; a number when it is multiplied, divided, shifted, negated, masked, extended, part
of a long, read by halves, or in a signed comparison (pointers are compared without sign)."""
import re
from collections import defaultdict
from rulebook import N
from iced_x86 import FlowControl as FC, Mnemonic as M, OpKind, Register as R

WORDS = (R.AX, R.BX, R.CX, R.DX, R.SI, R.DI)
HALF = {R.AL: R.AX, R.AH: R.AX, R.BL: R.BX, R.BH: R.BX, R.CL: R.CX, R.CH: R.CX, R.DL: R.DX, R.DH: R.DX}
SIGNED = (M.JL, M.JLE, M.JG, M.JGE)
UNSIGNED = (M.JB, M.JBE, M.JA, M.JAE)
TOP = 0x8000                                  # an offset in an object is within +-TOP
ROUNDS = 40
DEEP = 7                                      # how far a member's members are followed through calls
MANY = 100000                                 # members made: past it the members are followed less far


class Grown(Exception):
    pass


class Kind:
    """why {'ptr' | 'num' | 'fn': the first place that shows it}, consts [(where, value)]"""
    __slots__ = ('up', 'why', 'consts')

    def __init__(s): s.up = None; s.why = {}; s.consts = []


class Node:
    """a word: up (the union), kind, into: the object a pointer to it has, spots: {(object, offset)}
    it is known to point to, far: how many calls away the code is that names it,
    here: (where, value) of the constant it is a use of, own: the evidence of its own function"""
    __slots__ = ('up', 'kind', 'into', 'spots', 'far', 'here', 'own')

    def __init__(s): s.up = None; s.kind = Kind(); s.into = None; s.spots = set(); s.far = 0; s.here = None; s.own = {}


class Obj:
    __slots__ = ('up', 'at', 'what', 'depth')

    def __init__(s, what='', depth=0): s.up = None; s.at = {}; s.what = what; s.depth = depth


def top(x):
    while x.up is not None:
        if x.up.up is not None: x.up = x.up.up
        x = x.up
    return x


def signed(v): return v - 0x10000 if v >= 0x8000 else v


def flow(P, without=()):
    """the flow of values of a program. Each use of a type has its own copy of what it points to, so that
    one odd use does not spoil the others; of types that contain themselves the copies grow with
    each step that is followed, so where they are too many fewer steps are"""
    for P.deep in range(getattr(P, 'deep', DEEP), 0, -1):
        try: return Flow(P, without, P.deep)
        except Grown: pass
    P.deep = 0; return Flow(P, without, 0)


class Flow:
    def __init__(s, P, without=(), deep=DEEP):
        """P: exeobj.Program with its functions found and its addresses decided once; without: places
        of constants taken for addresses that this is to be asked of"""
        s.P = P; s.dgroup = Obj('DGROUP'); s.frames = {}; s.rets = {}; s.sums = []; s.pairs = []; s.consts = {}; s.calls = []; s.links = []; s.known = set(); s.bases = {}; s.scale = {}; s._scales = {}; s.deep = deep; s.made = 0
        s.data = {r.at: r for r in P.refs if r.space == 'data' and r.at not in without}; s.changed = True
        s.reads = {f.start: s.live(f) for f in P.fns if f.fn}
        s.wanted = s.results()
        for f in P.fns:
            if f.fn and s.wanted.get(f.start): s.reads[f.start] = s.live(f, s.wanted[f.start])
        for f in P.fns:
            if f.fn: s.function(f)
        s.solve(); s.sum = s.summed()

    # ---------------------------------------------------------------- nodes and objects
    def cell(s, o, off):
        o = top(o)
        if off not in o.at:
            o.at[off] = Node(); s.changed = True; s.made += 1
            if s.made > MANY and s.deep: raise Grown
        return top(o.at[off])

    def join(s, a, b):
        todo = [(a, b)]
        while todo:
            a, b = todo.pop()
            if not isinstance(a, Node) or not isinstance(b, Node): continue
            a, b = top(a), top(b)
            if a is b: continue
            s.alike(a, b); s.changed = True; b.up = a; a.spots |= b.spots; b.spots = set(); a.far = min(a.far, b.far)
            for k, v in b.own.items(): a.own.setdefault(k, v)
            if a.into is None: a.into = b.into
            elif b.into is not None: todo += s.merge(a.into, b.into)

    def alike(s, a, b):
        """two nodes are of one kind"""
        a, b = top(top(a).kind), top(top(b).kind)
        if a is b: return
        s.changed = True; b.up = a; a.consts += b.consts; b.consts = []
        for k, v in b.why.items(): a.why.setdefault(k, v)

    def link(s, n, p):
        """n is given for p: a parameter, a result"""
        if isinstance(n, Node) and isinstance(p, Node): s.links.append((n, p)); s.alike(n, p)

    @staticmethod
    def why(n): return top(top(n).kind).why

    @staticmethod
    def merge(p, q):
        """two objects are one: the pairs of nodes to join"""
        p, q = top(p), top(q)
        if p is q: return []
        q.up = p; out = []; p.depth = min(p.depth, q.depth)
        for off, n in q.at.items():
            if off in p.at: out.append((p.at[off], n))
            else: p.at[off] = n
        q.at = {}; return out

    def into(s, n):
        n = top(n)
        if n.into is None: n.into = Obj(); s.changed = True
        return top(n.into)

    def mark(s, n, kind, ip):
        if not isinstance(n, Node): return
        w = s.why(n)
        if kind not in w: w[kind] = ip; s.changed = True
        if kind not in top(n).own: top(n).own[kind] = ip; s.changed = True

    def beside(s, n, ip):
        """DS is written beside n: n is the offset of an address, and in huge of one in the file's own data"""
        s.mark(n, 'ptr', ip); s.mark(n, 'near', ip) if s.P.huge else None

    def points(s, o, off, ip):
        """the node of the address of a known place: a pointer"""
        n = Node(); n.spots.add((o, off)); n.kind.why['ptr'] = n.own['ptr'] = ip; return n

    def moved(s, n, d):
        """the node of n + d"""
        if n is None: return None
        r = Node(); t = top(n)
        if t.into is None and len(t.spots) == 1: o, e = next(iter(t.spots)); r.spots.add((o, e + d))
        else: r.spots.add((s.into(n), d))
        return r

    def solve(s):
        """each member an object has, in the objects it lies in; until nothing changes"""
        for _ in range(2):
            s.settled(); s.arrays() if 'elements' in s.P.rules else None
        s.settled()

    def arrays(s):
        """the elements of an array have one type: where a place reached by an index holds a pointer,
        the words after it that code names are of the array too, up to one that is seen to be a number"""
        found = [(top(s.dgroup), a, S) for a, S in s.scale.items() if S == 2]
        for a, b, r, sub, ip in s.pairs:
            for n, k in ((a, b), (b, a)):
                if not sub and s.is_(k, 'num'): found += [(top(o), d, 2) for o, d in top(n).spots if top(o) in s.stacks()]
        for o, d, S in sorted(set(found), key=lambda x: (x[0].what, x[1])):
            c = o.at.get(d)
            if c is None or not s.is_(c, 'ptr'): continue
            x = d + S
            while x in o.at and x != 0 and (d < 0) == (x < 0) and 'num' not in s.why(o.at[x]):
                if (id(top(c)), id(top(o.at[x]))) not in s.known: s.known.add((id(top(c)), id(top(o.at[x])))); s.link(o.at[x], c)
                x += S

    def stacks(s): return {top(o) for o in s.frames.values()}

    def settled(s):
        for _ in range(ROUNDS):
            s.changed = False; s.arithmetic() if 'sums' in s.P.rules else None; s.indirect()
            for n in s.nodes():
                for o, d in list(top(n).spots): s.members(n, lambda o=o: o, d)
            for n, p in list(s.links):
                if top(p).into is not None and top(top(p).into).at:
                    if top(n).into is None: top(n).into = Obj(depth=1); s.changed = True
                    s.members(p, lambda n=n: top(n).into, 0)
            if not s.changed: break

    def members(s, p, whole, d):
        """each member of what p points to is alike the one d further in the whole object"""
        if top(p).into is None: return
        for off in sorted(top(top(p).into).at):
            q, o = top(top(p).into), top(whole())
            if o is q: return
            if off in q.at and -TOP < off + d < 2 * TOP:
                b = top(q.at[off])
                if off + d not in o.at:
                    if b.far >= s.deep: continue
                    s.cell(o, off + d).far = b.far + 1
                a = s.cell(o, off + d)
                if a is b: continue
                s.alike(a, b)
                if b.into is not None and top(b.into).at and (a.into is not None or o.depth < s.deep) and (a, b) not in s.known:
                    if a.into is None: a.into = Obj(depth=o.depth + 1); s.changed = True
                    s.known.add((a, b)); s.links.append((a, b))

    def is_(s, n, k):
        """is there evidence that n is of kind k, and none that it is of the other?"""
        w = s.shown(n) if isinstance(n, Node) else {}; return k in w and not {'ptr', 'num'} - {k} & set(w)

    def shown(s, n, weak=True):
        """the evidence of what n is. A cast, or a `void *`, can link a pointer with a number: where
        the evidence is contradictory, what its own function shows of it goes first"""
        w = s.why(n); w = top(n).own if 'ptr' in w and 'num' in w and top(n).own else w
        # one taken for an address by a guess (a variable begins there) is an address as long as nothing shows another kind
        return {**w, 'ptr': w['like']} if weak and 'like' in w and not {'ptr', 'num', 'fn'} & set(w) else w

    def arithmetic(s):
        """of a sum that is a pointer one part is the pointer and the other a number; a pointer less a
        number is a pointer, less a pointer a number"""
        for a, b, r, sub, ip in s.pairs:
            if sub:
                if s.is_(r, 'ptr'): s.mark(b, 'num', ip); s.join(a, r)
                if s.is_(r, 'num') and s.is_(b, 'num'): s.mark(a, 'num', ip)
            else:
                if s.is_(r, 'num'): s.mark(a, 'num', ip); s.mark(b, 'num', ip)
                if s.is_(a, 'num'): s.join(b, r)
                elif s.is_(b, 'num'): s.join(a, r)
                if s.is_(a, 'ptr'): s.mark(b, 'num', ip)
                elif s.is_(b, 'ptr'): s.mark(a, 'num', ip)

    def summed(s):
        """the same of the sums with a constant, once all is settled: {where the constant is: (kind, ip)}"""
        out = {}
        for a, r, at, v, sub, ip in s.sums:
            if at is None or at in s.data: continue
            if sub: k = 'ptr' if s.is_(a, 'ptr') and s.is_(r, 'num') else 'num' if s.is_(r, 'ptr') or s.is_(a, 'num') else None
            else: k = 'num' if s.is_(a, 'ptr') else 'ptr' if s.is_(a, 'num') and s.is_(r, 'ptr') else 'num' if s.is_(a, 'num') and s.is_(r, 'num') else None
            if k: out[at] = k, ip
        return out

    def indirect(s):
        """a call through a pointer passes its arguments to each function the pointer can hold"""
        P = s.P
        for n, args in s.calls:
            if n is None: continue
            for at, v in list(top(top(n).kind).consts):
                if not P.far_code and v in P.at and P.at[v].fn:
                    for q, a in enumerate(args):
                        if P.args_of(P.at[v]) + 2 * q in s.used(P.at[v]) and isinstance(a, Node) and (at, v, id(a)) not in s.known: s.known.add((at, v, id(a))); s.link(a, s.cell(s.frame(v), P.args_of(P.at[v]) + 2 * q))

    def nodes(s):
        out = []; seen = set(); todo = [top(s.dgroup)] + [top(o) for o in s.frames.values()]; start = [n for n in [x for c in s.consts.values() for x in c] + list(s.rets.values()) + [x for t in s.sums for x in t[:2]] + [x for t in s.links for x in t] if n is not None]
        def node(n):
            n = top(n)
            if id(n) in seen: return
            seen.add(id(n)); out.append(n)
            if n.into is not None: todo.append(top(n.into))
            for o, _ in sorted(n.spots, key=lambda x: x[1]): todo.append(top(o))
        for n in start: node(n)
        while todo:
            o = todo.pop()
            if id(o) in seen: continue
            seen.add(id(o))
            for k in sorted(o.at): node(o.at[k])
        return out

    # ---------------------------------------------------------------- which registers are still needed
    @staticmethod
    def uses(i):
        """(registers read, registers written) of an instruction, as words"""
        rd, wr = set(), set(); full = lambda r: HALF.get(r, r)
        for r in (i.memory_base, i.memory_index):
            if r != R.NONE: rd.add(r)
        for k in range(i.op_count):
            if i.op_kind(k) != OpKind.REGISTER: continue
            r = i.op_register(k); w = full(r)
            if k == 0 and i.mnemonic in (M.MOV, M.LEA, M.POP, M.LES, M.LDS):
                wr.add(w)                             # half a register: what the rest held is not used again
            else: rd.add(w)
        mn = i.mnemonic
        if mn in (M.XOR, M.SUB) and i.op_count > 1 and i.op0_kind == i.op1_kind == OpKind.REGISTER and i.op0_register == i.op1_register: rd.discard(full(i.op0_register)); wr.add(full(i.op0_register))
        if mn in (M.MUL, M.IMUL) and i.op_count == 1: rd.add(R.AX); wr |= {R.AX, R.DX}
        if mn in (M.DIV, M.IDIV): rd |= {R.AX, R.DX}
        if mn == M.CWD: rd.add(R.AX); wr.add(R.DX)
        if mn == M.CBW: rd.add(R.AX)
        if mn in (M.LOOP, M.JCXZ): rd.add(R.CX)
        return rd & set(WORDS), wr & set(WORDS)

    def live(s, f, result=()):
        """{block: registers needed at its start}; result: the ones its callers read"""
        F = f.fn; gen = {}
        for b, L in F.blk.items():
            need, done = set(), set()
            for k, i in enumerate(L):
                rd, wr = s.uses(i)
                # `mov dx,ds` makes AX the offset of a far pointer, unless AX is still to be set
                if i.mnemonic == M.MOV and i.op1_kind == OpKind.REGISTER and i.op1_register == R.DS and i.op0_kind == OpKind.REGISTER and i.op0_register == R.DX \
                        and not any(R.AX in s.uses(j)[1] or j.flow_control == FC.CALL for j in L[k + 1:]): rd = rd | {R.AX}
                need |= rd - done; done |= wr
                if i.flow_control in (FC.CALL, FC.INDIRECT_CALL): done |= {R.AX, R.BX, R.CX, R.DX}
            if b in F.epi or L[-1].flow_control == FC.RETURN: need |= set(result) - done
            gen[b] = need, done
        live = {b: set(gen[b][0]) for b in F.blk}; go = True
        while go:
            go = False
            for b in F.blk:
                x = gen[b][0] | (set().union(*[live[t] for t in F.succ[b]]) - gen[b][1] if F.succ[b] else set())
                if x != live[b]: live[b] = x; go = True
        return live

    def results(s):
        """the functions whose AX, or DX, a caller reads after the call"""
        out = defaultdict(set); P = s.P
        for f in P.fns:
            if not f.fn: continue
            for b, L in f.fn.blk.items():
                for k, i in enumerate(L):
                    g = P.callee(i)
                    if g is None: continue
                    left = {R.AX, R.DX}
                    for j in L[k + 1:]:
                        rd, wr = s.uses(j); out[g] |= rd & left; left -= wr
                        if j.flow_control in (FC.CALL, FC.INDIRECT_CALL): left = set()
                    for t in f.fn.succ[b]: out[g] |= left & s.reads[f.start][t]
                    if b in f.fn.epi or not f.fn.succ[b]: out[('ret', f.start)].add(g) if left else None
        # `return g();`: read when the caller's own result is
        go = True
        while go:
            go = False
            for f in P.fns:
                for g in out.get(('ret', f.start), ()):
                    if out[f.start] - out[g]: out[g] |= out[f.start]; go = True
        return out

    # ---------------------------------------------------------------- one function
    def frame(s, a):
        if a not in s.frames: s.frames[a] = Obj(f'frame {a:04X}')
        return s.frames[a]

    def ret(s, a, r):
        if (a, r) not in s.rets: s.rets[a, r] = Node()
        return s.rets[a, r]

    def constant(s, at, v):
        """a node of the constant at `at`, a new one for each use: the compiler takes a register that
        holds the number already for another thing of the same value"""
        n = Node(); n.kind.consts.append((at, v)); s.consts.setdefault(at, []).append(n); n.here = at, v
        if at in s.data: k = 'ptr' if s.data[at].sure else 'like'; n.spots.add((s.dgroup, v)); n.kind.why[k] = n.own[k] = at
        return n

    def again(s, n): return s.constant(*n.here) if isinstance(n, Node) and n.here else n

    def function(s, f):
        F = f.fn; P = s.P; frame = s.frame(f.start); entry = {}; con = {i.ip: c for i, c in f.code}
        blk = F.blk; live = s.reads[f.start]; seen = set(); todo = [(F.entry, {}, [])]
        for i in F.body0:
            if i.op0_register in WORDS: entry[i.op0_register] = s.cell(frame, i.memory_displacement if i.memory_displacement < TOP else i.memory_displacement - 0x10000)
        todo = [(F.entry, entry, [])]; into = {}
        while todo:
            b, regs, stack = todo.pop()
            if b in into:                              # another way into the block: the same values
                r0, s0 = into[b]
                for r in WORDS:
                    if r in live[b] and r in r0 and r in regs: s.join(r0[r], regs[r])
                if len(s0) == len(stack):
                    for x, y in zip(s0, stack): s.join(x, y)
                continue
            into[b] = {r: Node() if regs.get(r) is None else regs[r] for r in sorted(live[b])}, [Node() if n is None else n for n in stack]
            regs = dict(into[b][0]); stack = list(into[b][1])
            for k, i in enumerate(blk[b]): s.step(f, frame, regs, stack, i, con.get(i.ip), blk[b], k)
            if b in F.epi or blk[b][-1].flow_control == FC.RETURN:
                for r in (R.AX, R.DX):
                    if r in s.wanted.get(f.start, ()): s.join(s.ret(f.start, r), regs.get(r))
                if regs.get(R.AX) is not None and regs.get(R.DX) == 'ds': s.beside(regs[R.AX], blk[b][-1].ip)
            for t in F.succ[b]: todo.append((t, dict(regs), stack))

    def place(s, f, frame, regs, i, c):
        """the node of the word a memory operand names, and of its base: (None, None) when unknown"""
        b, x = i.memory_base, i.memory_index; seg = i.memory_segment; d = signed(s.P.written(f, i))
        if seg == R.CS: return None, None
        if b == R.BP or x == R.BP: return (s.cell(frame, d), None) if x == R.NONE else (None, None)
        if b == R.NONE and x == R.NONE: return (s.cell(s.dgroup, i.memory_displacement), None) if s.P.in_ds(i) else (None, None)
        at = i.ip + c.displacement_offset if c is not None and c.has_displacement and c.displacement_size == 2 else None
        if at in s.data:                              # an array and an index
            if x == R.NONE and isinstance(regs.get(b), Node): s.bases[at] = regs[b]
            if x == R.NONE: s.scale[i.memory_displacement] = max(s.scale.get(i.memory_displacement, 0), s.scales(f).get(i.ip, 1))
            return s.cell(s.dgroup, i.memory_displacement), None
        if x != R.NONE: return None, None
        n = regs.get(b)
        if n is None or n == 'ds': return None, None
        wide = at is not None and (s.P.mine(i.memory_displacement) and seg == R.DS)  # it could still be the array
        return (None, None) if wide and s.P.msize(i) == 1 else (s.cell(s.into(n), d), n)

    def step(s, f, frame, regs, stack, i, c, L, k):
        P = s.P; mn = i.mnemonic; fc = i.flow_control; ip = i.ip
        kind = lambda q: i.op_kind(q) if q < i.op_count else None
        reg = lambda q: i.op_register(q) if kind(q) == OpKind.REGISTER else None
        for q in range(1 if mn == M.MOV else 0, i.op_count):                # a constant in a register: this use of it
            if reg(q) in WORDS and reg(q) in regs: regs[reg(q)] = s.again(regs[reg(q)])
        mem = lambda: s.place(f, frame, regs, i, c)
        val = lambda r: regs.get(r) if regs.get(r) != 'ds' else None
        def imm():
            if c is None or not c.has_immediate or c.immediate_size != 2 or i.op_kind(i.op_count - 1) != OpKind.IMMEDIATE16: return None
            at = ip + c.immediate_offset
            return None if at in P.rel else s.constant(at, P.within(f, i.immediate(i.op_count - 1) & 0xFFFF, i.ip))
        def after(q=1): return L[k + q] if k + q < len(L) else None
        for q in range(0 if mn in (M.CMP, M.TEST) else 1, i.op_count):      # half of it by itself: no pointer
            if reg(q) in HALF and not (mn == M.XOR and reg(0) == reg(1)): s.mark(val(HALF[reg(q)]), 'num', ip)
        if any(kind(q) == OpKind.MEMORY for q in range(i.op_count)) and mn != M.LEA:
            cell, base = mem(); s.mark(base, 'ptr', ip)
            if P.in_ds(i): s.mark(base, 'near', ip)
        else: cell = None
        # ---- calls
        if fc in (FC.CALL, FC.INDIRECT_CALL):
            if fc == FC.INDIRECT_CALL and cell is not None and i.memory_index == R.NONE and i.memory_base in (R.NONE, R.BX) and i.memory_segment == R.DS and P.user_data(i.memory_displacement) and 'calltable' in P.rules: s.table(f, i, cell)
            n = P.dropped(f, next(q for q, (x, _) in enumerate(f.code) if x.ip == ip)) or 0; t = None
            if fc == FC.INDIRECT_CALL: s.mark(cell if kind(0) == OpKind.MEMORY else val(reg(0)), 'fn', ip)
            else: t = P.callee(i)
            args = stack[::-1][:n // 2] if n else stack[::-1]
            name = P.lib.get(t) if t is not None else None
            if t in P.at and P.at[t].fn:
                g = P.at[t]; callee = s.frame(t); mine = s.used(g); lo = P.args_of(g)
                for q, a in enumerate(args):
                    if lo + 2 * q in mine and a is not None and a != 'ds': s.link(a, s.cell(callee, lo + 2 * q))
                if g.pascal: del stack[max(0, len(stack) - g.pascal // 2):]
            elif name: s.library(f, name, args, ip)
            if fc == FC.INDIRECT_CALL: s.calls.append((cell if kind(0) == OpKind.MEMORY else val(reg(0)), args))
            for r in (R.AX, R.BX, R.CX, R.DX): regs.pop(r, None)
            if name and s.P.result(name) == 'ptr': regs[R.AX] = Node(); s.mark(regs[R.AX], 'ptr', ip)
            if t in P.at:
                for r in (R.AX, R.DX): regs[r] = Node(); s.link(regs[r], s.ret(t, r))
            return
        if mn == M.PUSH and reg(0) == R.CS and after() is not None and after().flow_control == FC.CALL: return      # of `push cs; call near`
        if mn == M.PUSH:
            stack.append('ds' if reg(0) == R.DS else regs.get(reg(0)) if reg(0) in WORDS else cell if kind(0) == OpKind.MEMORY else imm())
            if len(stack) > 1 and stack[-2] == 'ds' and stack[-1] not in (None, 'ds'): s.beside(stack[-1], ip)
            return
        if mn == M.POP:
            v = stack.pop() if stack else None
            if reg(0) in WORDS: regs[reg(0)] = v
            return
        if reg(0) == R.SP and mn in (M.ADD, M.INC):
            n = i.immediate(1) // 2 if mn == M.ADD else 0.5; p = L[k - 1] if k else None
            if mn == M.INC: n = int(p is not None and p.mnemonic == M.INC and p.op0_register == R.SP)      # two of them drop a word
            if n: del stack[max(0, len(stack) - n):]
            return
        if mn == M.LEA:
            b = i.memory_base; d = signed(i.memory_displacement)
            if reg(0) not in WORDS: return
            if i.memory_index != R.NONE: regs[reg(0)] = None
            elif b == R.BP: regs[reg(0)] = s.points(frame, d, ip)
            elif b != R.NONE and val(b) is not None: regs[reg(0)] = s.moved(val(b), d)
            else: regs[reg(0)] = None
            return
        if mn in (M.LES, M.LDS):
            if reg(0) in WORDS: regs[reg(0)] = cell; s.mark(cell, 'ptr', ip)
            return
        wordop = kind(0) == OpKind.REGISTER and reg(0) in WORDS or kind(0) == OpKind.MEMORY and P.msize(i) == 2
        if mn == M.MOV:
            if not wordop:
                if reg(0) in HALF: regs[HALF[reg(0)]] = None
                if reg(0) == R.ES or reg(0) == R.SS: pass
                return
            src = regs.get(reg(1)) if reg(1) in WORDS else 'ds' if reg(1) == R.DS else cell if kind(1) == OpKind.MEMORY else imm()
            if reg(0) in WORDS:
                regs[reg(0)] = src
                # ax and dx: the two halves of a far pointer
                if src == 'ds' and reg(0) == R.DX and val(R.AX) is not None: s.beside(val(R.AX), ip)
                if reg(0) == R.AX and regs.get(R.DX) == 'ds' and src not in (None, 'ds'): s.beside(src, ip)
                return
            if src == 'ds':                             # stored beside its offset
                j = s.other(L, k, i, -2)
                c = j is not None and j.mnemonic == M.MOV and s.coffs(f, j)
                if c: s.beside(s.place(f, frame, regs, j, c)[0], ip)
            elif src is not None: s.join(cell, src)
            return
        if not wordop:
            if reg(0) in HALF and mn not in (M.CMP, M.TEST): regs[HALF[reg(0)]] = None
            return
        a = cell if kind(0) == OpKind.MEMORY else val(reg(0)); dst = reg(0)
        def put(n):
            if dst in WORDS: regs[dst] = n
            elif cell is not None and n is not None: s.join(cell, n)
        b = None if i.op_count < 2 else val(reg(1)) if reg(1) in WORDS else cell if kind(1) == OpKind.MEMORY else imm()
        nxt = after()
        if mn in (M.MUL, M.IMUL, M.DIV, M.IDIV):
            for n in (a, b, val(R.AX)): s.mark(n, 'num', ip)
            regs[R.AX] = regs[R.DX] = None
            if i.op_count > 1 and dst in WORDS: regs[dst] = s.number(ip)
            else: regs[R.AX], regs[R.DX] = s.number(ip), s.number(ip)
        elif mn == M.CWD: s.mark(val(R.AX), 'num', ip); regs[R.DX] = None
        elif mn == M.CBW: regs[R.AX] = s.number(ip)
        elif mn in (M.SHL, M.SHR, M.SAR, M.NEG, M.NOT, M.ADC, M.SBB, M.RCL, M.RCR, M.ROL, M.ROR):
            s.mark(a, 'num', ip); s.mark(b, 'num', ip); put(s.number(ip)) if dst in WORDS else None
        elif mn in (M.AND, M.OR, M.XOR, M.TEST):
            if reg(0) is not None and reg(0) == reg(1):
                if mn == M.XOR: regs[dst] = None
                return
            if mn == M.OR and (kind(1) == OpKind.REGISTER or nxt is not None and nxt.mnemonic in (M.JE, M.JNE)):      # are both halves of it zero?
                if dst in WORDS: regs[dst] = None
                return
            s.mark(a, 'num', ip); s.mark(b, 'num', ip); put(s.number(ip)) if dst in WORDS and mn != M.TEST else None
        elif mn in (M.ADD, M.SUB):
            if nxt is not None and nxt.mnemonic in (M.ADC, M.SBB):            # the low half of a long
                # pointers into far data are subtracted as longs too, with 0 for the high halves
                if P.far_data and mn == M.SUB and b is not None and c is not None and c.has_immediate and any(j.mnemonic == M.XOR and j.op0_register == j.op1_register == nxt.op0_register for j in L[max(0, k - 3):k] if j.op0_kind == j.op1_kind == OpKind.REGISTER):
                    s.sums.append((a, s.number(ip), ip + c.immediate_offset, i.immediate(1) & 0xFFFF, True, ip)); regs[dst] = s.number(ip); return
                s.mark(a, 'num', ip); s.mark(b, 'num', ip); put(s.number(ip)) if dst in WORDS else None; return
            if i.op_count > 1 and kind(1) not in (OpKind.REGISTER, OpKind.MEMORY):
                v = i.immediate(1) & 0xFFFF; r = None
                if c is not None and c.has_immediate and c.immediate_size == 2 and ip + c.immediate_offset in s.data:       # an array and an index
                    r = s.points(s.dgroup, P.within(f, v, ip), ip); regs[dst] = r if dst in WORDS else None; return
                if dst in WORDS:
                    r = s.moved(a, signed(v if mn == M.ADD else -v & 0xFFFF)); regs[dst] = r
                elif a is not None: r = a                                     # p += n: the same type
                if b is not None: s.sums.append((a, r, ip + c.immediate_offset, v, mn == M.SUB, ip))
                elif a is not None: s.alike(a, r)                          # a byte: no address
            else:
                r = Node()
                # a sum with a number is of the other's type; two pointers' difference is a number
                s.sums.append((a, r, None, None, mn == M.SUB, ip)); s.pairs.append((a, b, r, mn == M.SUB, ip)) if a is not None and b is not None else None
                if dst in WORDS: regs[dst] = r
        elif mn in (M.INC, M.DEC):
            if dst in WORDS and a is not None: regs[dst] = s.moved(a, 1 if mn == M.INC else -1); s.alike(a, regs[dst])
        elif mn == M.CMP:
            j = s.jump(L, k)
            if b is not None and not (kind(1) not in (OpKind.REGISTER, OpKind.MEMORY) and i.immediate(1) == 0) and 'compared' in P.rules: s.join(a, b)
            if j is not None and j.mnemonic in SIGNED and 'signedcmp' in P.rules: s.mark(a, 'num', ip); s.mark(b, 'num', ip)
        elif dst in WORDS: regs[dst] = None

    def number(s, ip):
        n = Node(); n.kind.why['num'] = n.own['num'] = ip; return n

    @staticmethod
    def jump(L, k):
        """the conditional jump after a comparison"""
        j = L[k + 1] if k + 1 < len(L) else None
        return j if j is not None and j.flow_control == FC.CONDITIONAL_BRANCH else None

    def table(s, f, i, cell):
        """a call through an array in the initialised data: the functions the array has"""
        P = s.P; a = i.memory_displacement; S = 0 if i.memory_base == R.NONE else s.scales(f).get(i.ip, 1)
        while P.user_data(a) and not P.far_code and P.word(a) in P.at:
            top(cell).kind = top(top(cell).kind); top(top(cell).kind).consts.append((P.dg + a, P.word(a)))
            if S < 2: break
            a += S

    def scales(s, f):
        if f.start not in s._scales: s._scales[f.start] = s.P.scales(f)
        return s._scales[f.start]

    def coffs(s, f, j):
        """where j has its operands; None where the function read in order does not have it (data among other languages' code)"""
        return next((c for i, c in f.code if i.ip == j.ip), None)

    def other(s, L, k, i, d):
        """the store next to instruction k that writes the word d bytes from its own"""
        for q in (k - 1, k + 1, k - 2, k + 2):
            j = L[q] if 0 <= q < len(L) else None
            if j is not None and j.op_count and j.op0_kind == OpKind.MEMORY and (j.memory_base, j.memory_index, j.memory_segment) == (i.memory_base, i.memory_index, i.memory_segment) \
                    and (j.memory_displacement - i.memory_displacement - d) & 0xFFFF == 0: return j
        return None

    def used(s, g):
        """the offsets from BP a function's own code names above its frame. One it only takes the address
        of is no parameter: with va_start it is whatever comes after the last"""
        if not hasattr(s, '_used'): s._used = {}
        if g.start not in s._used:
            lo = s.P.args_of(g); s._used[g.start] = {i.memory_displacement for i, _ in g.code if i.mnemonic != M.LEA and i.memory_base == R.BP and lo <= i.memory_displacement < TOP}
        return s._used[g.start]

    def library(s, f, name, args, ip):
        """what the prototype in the toolchain's header says of each argument"""
        q = 0; last = None
        for a in s.P.prototype(name):
            if a is None and isinstance(last, Node) and 'formats' in s.P.rules: s.format(name, last, args[q:], ip)
            if a is None or q >= len(args): return
            if args[q] != 'ds': s.mark(args[q], 'num' if a == 'long' else a, ip); last = args[q]
            q += s.P.width(a) // 2

    def format(s, name, fmt, args, ip):
        """what the format string of a printf or scanf says of the arguments after it"""
        P = s.P; v = next((v for at, v in top(top(fmt).kind).consts if fmt.here == (at, v)), None)
        if v is None or not re.search(r'(printf|scanf)$', name) or not P.text(v): return
        t = P.ds[v:v + P.text(v) - 1].decode('latin1'); q = 0; far = P.far_data
        for star, width, size, c in re.findall(r'%[-+ #0]*(\*?)([\d.]*\*?)([hlLNF]*)([a-zA-Z%\[])', t):
            if c == '%': continue
            if name.endswith('scanf'):
                if star: continue
                kinds = ['ptr']
            else: kinds = ['num'] * ((star == '*') + width.count('*')) + ['ptr' if c in 'sn' else None if c == 'p' else 'real' if c in 'eEfgG' else 'long' if 'l' in size else 'num']
            for k in kinds:
                if q >= len(args) or k is None: return
                if args[q] != 'ds' and k != 'real': s.mark(args[q], 'num' if k == 'long' else k, ip)
                q += 4 if k == 'real' else 2 if k == 'long' or k == 'ptr' and (far or 'F' in size) and 'N' not in size else 1

    # ---------------------------------------------------------------- the answers
    def what(s, at):
        """'ptr', 'fn', 'num' or None for the constant at `at`, and where that is seen"""
        if at not in s.consts: return None, None
        if at in s.sum: return s.sum[at]
        for weak in (False, True):
            w = {k: ip for n in reversed(s.consts[at]) for k, ip in s.shown(n, weak).items()}; k = [x for x in ('ptr', 'fn', 'num') if x in w]
            if k: break
        return (k[0], w[k[0]]) if len(k) == 1 else (None, None)

    def near(s, at): return any('near' in s.why(n) for n in [*s.consts.get(at, ()), *(r for _, r, x, _, _, _ in s.sums if x == at and r is not None)])

    def mixed(s, at): return at not in s.sum and any({'ptr', 'num'} <= set(s.why(n)) for n in s.consts[at])

    def words(s):
        """{offset in DGROUP: ('ptr' | 'fn', where)} of the words of initialised data that are followed
        or called. The elements of an array have one type: so also the ones after a word that is
        reached by an index, each a scaled index further, up to one that is no such address or to the
        next variable"""
        P = s.P; out = {}; starts = sorted({r.val for r in P.refs if r.space == 'data' and r.form == 'direct'})
        def good(o, k):
            v = P.near_word(o); return k == 'fn' and not P.far_code and (v in P.at or v in P.lib) or k == 'ptr' and P.c0_data <= v < P.bss_end and not (P.huge and P.word(o) == 0)       # (in huge offset 0 lies in the file's data: a null pointer)
        for off, n in sorted(top(s.dgroup).at.items()):
            k = [x for x in ('ptr', 'fn') if s.is_(n, x)]
            if len(k) != 1 or P.far_data and k[0] == 'ptr' and 'near' not in s.why(n) or not P.user_data(off) or not P.user_data(off + 1) or not good(off, k[0]): continue
            why = k[0], s.shown(n)[k[0]]; out.setdefault(off, why); S = s.scale.get(off, 0); o = off + S
            end = next((x for x in starts if x >= off + S), P.lib_data) if S > 1 else off
            while o + 1 < end and (good(o, k[0]) or P.word(o) == 0):
                if P.word(o): out.setdefault(o, why)
                o += S
        return out


MIXED = 'used as a pointer, and also as a number'


def unsettled(P):
    """{function: [(where, value, taken for, why)]}: the constants of the code that could be an address
    or a number and of which nothing shows which, or contradictory things. A number is certain, though nothing shows its use, when

    - the same value is seen used as a number elsewhere: one constant of the program, written twice;
    - it falls inside a text, where nothing begins;
    - data is far, nothing in the program has a near pointer, and it is no operand of a comparison or
      a subtraction (they take the offsets alone): elsewhere an offset goes with DS"""
    out = defaultdict(list); known = {d['val'] for d in P.doubts if d.get('num')}
    near = not P.far_data or not hasattr(P, 'flow') or any('near' in P.flow.why(n) for n in P.flow.nodes())
    for d in P.doubts:
        v, f = d['val'], d['fn']
        if d['kind'] != 'address or number' or f is None or d['taken'] != 'number' or d.get('num') or not d['why'].startswith(('nothing', 'used as', 'the sum')): continue
        if P.far_code or v not in P.at:
            i = next(i for i, c in P.at[f].code if i.ip <= d['at'] < i.ip + i.len)
            if 'certain' in P.rules and v in known or 'certain' in P.rules and P.user_data(v) and P.inside_text(v): continue
            if not near and i.mnemonic not in (M.CMP, M.SUB): continue
        out[f].append((d['at'], v, 'number', d['why']))
    for r in P.refs:
        if r.space == 'data' and r.why == MIXED: out[r.fn].append((r.at, r.val, 'address', r.why))
    return {f: sorted(L) for f, L in out.items()}


def settle(P):
    """asks the flow of the constants exeobj.py took for addresses by what follows them, and of those
    it left as numbers; an address found shows more"""
    asked = {r.at: r for r in P.refs if r.space == 'data' and r.form == 'imm' and r.why == 'used as a pointer'}
    if asked:
        F = flow(P, asked)
        for at, r in asked.items():
            k, ip = F.what(at)
            if k is None and P.user_data(r.val) and P.inside_text(r.val): k, ip = 'num', at
            if k is None: r.sure = False; r.why = MIXED
            if k == 'num': P.refs.remove(r); P.doubts.append(dict(at=at, fn=r.fn, val=r.val, kind='address or number', taken='number', why=f'the same value is used as a number at {ip:04X}', num=True))
    # an index into an array that is a pointer elsewhere: the number is a member's offset
    F = flow(P)
    for at in sorted(F.bases):
        r = F.data[at]
        if F.is_(F.bases[at], 'ptr'): P.refs.remove(r); P.doubts.append(dict(at=at, fn=r.fn, val=r.val, kind='address or number', taken='number', why='a member of what a pointer points to'))
    for _ in range(N['settles']):
        F = P.flow = flow(P); more = 0
        # a guess that something shows to be a number is taken back before anything is concluded from it
        at = {d['at']: d for d in P.doubts}; bad = [(r, F.what(r.at)) for r in P.refs if r.space == 'data' and r.form == 'imm' and not r.sure and r.why != MIXED and r.at in at]
        bad = [(r, ip) for r, (k, ip) in bad if k == 'num']
        for r, ip in bad: P.refs.remove(r); at[r.at].update(taken='number', why=f'the same value is used as a number at {ip:04X}', num=True)
        if bad: continue
        for d in P.doubts:
            if d['kind'] != 'address or number' or d['fn'] is None or d['taken'] != 'number': continue
            k, ip = F.what(d['at'])
            if k is None: continue
            # (in huge a far address has its segment beside it, and is found by that; 0 is a null pointer; and any small number is an offset
            # of something, so one that is used as a number too stays one, but where it is compared with an address)
            if P.huge and not (k == 'ptr' and (d['why'].startswith('compared') or F.near(d['at']) and not F.mixed(d['at'])) and d['val'] != P.within(P.at[d['fn']], 0)): continue
            v = d['val']; space = 'code' if k == 'fn' and not P.far_code and (v in P.at or v in P.lib) else 'data' if k == 'ptr' and P.c0_data <= v <= P.bss_end else None
            if space and F.mixed(d['at']): P.as_address(d, space, False, MIXED); more += 1
            elif space:
                P.as_address(d, space, True, f'the same value is {"called" if k == "fn" else "used as a pointer"} at {ip:04X}'); more += 1
            elif k == 'num': d['why'], d['num'] = f'the same value is used as a number at {ip:04X}', True
        if not more: break

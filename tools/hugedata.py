"""The huge model (-mh) for tools/exeobj.py: what is different when each C file has a data segment of its own. A mixin
of exeobj.Program; with the other models its functions give what they always did. The code is as in large (farcode.py).

What the compiler does (tcc101's port: driver/segnames.c:233-241, codegen/frame.c:203 and :308, parser/extdecl.c:677):

- a file's data is one segment, FILE_DATA, of class DATA and in no group: its initialised variables, then the ones
  that would be its _BSS, as zeros, then its strings and constants. There is no _BSS
- every function loads DS with it at its entry, behind the registers it saves (`push ds; mov ax,FILE_DATA; mov ds,ax`),
  also one that uses no data, and takes it back at its exit
- what another file or the library defines is reached by its own segment and offset: `mov ax,seg X; mov es,ax; es:[X]`, and
  as the two halves of a far address; a pointer in the data has both. The library's variables are in DGROUP, as in large

TLINK lays the files' segments one behind the other, each at an even address, in the order of the files: behind DGROUP, whose
segments C0H.OBJ names first, and before the stack. So the EXE says more than a large one does: the paragraph a function
loads is its file's, and the file's data begins in the sixteen bytes from there.

The analysis has one space of data for all models, an offset from DGROUP's paragraph. Here it goes on past DGROUP: an address in
a file's segment is (paragraph - DGROUP) * 16 + offset, which can be more than 64K. `virtual` makes one of a word in the code."""
import re, struct
from collections import Counter, defaultdict
import filedata
from objwrite import Short
from iced_x86 import FlowControl as FC, Mnemonic as M, OpKind, Register as R

ENTRY = re.compile(rb'\x1e\xb8(..)\x8e\xd8', re.S)               # push ds; mov ax,FILE_DATA; mov ds,ax


class Bare:
    """a file of an EXE with overlays that has no function: what exeobj.module_object takes for a module. data: from, to, or None if it has no such segment"""
    def __init__(s, name, data, para): s.name = name; s.data = data; s.para = para; s.row = data; s.start = s.end = -1; s.fns = []; s.bss = (0, 0); s.apart = []


class HugeData:
    huge = False; bare = {}; near_of = {}; other_ds = {}

    def data_segments(s):
        """s.dpara {the paragraph of a file's code: that of its data}, from the entries of its functions; s.data_paras: those, the other files' and DGROUP's.
        (a function that loads DGROUP is no C file's: DGROUP has C0's _DATA, and no file's. The overlay manager's do)"""
        s.dpara = {}; s.apart_at = {}; s.order = None; s.order_open = []; s.based = set(); votes = defaultdict(dict); s.data_paras = {s.r.dgroup}
        if not s.huge: return
        lo = s.segments[1][0] if len(s.segments) > 1 else s.text_end
        for m in ENTRY.finditer(s.image, lo, s.text_end):
            v = s.rel.get(m.start(1))
            if v is not None and v > s.r.dgroup: d = votes[s.para(m.start())]; d[v] = d.get(v, 0) + 1
        for p, d in votes.items(): s.dpara[p] = max(d, key=d.get)
        # a file with no function has a segment that nothing loads into DS, and what others reach there has its paragraph: from DGROUP to the
        # stack the linker lays only segments of class DATA
        ss = struct.unpack_from('<H', s.cfg.exe, 0x0E)[0]; s.data_paras = {*s.dpara.values(), s.r.dgroup} | {v for v in s.rel.values() if s.r.dgroup < v < ss}

    def dgroup_end(s):
        """where the first file's data segment begins, or the stack when no file has one: DGROUP ends in the sixteen bytes from there"""
        return (min(s.data_paras - {s.r.dgroup}, default=struct.unpack_from('<H', s.cfg.exe, 0x0E)[0]) - s.r.dgroup) * 16

    def files_data(s):
        """the files' data in the one space: from the end of the library's part of DGROUP to the stack, or to the library's own files behind
        them (MATHH.LIB's modules are huge too: FPERR_DATA). All of it is initialised, but for the zeros a last file can end in, which the
        image does not have: s.held_data is where the image ends"""
        s.cut_data = None
        if not s.huge: return
        ss = struct.unpack_from('<H', s.cfg.exe, 0x0E)[0] * 16 - s.dg; first = s.dgroup_end(); theirs = [ss]; more = 0
        alone = lambda o: {k for k, g in enumerate(o['segs']) if g and g[1] == 'DATA' and g[0].endswith('_DATA') and g[0] != '_DATA'}
        for a, (_, _, segs, o) in s.libmods.items():
            K = alone(o); code = next((k for k, g in enumerate(o['segs']) if g and g[1] == 'CODE' and g[2]), None); more += sum(g[2] + (g[2] & 1) for g in o['segs'] if g and g[0] in ('_CVTSEG', '_SCNSEG'))
            for f in o['fixups']:
                k = f['target'][1]; name = o['segs'][k][0] if f['target'][0] == 0 and k in K else None
                if f['seg'] == code and f['loc'] == 2 and name in segs and segs[name][1] and a + f['off'] in s.rel: theirs.append((s.rel[a + f['off']] - s.r.dgroup) * 16 + segs[name][0])
        # DGROUP ends in the paragraph where the first file's data begins, or at its beginning; the start-up names _CVTSEG and _SCNSEG behind _DATA
        ends = [b + n for _, _, segs, o in s.libmods.values() for g, (b, n) in segs.items() if n and any(x and x[0] == g and x[1] == 'DATA' and k not in alone(o) for k, x in enumerate(o['segs']))]
        ends = [e + (e & 1) + more for e in [*ends, *(b for _, b in s.ranges)]]
        lo = max([e for e in ends if first <= e < first + 16], default=first); hi = min(x for x in theirs if x > first or x == ss)
        # with overlays the linker's table of segments has a row for each file's
        s.file_rows = s.data_rows(hi) if getattr(s, 'flat', None) and 'filerows' in s.rules else []
        if s.file_rows: lo, hi = s.file_rows[0][1], max(r[2] for r in s.file_rows)
        # and the image goes on behind the stack, and the linker's table of segments has the end of the last file's data
        elif getattr(s, 'flat', None) and hi == ss: hi = min(hi, max((e - s.dg for a, e in s.flat['ends'].items() if a in s.data_paras and e - s.dg > lo), default=hi))
        s.stack_at = ss; s.held_data = max(lo, min(hi, len(s.image) - s.dg))
        # (an unpacker fills the image up with zeros: the last that is seen to be the program's is the one that ends a text)
        if s.held_data > s.table.length - s.dg + 1: s.cut_data = s.held_data = max(lo, s.table.length - s.dg + 1)
        s.c0_data, s.lib_data, s.data_end = lo, hi, hi; s.bss_start = s.lib_bss = s.bss_end = hi; s.common = (hi, hi)

    def data_rows(s, end):
        """[(paragraph, from, to, which row of the table)] of the data segments of the files, from the table that TLINK writes for the overlay manager:
        a row for every segment of the link, in its order, also one with no byte. Behind DGROUP's come the start-up's other segments of its class,
        then the files', then those of the library's own files (from `end` on), then the stack's"""
        T = s.flat['table']; stack = s.flat['stack']; k = next((k for k, r in enumerate(T) if r[0] == s.r.dgroup and r[3] == 0), None); out = []
        if k is None: return []
        for n in range(k + sum(1 for g in s.libmods[0][3]['segs'] if g and g[1] == 'DATA'), len(T)):
            p, a, e, flags = T[n]; a, e = a - s.dg, e - s.dg
            if p == stack: return out
            if flags or p < s.r.dgroup: return []
            if a < end or a == e == end: out.append((p, a, e, n))
        return []

    def link_order(s):
        """the files in the order of the link, [(kind, which, its row of data_rows or None)], which: the row of the table for the code of a file of the
        `root`, the number of the stub of an `over`laid one. None when the table does not say it. TLINK keeps the root's files in their order, the
        overlaid ones in theirs, and the data segments in the one order of all. Whose a row is:
        - an overlay's code names a segment by its row (ovlflat), so what its functions load into DS at their entry says it
        - the root's names the paragraph. Two files can begin in the same one: what the functions read and write there by an address, and then
          what they reach by an index or a pointer, lies in the row
        - a file with no function takes one that is left, and code that loads no segment is no C file's and can have none
        s.order_open: where another order fits as well"""
        s.order_open = []; s.order = None
        if not getattr(s, 'file_rows', None): return None
        T = s.flat['table']; uses = defaultdict(list); D = s.file_rows; said = {}
        for r in s.refs:
            if r.space == 'data' and r.form in ('direct', 'indexed', 'imm') and r.fn is not None and r.at not in s.far_of and s.mine(r.val): uses[s.para(r.fn)].append((r.form == 'direct', r.val))
        for m in ENTRY.finditer(s.image, 0, s.text_end):
            n = s.flat['named'].get(m.start(1))
            if n is not None and any(d[3] == n for d in D): said.setdefault(s.para(m.start()), n)
        root = [('root', k, T[k][0], T[k][1] == T[k][2]) for k in s.flat['root']]; over = [('over', k, p, p is None) for k, p in enumerate(s.flat['stubs'])]
        none = lambda f: not f[3] and s.dpara.get(f[2]) is None; taken = set(said.values())
        def price(f, row):
            """(how often the file reads or writes outside the row by an address, how often by an index or a pointer, which can lead from there into it);
            None: the row is not the file's"""
            if row[3] in taken or f[2] in said: return (0, 0) if said.get(f[2]) == row[3] else None
            if f[3]: return 0, 0
            return tuple(sum(not row[1] <= v < row[2] for d, v in uses[f[2]] if d == direct) for direct in (True, False)) if s.dpara.get(f[2]) == row[0] else None
        def step(L, i):
            while i < len(L) and none(L[i]): i += 1
            return i
        plus = lambda a, b: (a[0] + b[0], a[1] + b[1]); now = {(0, 0): ((0, 0), None)}; layers = [now]
        for row in D:
            new = {}
            for at in sorted(now):
                for side, L in ((0, root), (1, over)):
                    i = step(L, at[side]); c = price(L[i], row) if i < len(L) else None
                    if c is None: continue
                    to = (i + 1, at[1]) if side == 0 else (at[0], i + 1); c = plus(now[at][0], c)
                    if to not in new or c < new[to][0]: new[to] = c, (at, L[i])
            now = new; layers.append(now)
        ends = [at for at in now if step(root, at[0]) == len(root) and step(over, at[1]) == len(over)]
        if not ends: return None
        at = min(ends, key=lambda x: now[x][0]); out = []
        for k in range(len(D), 0, -1): at, f = layers[k][at][1]; out.append((f[0], f[1], D[k - 1]))
        # with those that have no row, in front of the next of their kind
        of = {f[:2]: f for f in root + over}; todo = {'root': [f[:2] for f in root], 'over': [f[:2] for f in over]}; s.order = []
        for x in reversed(out):
            L = todo[x[0]]; k = L.index(x[:2]); s.order += [(*f, None) for f in L[:k]] + [x]; del L[:k + 1]
        s.order += [(*f, None) for L in todo.values() for f in L]; have = [x for x in s.order if x[2]]
        for a, b in zip(have, have[1:]):
            c = [price(of[x[:2]], y[2]) for x, y in ((a, a), (b, b), (a, b), (b, a))] if a[0] != b[0] else [None]
            if None not in c and plus(*c[:2]) == plus(*c[2:]): s.order_open.append(f'the EXE does not say which was linked first, {s.told_of(a)} or {s.told_of(b)}: taken in this order')
        return s.order

    def told_of(s, x):
        a = s.code_of(x); return ('an overlaid file' if x[0] == 'over' else 'a file of the root') + (f' (M{a:04X})' if a is not None else ' with no code') + f', with its data at DS:{x[2][1]:04X}'

    def code_of(s, x):
        """where the code of a file of link_order is in the image; None if it has none"""
        if x[0] == 'over': p = s.flat['stubs'][x[1]]; return p and p * 16
        r = s.flat['table'][x[1]]; return r[1] if r[2] > r[1] else None

    def data_base(s, f, ip=None):
        """where the data segment of function f's file begins, from DGROUP; for the instruction at ip, that of the file whose variable it reaches (near_others)"""
        return (s.near_of.get(ip) or s.dpara.get(s.para(f.start), s.r.dgroup)) * 16 - s.dg if s.huge else 0

    def virtual(s, p, v):
        """the word v as an offset in the segment at paragraph p. One that is past all data is before the segment (`tab[i - 2]`)"""
        if not s.huge: return v
        a = (p - s.r.dgroup) * 16 + v; return a if a < s.stack_at or a < 0x10000 else a - 0x10000

    def within(s, f, v, ip=None):
        """the word v, of the code of function f (of its instruction at ip), as an offset in the segment DS has there"""
        return s.virtual(s.near_of.get(ip) or s.dpara.get(s.para(f.start), s.r.dgroup), v) if s.huge else v

    def written(s, f, i):
        """the displacement instruction i of f has in the EXE: rebase has changed the ones through DS"""
        return i.memory_displacement - s.data_base(f, i.ip) & 0xFFFF if s.huge and i.ip in s.based else i.memory_displacement

    def near_word(s, o):
        """the word of initialised data at o, as an offset in the segment it is in: what a `near` pointer there points to"""
        return s.word(o) + (max((b for b in ((p - s.r.dgroup) * 16 for p in s.data_paras) if b <= o), default=0) if s.huge else 0)

    def rebase(s, f):
        """the operands of f through DS, which has its file's segment, get their place in the one space"""
        if not s.huge: return
        p = s.dpara.get(s.para(f.start), s.r.dgroup)
        for i, c in f.code:
            s.based.discard(i.ip)
            if i.memory_segment == R.DS and i.ip not in s.other_ds and c.has_displacement and c.displacement_size == 2 and i.op_count and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)) and i.mnemonic != M.LEA:
                i.memory_displacement = s.virtual(s.near_of.get(i.ip) or p, i.memory_displacement & 0xFFFF); s.based.add(i.ip)

    def through_segments(s, f):
        """what f reaches by a segment of its own: ({place of an offset: (paragraph, place of the segment word)}, the segment words that go
        into DS or ES), of operands through ES, and of far addresses in two halves (farcode.halves_of does it for code)"""
        out = {}; loads = set(); hold = {}; stack = []; C = f.code; WORDS = (R.AX, R.BX, R.CX, R.DX, R.SI, R.DI, R.ES)
        for i, c in C:
            if i.mnemonic == M.PUSH: stack.append(hold.get(i.op0_register) if i.op0_kind == OpKind.REGISTER else None)
            if i.mnemonic == M.POP and i.op0_kind == OpKind.REGISTER:        # `push ax; ...; pop es`: ES is taken again after what needed it for another
                v = stack.pop() if stack else None; hold.pop(i.op0_register, None)
                if v and i.op0_register in WORDS: hold[i.op0_register] = v; loads |= {v[1]} if i.op0_register == R.ES else set()
                continue
            if i.flow_control not in (FC.NEXT, FC.CALL, FC.INDIRECT_CALL) or i.mnemonic in (M.ADD, M.INC) and i.op0_kind == OpKind.REGISTER and i.op0_register == R.SP: stack = []
            if i.op_count and i.memory_segment == R.ES and R.ES in hold and c.has_displacement and c.displacement_size == 2 and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)):
                out[i.ip + c.displacement_offset] = hold[R.ES]
            if i.op_count and i.op0_kind == OpKind.REGISTER and i.mnemonic not in (M.CMP, M.TEST, M.PUSH):
                r = i.op0_register
                if i.mnemonic == M.MOV and i.op1_kind == OpKind.REGISTER and i.op1_register in hold and r in (R.ES, R.DS): loads.add(hold[i.op1_register][1])
                if r in WORDS:
                    old = hold.pop(r, None)
                    if i.mnemonic == M.LES: hold.pop(R.ES, None)
                    if i.mnemonic == M.MOV:
                        a = i.ip + c.immediate_offset if i.op1_kind == OpKind.IMMEDIATE16 else None
                        if a is not None and s.rel.get(a) in s.data_paras: hold[r] = s.rel[a], a
                        elif i.op1_kind == OpKind.REGISTER and i.op1_register in hold: hold[r] = hold[i.op1_register]
            if i.flow_control in (FC.CALL, FC.INDIRECT_CALL): hold = {k: v for k, v in hold.items() if k in (R.SI, R.DI)}
        def imm(n):
            if not 0 <= n < len(C): return None
            i, c = C[n]
            return i.ip + c.immediate_offset if c.has_immediate and c.immediate_size == 2 and i.op_count and i.op_kind(i.op_count - 1) == OpKind.IMMEDIATE16 else None
        def pair(n):
            """does AX, set by instruction n, go to BX as the offset of DX:AX: `mov bx,ax; mov es,dx`, there or where the code goes on?"""
            j = C[n + 1][0] if n + 1 < len(C) else None
            if j is not None and j.flow_control == FC.UNCONDITIONAL_BRANCH: n = next((k - 1 for k, (x, _) in enumerate(C) if x.ip == s.near(j)), n)
            j, k = (C[q][0] if q < len(C) else None for q in (n + 1, n + 2))
            return k is not None and j.mnemonic == k.mnemonic == M.MOV and (j.op0_register, j.op1_register, k.op0_register, k.op1_register) == (R.BX, R.AX, R.ES, R.DX)
        for n, (i, c) in enumerate(C):
            a = imm(n)
            if a is None or s.rel.get(a) not in s.data_paras or a in loads and i.op0_register != R.DX: continue
            for k in (n + 1, n - 1, n + 2, n - 2):
                b = imm(k)
                if a in loads and not (k == n + 1 and pair(k)): continue
                if b is None or b in s.rel or b in out: continue
                j = C[k][0]
                if j.mnemonic != i.mnemonic or i.op0_kind != j.op0_kind: continue
                if i.op0_kind == OpKind.MEMORY and ((i.memory_base, i.memory_index, i.memory_segment) != (j.memory_base, j.memory_index, j.memory_segment) or (i.memory_displacement - j.memory_displacement) & 0xFFFF != 2): continue
                out[b] = s.rel[a], a; break
        return out, loads

    def near_others(s):
        """{instruction: paragraph} of what the code reaches through DS and is not of its file: `extern int near x` of another one. The linker writes the
        offset x has in its own file's segment, and DS is this file's (so the program reads another place than its source says). What shows it is an
        offset behind the file's own data. Whose x is: the file that has a variable beginning at that offset, by its own code or through its segment.
        Of several, the one that has the most of all such offsets, and s.doubts says so. If none has, the only one that can be long enough to have it (what DGROUP has is the library's, by name).
        A pointer cannot be where the image has a number and the linker no segment: with that a file is no candidate, and one whose own code loads a
        pointer from such a place in its own data, at an offset found so, has it from the other file too"""
        if not s.huge or 'nearextern' not in s.rules: return {}
        dg = s.r.dgroup; base = lambda p: (p - dg) * 16; paras = sorted(s.data_paras); mine = lambda r: s.dpara.get(s.para(r.fn))
        ends = {p: min([base(q) + 16 for q in paras if q > p] + [s.lib_data]) for p in paras}            # the next file begins in the first sixteen bytes of its paragraph
        refs = [r for r in s.refs if r.space == 'data' and r.fn is not None and r.form in ('direct', 'indexed', 'imm') and r.ip not in s.checks]
        have = defaultdict(set); have[dg] |= set(s.libdata); out = []; inside = []
        for r in refs:
            p = s.far_of[r.at][0] if r.at in s.far_of else mine(r)
            if p is None: continue
            if r.at not in s.far_of: (inside if r.val < ends[p] else out).append((r, r.val - base(p)))
            if r.val < ends.get(p, 0): have[p].add(r.val - base(p))
        ptr = {o for r, o in out if s.ins[r.ip].mnemonic in (M.LES, M.LDS)}
        def barred(p, o):
            o = o if o in ptr else o - 2; a = s.dg + base(p) + o + 2
            return o in ptr and a + 2 <= len(s.image) and a not in s.rel and s.image[a:a + 2] != b"\0\0"
        S = {o for r, o in out if r.form == 'direct' or any(o in have[p] for p in paras)}; owner = {}; got = {}
        cand = {o: [p for p in paras if o in have[p] and not barred(p, o)] for o in S}; most = Counter(p for L in cand.values() for p in L)
        for o, L in sorted(cand.items()):
            if not L: L = [p for p in paras if p != dg and base(p) + o < ends[p] and not barred(p, o)]; L = L if len(L) == 1 else []
            if L: owner[o] = max(L, key=lambda p: (most[p], -p))
            if len(L) != 1:
                r = next(r for r, x in out if x == o)
                s.near_open.append(dict(at=r.at, fn=r.fn, val=base(owner[o]) + o if L else r.val, kind='whose near variable', taken=f'{owner[o]:04X}:{o:04X}' if L else 'no file\'s', why=f'offset {o:04X} through DS is behind the file\'s own data: ' + (f'{len(L)} files have a variable there, this one has the most of such offsets' if L else 'no file is known to have a variable there')))
        for r, o in out + [(r, o) for r, o in inside if o in owner and barred(mine(r), o)]:
            if o in owner and owner[o] != mine(r): got[r.ip] = owner[o]
        return got

    def divide_data(s):
        """each file's data (what filedata.share does for the other models): one segment, that begins in the paragraph its functions load.
        Where in those sixteen bytes: what is reached by the paragraph of the file before lies in front, what is reached by this file's
        behind. A pool of strings is the last of its file, so the next begins at its end; if no string is there, at the first thing of the
        file that something reaches"""
        rows = s.by_rows(); lo, hi = s.c0_data, s.lib_data; mods = s.mods; at = {f.start: k for k, m in enumerate(mods) for f in m.fns}; own = defaultdict(set)
        para = [s.dpara.get(s.para(m.start), s.r.dgroup) for m in mods]; begin = [(p - s.r.dgroup) * 16 for p in para]; have = defaultdict(list)
        # (a file of which no function loads DS at its entry is not the compiler's, and has no segment of data that something shows)
        none = {k for k, m in enumerate(mods) if s.para(m.start) not in s.dpara} if 'handmade' in s.rules and not rows else set()
        for k, p in enumerate(para): have[p].append(k)
        size = {**s.strings, **s.consts, **s.values}; things = []; through = []         # (address, its end, the first file that can have it, the last); (address, its end, the paragraph it is reached by)
        for r in s.refs + s.dref:
            if r.space != 'data' or not s.mine(r.val) or r.form == 'indexed': continue
            p = s.far_of[r.at][0] if r.at in s.far_of else s.near_of[r.ip] if r.ip in s.near_of else s.rel.get(r.at + 2) if r.fn is None else None; k = [at[r.fn]] if p is None and r.fn is not None else have.get(p) or range(len(mods))
            things.append((r.val, r.val + (size.get(r.val) or max(r.size, 1)), min(k), max(k))); through.append((*things[-1][:2], p))
        even = lambda v: v + (v & 1); pool = {e for d in (s.strings, s.consts) for e in (even(v + n) for v, n in d.items())}; parts = [filedata.Part(lo, lo, lo, 'shown')]
        for k in range(1, len(mods)):
            if k in none: parts.append(parts[-1]); continue
            a = max([begin[k], parts[-1].lo] + [even(e) for v, e, x, y in things if y < k and v < begin[k] + 16]); b = max(a, min([begin[k] + 14, hi] + [v & ~1 for v, e, x, y in things if x >= k]))
            how = 'shown' if a == b or a in pool else 'likely' if b < begin[k] + 14 else 'range'; parts.append(filedata.Part(b if how == 'likely' else a, a, a if how == 'shown' else b, how))
        # the image ends with the last byte the linker was given, and the stack begins at the next paragraph: behind it is only what something reaches
        if s.cut_data is not None: s.held_data = max([s.cut_data] + [min(e, hi) for v, e, _, _ in things if v < s.cut_data])
        if rows: parts = [filedata.Part(m.data[0], *m.data, 'shown') for m in mods]
        elif s.held_data < hi == s.stack_at and hi - s.held_data < 16: hi = s.lib_data = s.data_end = min(hi, max([s.held_data] + [e for v, e, _, _ in things if v < hi])); s.bss_start = s.lib_bss = s.bss_end = hi; s.common = (hi, hi)
        parts.append(filedata.Part(hi, hi, hi, 'shown'))
        for k in sorted(none, reverse=True): parts[k] = parts[k + 1]
        s.parts = {'data': parts, 'bss': [filedata.Part(hi, hi, hi, 'shown')] * (len(mods) + 1)}
        used = {r.val for r in s.refs if r.space == 'data' and r.form in ('direct', 'indexed')} | set(s.libdata)
        for k, m in enumerate(mods):
            m.bss = hi, hi
            if not rows: m.data = parts[k].lo, parts[k + 1].lo
            # a file with no function comes with the one before it, and its data are a segment of their own there (apart)
            m.apart = []
            for q in sorted(s.data_paras - set(para)) if not rows else ():
                b = (q - s.r.dgroup) * 16
                mine = [v & ~1 for v, _, p in through if p == q]          # (what only the library names is the library's: FPERR_DATA can begin in the last paragraph)
                if mine and max(begin[k], m.data[0]) < b < m.data[1]: m.apart.append(min((v for v in mine if v < b + 16), default=b)); s.apart_at[m.apart[-1]] = q
        # the pool is the last of its file (omfwrite.c, OBJ_WRITE_MODULE): a text with a variable of the same file behind it is an array
        # (one that reads as a text, or a number that is only read, can be of the pool itself: neither shows it. With -d a `static const`
        # array of characters is there too. A variable with no value reads as an empty text, and is one when the code reads or writes it)
        pieces = [x for m in mods for ends in [[m.data[0], *m.apart, m.data[1]]] for x in zip(ends, ends[1:])] + [x.data for x in s.bare.values() if x.data]
        for a, b in pieces:
            last = max((v for v in s.vars - s.maybe if a <= v < b and (not s.text(v) or v in used and not s.ds[v])), default=-1)
            for v in [v for v in s.strings if a <= v < last]: s.strings.pop(v); s.owner.pop(v, None); s.vars.add(v)

    def by_rows(s):
        """each file's data by the linker's table: that of the modules (m.row: from, to; () if it has no such segment), and s.bare, the files with
        no function, {their place in link_order: a Bare}. False when the table does not say it, or the modules are not in the order of the
        link yet: the first reading has the overlays behind the root, and linked_before says where they go"""
        s.bare = {}; L = [x for x in s.link_order() or () if s.code_of(x) is not None]
        if not L or [s.code_of(x) for x in L] != [m.start for m in s.mods]: return False
        last = s.c0_data; k = 0
        for n, x in enumerate(s.order):
            if x in L: m = s.mods[k]; k += 1; m.row = x[2][1:3] if x[2] else (); m.data = m.row or (last, last)
            else: s.bare[n] = Bare(f'{"H" if x[0] == "over" else "E"}{n:04X}', x[2][1:3] if x[2] else None, x[2] and x[2][0])
            if x[2]: last = x[2][2]
        return True

    def apart(s, m, segs, pubs, fx, order):
        """the parts of a module's object again, with a segment of its own for the data of each file with no function that comes with it (m.apart):
        behind the others, and so behind the module's in the link"""
        for n, at in reversed(list(enumerate(m.apart, 1))):
            c = at - m.data[0]; at, name, cls, b = segs[1]; k = len(segs) + 1; whole = getattr(b, 'length', len(b)); cut = lambda x, z: x if len(x) == z else Short(x, z)
            segs = [segs[0], (at, name, cls, cut(bytes(b[:c]), c)), *segs[2:], (at, f'{m.name}{n}_DATA', cls, cut(bytes(b[c:]), whole - c))]
            pubs = [x for g, s2, L in pubs for x in ([(g, 2, [(p, o) for p, o in L if o < c]), (g, k, [(p, o - c) for p, o in L if o >= c])] if s2 == 2 else [(g, s2, L)])]
            fx = {**fx, 2: {a: f for a, f in fx[2].items() if a < c}, k: {a - c: f for a, f in fx[2].items() if a >= c}}; order = order and [(k, a - c) if q == 2 and a >= c else (q, a) for q, a in order]
            for q in [q for q in fx if q > 1]:                 # a pointer of the data into this part
                body = bytearray(segs[q - 1][3])
                for a, (loc, rel, fr, t) in fx[q].items():
                    v = struct.unpack_from('<H', body, a)[0] if t == (0, 2) and loc in (1, 3) else -1
                    if v >= c: fx[q][a] = loc, rel, fr, (0, k); struct.pack_into('<H', body, a, v - c)
                x = segs[q - 1]; segs[q - 1] = (*x[:3], cut(bytes(body), getattr(x[3], 'length', len(x[3]))))
        return segs, pubs, fx, order

    def paragraph_of(s, v):
        """(paragraph, offset) by which the program has the address v of the one space: its file's segment, or DGROUP"""
        m = next((m for m in s.mods if m.data[0] <= v < m.data[1]), None) if s.huge and v >= s.c0_data else None; x = next((x for x in s.bare.values() if x.data and x.data[0] <= v < x.data[1]), None) if s.huge and not m else None
        if x: return x.para, v - (x.para - s.r.dgroup) * 16
        mine = max((a for a in m.apart if a <= v), default=None) if m else None               # a file with no function, behind m's data
        p = s.apart_at[mine] if mine is not None else s.dpara.get(s.para(m.start), s.r.dgroup) if m else s.r.dgroup; return p, v - (p - s.r.dgroup) * 16

    def reached(s, a):
        """an address as P.given has it (`DS:XXXX` for all data, here in the one space) as the program has it: in huge a file's own
        data by its segment, `PPPP:XXXX`"""
        if not s.huge or not a.startswith('DS:'): return a
        v = int(a[3:], 16); p, o = s.paragraph_of(v); return a if p == s.r.dgroup else f'{p:04X}:{o:04X}'

    def declared(s, m, text, names):
        """the C of the whole file of module m with its own variables declared as the code says (names: the ones that have another name in
        the files). The compiler reaches a variable it met as `extern` by its segment, also when the file defines it later, and one it met
        defined by DS (extdecl.c:677): so the first declaration is an `extern` exactly where the code has the first. And what the image
        does not have, at the end of the last file, has no initial value. In compact and large that `extern` is a `far` one: the variable
        lies in _DATA or _BSS all the same, and has the fixups of a class's static member"""
        far = {s.var(r.val)[0] for r in s.refs if r.at in s.far_of and s.at[r.fn].module is m and (m.data[0] <= r.val < m.data[1] or m.bss[0] <= r.val < m.bss[1]) and r.val not in s.strings and r.val not in s.consts}
        far = {names.get(n, n).lstrip('_') for n in far}; tail = {names.get(s.name_of[v], s.name_of[v]).lstrip('_') for v in s.starts if s.huge and m.data[0] <= v < m.data[1] and v >= s.held_data}
        # (a definition without a value says it too, and lays nothing where it stands when one with a value follows: for what is used above that)
        DEF = r'^(static )?((?!extern\b|typedef\b|return\b|struct \w+ \{)\w[^\n;=(){}]*?[ *])(\w+)((?:\[\w*\])*)((?: = [^\n;]*)?)([;\n])'; heads = {x.group(3): (x.group(1) or '') + x.group(2) + x.group(3) + x.group(4) for x in re.finditer(DEF, text, re.M)}
        if not s.huge: heads = {n: h for n, h in heads.items() if n in far}; tail = set()
        if not heads or not (s.huge or far): return text
        out = lambda h, n: 'extern ' + (h if s.huge else re.sub(rf'\b{n}\b', 'far ' + n, h, count=1)).replace('static ', '') + ';'
        text = re.sub(r'^extern [^\n;()]*?\b(\w+)(?:\[\w*\])*;[^\n]*\n', lambda x: x.group(0) if x.group(1) not in heads else out(heads[x.group(1)], x.group(1)) + '\n' if x.group(1) in far else heads[x.group(1)] + ';\n', text, flags=re.M)
        def line(x):
            n = x.group(3); head = x.group(2) + n + x.group(4)
            if n in tail and re.fullmatch(r' = (0|\{0\})', x.group(5)): return (out(head, n) + '\n' if n in far else '') + (x.group(1) or '') + head + ';'
            return f'{out(head, n)}\n{head}{x.group(5)}{x.group(6)}' if n in far else x.group(0)
        return re.sub(DEF, line, text, flags=re.M)

    def below(s, m, text, names):
        """that C (declared) with the arrays that need it defined below their first functions. An `extern` in front of its definition has the compiler reach a
        variable by its segment all through the file; but an array that an index goes into only up to the definition, and by DS from there on. So where the
        code has an index into one by its segment, the definition stands behind the last function that does so, and the ones after it too, since the
        file's data are in the order of the definitions. Where a function before that one has an index into it by DS, nothing is moved.
        And an array that is defined further down than the first function with an index into it by DS has a definition without a value in front of that one"""
        if 'below' not in s.rules: return text
        own = lambda v: m.data[0] <= v < m.data[1] or m.bss[0] <= v < m.bss[1]; far, near = {}, {}
        for r in s.refs:
            if r.space == 'data' and r.form == 'indexed' and r.fn is not None and s.at[r.fn].module is m and own(r.val) and r.val not in s.strings and r.val not in s.consts:
                if r.ip not in s.near_of: (far if r.at in s.far_of else near).setdefault(s.var(r.val)[0], set()).add(r.fn)
        for v in sorted(s.starts, reverse=True):            # the last one first: what is moved goes with what lies behind it
            n = s.name_of[v]
            if n not in far or min(near.get(n, {1 << 30})) <= max(far[n]): continue
            c = re.escape(names.get(n, n).lstrip('_')); d = re.search(rf'^extern [^\n;()]*\b{c}\[\w*\];\n(?!extern\b)(?=[^\n;()]*\b{c}\[\w*\])', text, re.M); F = list(re.finditer(r'^/\* FUNCTION (\w+) [^\n]*\n', text, re.M))
            k = next((k for k, x in enumerate(F) if x.group(1) == s.at[max(far[n])].name), None)
            if d is None or k is None or d.end() > F[k].start(): continue
            end = F[k + 1].start() if k + 1 < len(F) else len(text); text = text[:d.start()] + text[F[0].start():end].rstrip('\n') + '\n\n' + text[d.start():F[0].start()].rstrip('\n') + '\n\n' + text[end:]
        for n in near:
            if n in s.given and max(far.get(n, {-1})) < min(near[n]):
                c = re.escape(names.get(n, n).lstrip('_')); d = re.search(rf'^(?!extern\b|static\b|return\b)(\w[^\n;=(){{}}]*?[ *]{c}\[\w+\])(?: =|;)', text, re.M); f = re.search(rf'^/\* FUNCTION {s.at[min(near[n])].name} [^\n]*\n', text, re.M)
                if d and f and f.start() < d.start() and re.search(rf'^extern [^\n;()]*\b{c}\[', text[:f.start()], re.M): text = text[:f.start()] + d.group(1) + ';\n\n' + text[f.start():]
        return text


def bytes_end(objb, k):
    """how far the records of the object give segment k bytes: behind them it has only its length"""
    out = p = 0
    while p < len(objb):
        n = struct.unpack_from('<H', objb, p + 1)[0]
        if objb[p] == 0xA0 and objb[p + 3] == k: out = max(out, struct.unpack_from('<H', objb, p + 4)[0] + n - 4)
        elif objb[p] == 0xA2 and objb[p + 3] == k: return 0x10000                # repeated data: not followed
        p += 3 + n
    return out

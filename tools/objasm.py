"""Writes an object of the link as TASM source, and proves that the source gives that object again: tools/exe2c.py's step
`assembler`, for everything that tools/relink.py would copy from the EXE.

The copy is made first, as ever: an object with the EXE's bytes, its segments, publics and fixups. Its source says the same
segments in the same order; the publics as labels; as an instruction what tools/codemap.py shows to be one, and all the rest
as data directives, each with the reason beside it; and an address by its name wherever the object has a fixup. Then

- the source is assembled, and an instruction that TASM writes with other bytes (it has one encoding for many that have two)
  is written as bytes the next time, with the instruction in the comment, until all are the EXE's: asmgen.py's way, and its code
- the object that TASM gives is compared with the copy, in all that the linker sees (effect()): only one that says the
  same is linked in its place. A source that does not come to that is kept, with why, and the bytes are copied as before.

A function that is right in a file that is not comes from its C (compiled()): the source has room for it, and the compiler's bytes and
fixups are put into the assembled object (fill()), with each address as the program has it.

The copies know fewer addresses than codemap.py finds in the code: a near call from a piece between two files is a number there.
More gives them those names first, so that they are in the source too.

The order of a record's fixups, which is the order of the EXE's table of relocations, is the assembler's here: ascending. When the EXE's
table shows another, the object is laid out again with its fixups in that order (lay()), and the step says how often. So it does with what
no directive of TASM 2.0 says: the linker's comment for an overlaid file, and the location of a function's offset in one."""
import bisect, copy, json, os, re, shutil, struct
from collections import defaultdict
import asmgen, build, codemap, fixups as omffix, linkparts, objwrite, wholefile
from context_omf import make_record
from omf import records, idx, lidata
from iced_x86 import Decoder, FlowControl, Formatter, FormatterSyntax, MemorySizeOptions, Mnemonic, OpKind, Register

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
hx, hb = asmgen.hx, asmgen.hb
ALIGN = {1: 'byte', 2: 'word', 4: 'dword', 16: 'para', 256: 'page'}
WHY = {'likely': 'nothing proves it, but a pointer or a table names it and it reads as code to its ends', 'unseen': 'nothing seen comes here, but it reads as whole routines from its first byte to its last', 'unknown': 'nothing shows what this is',
       'used': 'the code reads or writes it as data', 'switch table': 'a table of code addresses that an indirect jump reads', 'pointer': 'an address: the EXE relocates it, or the code uses it as one',
       'padding': 'fills up to an even address', 'string': 'a string', 'constant': 'a floating constant', 'variable': 'the code names it', 'start-up': 'a row of the start-up\'s tables',
       'encoding': 'an instruction with an encoding that TASM does not write', 'room': 'has no value in the program', 'behind': 'nothing names it: it lies behind what the code names, and may be part of it'}


class Unwritten(Exception): pass


# ---------------------------------------------------------------- objects
def extent(b):
    """{segment: how far its data records go}: what is behind that has no value"""
    out = {}
    for t, x, p in records(b):
        if t in (0xA0, 0xA1, 0xA2):
            k, i = idx(x, 0); off = W(x, i); n = len(lidata(x, i + 2)[0]) if t == 0xA2 else len(x) - i - 2; out[k] = max(out.get(k, 0), off + n)
    return out


def held(o, f):
    """the number a fixup adds its target's address to"""
    return (W(o['data'][f['seg']], f['off']) + f['disp']) & 0xFFFF if f['loc'] in (1, 3, 5) else 0


def own(o):
    """the object's fixups with `held`; one with a name that the object itself defines is of that place"""
    for f in o['fixups']:
        f['held'] = held(o, f); m, i = f['target']
        if m == 2 and o['ext'][i] in o['pubs'] and f['rel']: k, a = o['pubs'][o['ext'][i]]; f['target'] = 0, k; f['held'] = f['held'] + a & 0xFFFF if f['loc'] != 2 else 0
    return o['fixups']


def single(F):
    """the fixups, the two halves of a far address in one"""
    F = {(f['seg'], f['off']): f for f in F}
    for (k, a), f in list(F.items()):
        g = F.get((k, a + 2))
        if f['loc'] in (1, 5) and f['rel'] and g and g['loc'] == 2 and (g['target'] == f['target'] and f['frame'] in ((5, None), f['target']) and g['frame'] == f['frame'] or f['frame'][0] == 1 and g['target'] == f['frame']): F[k, a] = {**f, 'loc': 3}; del F[k, a + 2]
    return F


def effect(b, near=()):
    """what an object says to the linker, in one form whoever wrote it. near: external names that lie in DGROUP, which the linker
    counts from there when the fixup names no other frame"""
    o = omffix.fixups(b); data = {k: bytearray(v) for k, v in o['data'].items()}; out = set(); size = {2: 2, 3: 4, 1: 2, 5: 2}; end = extent(b)
    own(o)
    for (k, a), f in single(o['fixups']).items():
        m, i = f['target']; t = {0: lambda: ('segment', i), 1: lambda: ('group', o['groups'][i][0]), 2: lambda: ('name', o['ext'][i])}[m](); fm, fi = f['frame']
        fr = {0: lambda: ('segment', fi), 1: lambda: ('group', o['groups'][fi][0])}.get(fm, lambda: t)()
        if m == 2 and o['ext'][i] in near and f['loc'] != 2: fr = ('group', 'DGROUP') if fr == t else fr
        # (the segment that the place itself is in, as the frame of a name of the same segment)
        elif m == 2 and fr == ('segment', k): fr = t
        if not f['rel'] or m == 2 and o['ext'][i][:1] == 'F' and o['ext'][i][-2:] in ('RQ', 'QQ'): fr = None
        n = size.get(f['loc'])
        if n is None: raise Unwritten(f'a fixup of kind {f["loc"]}')
        out.add((k, a, 1 if f['loc'] == 5 else f['loc'], f['rel'], fr, t, f['held'])); data[k][a:a + n] = bytes(n)
    return dict(segments=[(*g, o['align'][k]) for k, g in enumerate(o['segs']) if g], groups=sorted((g[0], tuple(sorted(g[1]))) for g in o['groups'] if g), ends={k: v for k, v in end.items() if v},
                publics=dict(o['pubs']), data={k: bytes(v) for k, v in data.items()}, fixups=out)


def unlike(a, b):
    """what two effects do not have in common, in words"""
    for k in ('segments', 'groups', 'publics'):
        if a[k] != b[k]:
            x, y = (set(v.items()) if isinstance(v, dict) else set(v) for v in (a[k], b[k])); return f'{k}: {sorted(x - y)[:2]} against {sorted(y - x)[:2]}'
    if a['fixups'] != b['fixups']: return f"fixups: {sorted(a['fixups'] - b['fixups'], key=str)[:2]} against {sorted(b['fixups'] - a['fixups'], key=str)[:2]}"
    for k in a['data']:
        n = [i for i, (x, y) in enumerate(zip(a['data'][k], b['data'][k])) if x != y]
        if n: return f'{len(n)} bytes of segment {k}, the first at {n[0]:X}'
    if a['ends'] != b['ends']: return 'where the values end'
    return ''


def parts(o, b):
    """what objwrite.write takes, of an object that was read"""
    end = extent(b); num = {1: 1, 2: 2, 16: 3, 256: 4, 4: 5}; segs = []; fx = {k: {} for k in range(1, len(o['segs']))}
    body = {k: bytearray(o['data'][k][:end.get(k, 0)]) for k in fx}
    for f in o['fixups']:
        k, a = f['seg'], f['off']; v = held(o, f)
        if f['loc'] in (1, 3, 5): struct.pack_into('<H', body[k], a, v)
        fx[k][a] = (f['loc'], f['rel'], f['frame'], f['target'])
    for k, (n, c, ln) in enumerate(o['segs'][1:], 1): segs.append((num[o['align'][k]], n, c, ln if not end.get(k) and ln else objwrite.Short(bytes(body[k]), ln) if len(body[k]) < ln else bytes(body[k])))
    return segs, body, fx


def order(o):
    """[(segment, place)] of the relocated words, as the object's fixups come"""
    return [(f['seg'], f['off'] + 2 * (f['loc'] == 3)) for f in o['fixups'] if f['loc'] in (2, 3)]


def write(o, b, segs, fx, ext, want):
    by = defaultdict(list); grouped = {k: n for n, g in enumerate(o['groups'][1:], 1) for k in g[1]}
    for n, (k, a) in o['pubs'].items(): by[k].append((n, a))
    return objwrite.write('SOURCE', segs, o['groups'][1:], ext, [(grouped.get(k, 0), k, L) for k, L in by.items()], fx, want, borland=make_record(0x88, b'\x00\xA1\x01TD8') in b)


def lay(b, like):
    """the assembled object b with its records laid out as those of the object `like`, which says the same (effect()): the order of the
    fixups, the comment and the locations 5 of an overlaid file, the order of the publics"""
    o = omffix.fixups(b); r = omffix.fixups(like); segs, body, fx = parts(o, b); name = {f: n for n, f in enumerate(r['ext']) if f}; group = {g[0]: n for n, g in enumerate(r['groups']) if g}
    loc = {(f['seg'], f['off']): f for f in r['fixups']}; one = single(o['fixups']); out = {k: {} for k in fx}; ext = r['ext'][1:]
    for (k, a), f in one.items():
        m, i = f['target']; w = loc[k, a]
        if m == 2 and o['ext'][i] not in name: ext.append(o['ext'][i]); name[o['ext'][i]] = len(ext)
        out[k][a] = (w['loc'], f['rel'], w['frame'], (m, name[o['ext'][i]] if m == 2 else group[o['groups'][i][0]] if m == 1 else i))
        if f['loc'] == 3 and w['loc'] != 3: out[k][a + 2] = tuple(loc[k, a + 2][x] for x in ('loc', 'rel', 'frame', 'target'))
    return write({**r}, like, segs, out, ext, order(r))


def full(segs, body):
    """the segments that parts() gave with the bytes of `body`"""
    size = lambda x: x if isinstance(x, int) else getattr(x, 'length', None) or len(x)
    return [(al, n, c, x if not body[k] else objwrite.Short(bytes(body[k]), size(x)) if len(body[k]) < size(x) else bytes(body[k])) for k, (al, n, c, x) in enumerate(segs, 1)]


def fill(b, like, spans):
    """the object b with what the object `like`, of the same segments, has in the spans [(segment, from, to)]: bytes and fixups"""
    o = omffix.fixups(b); r = omffix.fixups(like); segs, body, fx = parts(o, b); _, new, more = parts(r, like); ext = o['ext'][1:]; group = {g[0]: n for n, g in enumerate(o['groups']) if g}
    def mine(x):
        m, i = x
        if m == 1: return 1, group[r['groups'][i][0]]
        if m != 2: return x
        if r['ext'][i] not in ext: ext.append(r['ext'][i])
        return 2, ext.index(r['ext'][i]) + 1
    for k, lo, hi in spans:
        body[k] += bytes(max(0, hi - len(body[k]))); body[k][lo:hi] = new[k][lo:hi]
        for a in [a for a in fx[k] if lo <= a < hi]: del fx[k][a]
        for a, (loc, rel, frame, target) in more[k].items():
            if lo <= a < hi: fx[k][a] = loc, rel, mine(frame), mine(target)
    return write(o, b, full(segs, body), fx, ext, order(r))


def compiled(P, m, ref, objb, named, right, proved=True):
    """(the object `ref` of the module m, which has the EXE's bytes, with the functions `right` as the compiler made them in objb, the
    object of the file's C; [(segment, from, to, function)] of them). named: as wholefile.Placed's. The compiler has the functions, and the
    strings, at the places that a file without the wrong ones gives them: an address is one of the program here. A function that says
    anything else than the EXE there is left out, but for a control (proved=False), which wants to see what a change makes"""
    x = wholefile.Placed(P, m, objb, named); y = wholefile.Placed(P, m, ref); o = omffix.fixups(ref); near = in_dgroup(P, o)
    if x.code is None or y.code is None: return ref, []
    code = x.calls(x.o['data'][x.code]); at = {n: a for a, n in x.pubs.get(x.code, ())}; seg = {x.code: y.code, x.data: y.data, x.bss: y.bss}; pubs = o['pubs']
    def place(v):
        """(the segment of the module, how far in it) of an address from DGROUP"""
        for k, (lo, hi) in ((y.data, m.data), (y.bss, m.bss), (y.code, (m.start - P.dg, m.end - P.dg))):
            if k and lo <= v < hi: return k, v - lo
        raise Unwritten('an address outside the file')
    def words(f, here):
        """(target, held) in the terms of ref; ext: a name"""
        k, i = f['target']; v = held(x.o, f)
        if k == 2:
            n = x.o['ext'][i]
            if n in pubs: j, a = pubs[n]; return (0, j), v + a
            if wholefile.PLACE.match(n): j, a = place(x.address(n)); return (0, j), v + a
            return (2, n), v
        if k == 1: return (1, x.o['groups'][i][0]), v
        if f['loc'] == 2: return (0, seg[i]), v
        if i == x.data and (not x.pubs.get(x.data) or x.literal(v)):
            e = W(P.image, here); e = P.virtual(x.data_para, e) if P.huge else e
            if not x.same_text(v, e): raise Unwritten('another text')
            j, a = place(e); return (0, j), a
        n, d = x.owner(i, v); a = x.address(n) if n else None
        if a is None: raise Unwritten('a place that has no name')
        j, a = place(a); return (0, j), a + d
    def put(fns):
        segs, body, fx = parts(o, ref); ext = o['ext'][1:]; groups = {g[0]: n for n, g in enumerate(o['groups']) if g}; spans = []; k = y.code
        def E(t):
            if t[0] != 2: return (1, groups[t[1]]) if t[0] == 1 else t
            if t[1] not in ext: ext.append(t[1])
            return 2, ext.index(t[1]) + 1
        for f in fns:
            a = at.get(f.name); n = f.end - f.start; lo = f.start - m.start; new = {}
            if a is None or min([z for z in at.values() if z > a], default=len(code)) != a + n: continue
            b = bytearray(code[a:a + n])
            try:
                for q in x.o['fixups']:
                    if q['seg'] != x.code or not a <= q['off'] < a + n: continue
                    z = q['off'] - a; w, v = words(q, f.start + z); fm, fi = q['frame']
                    # (a call to a function further on in the file, which the compiler leaves to the linker: the distance is known here)
                    if not q['rel'] and q['loc'] == 1 and w == (0, k): struct.pack_into('<H', b, z, v - lo - z - 2 & 0xFFFF); continue
                    frame = (0, seg[fi]) if fm == 0 else E((1, x.o['groups'][fi][0])) if fm == 1 else E((2, x.o['ext'][fi])) if fm == 2 else (fm, fi)
                    new[lo + z] = q['loc'], q['rel'], frame, E(w)
                    if q['loc'] in (1, 3, 5): struct.pack_into('<H', b, z, v & 0xFFFF)
            except (Unwritten, KeyError): continue
            for z in [z for z in fx[k] if lo <= z < lo + n]: del fx[k][z]
            fx[k].update(new); body[k][lo:lo + n] = b; spans.append((k, lo, lo + n, f.name))
        try: return write(o, ref, full(segs, body), fx, ext, order(o)), spans
        except Exception: return None, spans
    fns = sorted(right, key=lambda f: f.start); want = effect(ref, near)
    for _ in range(2):
        b, spans = put(fns)
        if b is None or not spans: return ref, []
        if not proved: return b, spans
        got = effect(b, near); bad = {(q[0], q[1]) for q in want['fixups'] ^ got['fixups']} | {(k, z) for k in want['data'] for z, (p, q) in enumerate(zip(want['data'][k], got['data'][k])) if p != q}
        if not bad and not unlike(want, got): return b, spans
        lost = {n for k, lo, hi, n in spans if any(k == q and lo <= z < hi for q, z in bad)}; fns = [f for f in fns if f.name not in lost and any(s[3] == f.name for s in spans)]
        if not lost: break
    return ref, []


def in_dgroup(P, o):
    """the names that lie in DGROUP, for effect()"""
    return set() if P.huge or not any(g and g[0] == 'DGROUP' for g in o['groups']) else {n for n, a in P.given.items() if a[:3] == 'DS:'} | set(P.libdata.values())


# ---------------------------------------------------------------- the names that the search for code found
class More:
    """what the copies are given besides their own fixups: {place in the image: (kind, name or None, the place it is or its offset in DGROUP)}"""
    def __init__(s, P, rows={}, names={}): s.P = P; s.rows = rows; s.names = names

    @classmethod
    def of(cls, P, cm):
        import exeobj
        rows = {}; names = {}
        def named(n): p, o = P.given[n].split(':'); names[n] = ['DS' if p == 'DS' else int(p, 16), int(o, 16)]; return n
        def routine(t):
            """the name of a place of code: a function's, or its address"""
            n = P.func(t); q = cm.piece(t)
            if q and not P.far_code: P.given[n] = f'{q.para:04X}:{t - q.org:04X}'                 # (in a segment of its own behind the library)
            return named(n)
        for at, (kind, to, by) in sorted(cm.names.items()):
            p = cm.piece(at)
            if p is None and kind == 'code' and by is None and cm.piece(to) and any(P.dg + m.data[0] <= at < P.dg + m.data[1] and m.name not in cm.right for m in P.mods):
                rows[at] = ['code', routine(to), 0]; continue            # a table among a file's variables
            if not p or p.c: continue
            if kind == 'ds':
                if not P.huge and P.c0_data <= to < 0xFFFE and (P.mine(to) or P.lib_place(to)): n, o = P.var(to); named(n); rows[at] = ['ds', n, o]
                continue
            q = cm.piece(to)
            if q is not p:
                if kind == 'near' and (q or to in P.lib): rows[at] = ['near', routine(to), 0]
                elif kind != 'near' and q: rows[at] = ['code', routine(to), 0]
            elif kind != 'near': rows[at] = ['code', None, to]
        for a, n in sorted(cm.ins.items()):
            # a far call: the routine, not a number in its segment
            p = cm.piece(a)
            if not p or p.c or n != 5 or P.image[a] not in (0x9A, 0xEA) or a + 3 not in P.rel: continue
            to = P.rel[a + 3] * 16 + W(P.image, a + 1); q = cm.piece(to)
            if q is p: rows[a + 1] = ['far', None, to]
            elif q and q.para == P.rel[a + 3] or to in P.lib: rows[a + 1] = ['far', routine(to) if P.far_code or P.rel[a + 3] == 0 else named(P.routine(exeobj.Ref(to, to, 'far', 'call', True, '', add=P.rel[a + 3]))), 0]
        for r in cm.relocated if P.far_code else ():
            # a far address among the data in the code
            if r < 2 or not cm.address(r): continue
            to = P.rel[r] * 16 + W(P.image, r - 2); p, q = cm.piece(r), cm.piece(to)
            if not p or p.c or to not in cm.ins or q.para != P.rel[r]: continue
            rows[r - 2] = ['far', None, to] if q is p else ['far', routine(to), 0]
        return cls(P, rows, names)

    def give(s, b, place, data={}):
        """the object b with them. place: {segment: (where its first byte is in the image, its paragraph)} of its code; data: {segment: its offset in DGROUP}"""
        o = omffix.fixups(b); segs, body, fx = parts(o, b); ext = o['ext'][1:]; done = 0; at = sorted((lo, k) for k, (lo, _) in place.items())
        def E(n):
            if n not in ext: ext.append(n)
            return 2, ext.index(n) + 1
        for k, lo in [(k, lo) for k, (lo, _) in place.items()] + [(k, s.P.dg + v) for k, v in data.items()]:
            for a in s.keys(lo, lo + len(body[k])):
                kind, n, v = s.rows[a]; x = a - lo; F = fx[k]; size = 4 if kind == 'far' else 2; have = [y for y in F if y < x + size and x < y + objwrite.SIZE[F[y][0]]]
                if x + size > len(body[k]) or have and not (kind == 'far' and have == [x + 2]): continue
                if n is None:
                    j = max((q for q in at if q[0] <= v), default=(0, k)); t = 0, j[1]; v -= j[0]
                elif n in o['pubs'] and (kind != 'near'): t = 0, o['pubs'][n][0]; v += o['pubs'][n][1]
                else: t = E(n)
                g = next((q for q, m in enumerate(o['groups']) if m and m[0] == 'DGROUP'), None)
                if kind == 'ds' and g is None: continue
                for y in have: del F[y]
                F[x] = ({'far': 3}.get(kind, 1), kind != 'near', (1, g) if kind == 'ds' else (0, k) if kind == 'near' and s.P.far_code and n in s.names and s.names[n][0] != s.para_of(place, k) else (5, None), t); struct.pack_into('<H', body[k], x, v & 0xFFFF)
                if size == 4: body[k][x + 2:x + 4] = b'\0\0'
                done += 1
        if not done: return b
        return write(o, b, full(segs, body), fx, ext, order(o))

    @staticmethod
    def para_of(place, k): return place[k][1] if k in place else None

    def keys(s, lo, hi):
        if not hasattr(s, '_k'): s._k = sorted(s.rows)
        return s._k[bisect.bisect_left(s._k, lo):bisect.bisect_left(s._k, hi)]


# ---------------------------------------------------------------- the source
class Segment(asmgen.Gen):
    """one segment with code, in asmgen.py's hands; what differs from its own work: the instructions are codemap.py's, and the names are the fixups'"""
    settles = True
    def __init__(s, source, k, lo, para):
        s.src = source; s.k = k; s.seg = source.o['segs'][k][0]; s.P = P = source.P; s.para = para; s.segbase = para * 16; s.at = lo; n = min(source.o['segs'][k][2], source.end.get(k, 0))
        s.lo = lo - s.segbase; s.hi = s.lo + n; s.org = s.lo; s.plan = {'segment': s.seg}; s.cm = source.cm; s.no_near_names = True
        s.rel = set(); s.fsyms = {}; s.dsyms = {}; s.bsyms = {}; s.overlay_index = None; s.segnames = {}; s.procs_by = {}; s.data = []; s.offtables = {}; s.aligns = {}; s.datarows = set(); s.refs = {'near': set(), 'far': set(), 'seg': set()}
        s.jumps = False; s.fix = {}; s.evidence = {}; s.dbwhy = {}; s.covered = {}; s.names = {}; s.cur = 0; s.keep_db = True; s.also = {}
        s.F = {lo - s.segbase + a: f for (q, a), f in source.fx.items() if q == k}; s.ins = {}
        for a, m in s.cm.ins.items():
            if lo <= a < lo + n and not source.compiled(k, a - lo):
                s.ins[a - s.segbase] = s.cm.dec(a + codemap.waits(P.image, a, P.fp.get(a)), s.segbase)
        s.jumps = s.with_jumps(); s.size_of = {a: s.cm.ins[a + s.segbase] for a in s.ins}
        s.room = {a + s.lo: b + s.lo for q, a, b, _ in source.C if q == k}; s.functions = sorted(a - s.at + s.lo for a in P.at if s.at <= a < s.at + n and (a - s.segbase in s.ins or a - s.segbase in s.room))
        s.returns = {a: 'far' if P.image[P.at[a + s.segbase].code[-1][0].ip] in (0xCA, 0xCB) else 'near' for a in s.room if a + s.segbase in P.at}
        s.sort = sorted(s.ins); s.why = [(a - s.segbase, e - s.segbase, w) for a, e, w in s.cm.data if lo <= a < lo + n and not source.compiled(k, a - lo)]; s._w = [x[0] for x in s.why]

    def b(s, o, n=1): return s.P.image[s.segbase + o:s.segbase + o + n]
    def note(s, what): pass
    def find_special(s): return {}
    def memtarget(s, i): return None                              # (a place that an operand names has a fixup)
    def direct(s, n): return True                                  # a name comes as it is to be written
    def lab(s, t): return s.names.get(t) or s.src.local(s.k, t - s.lo)
    def run_plan(s, body, cpu, procs): return body

    def branch_target(s, i):
        t = super().branch_target(i)
        return None if t is None else t & 0xFFFF

    def length(s, b, p):
        w = codemap.waits(b, p) or int(s.src.emulated and b[p:p + 2] == b'\x90\x9b' and not codemap.waits(b, p + 1)); return w + super().length(b, p + w)

    def text(s):
        """the lines of the segment"""
        s.exports = dict(s.names); pub = {a - s.lo: n for a, n in s.names.items()}
        s.rows = [(s.names[a][1:] if s.names[a][0] == '_' else s.names[a], f'{s.P.where(a + s.segbase)}' if hasattr(s.P, 'where') else '', a - s.org) for a in s.functions if a in s.names and a not in s.covered]
        for a, n, _ in s.rows: s.fsyms[s.para, _ + s.org] = s.names[_ + s.org]
        for o, i in s.ins.items():
            t = s.branch_target(i); f = s.F.get(o + s.size_of[o] - 2)
            if t is not None and f and not f['rel']: s.fsyms[s.para, t] = s.src.name(f)[0]
        s._ps = {r[2] + s.org for r in s.rows}; return s.run()

    def emit_ins(s, o, body):
        i = s.ins[o]; n = s.size_of[o]; s.cur = o
        for x in s.also.get(o, ()): body.append(f'{x}:')
        a = o + s.segbase; how = s.cm.how.get(a)
        if a in s.cm.matched: body.append(f'; (the C of this function is right, in files/{s.src.stem}.C, and does not fit into this object)')
        if how != s.last_how:
            if how in ('likely', 'unseen'): body.append(f'; code, {how}: ' + WHY[how])
            elif s.last_how in ('likely', 'unseen'): body.append('; code')
            s.last_how = how
        if n != i.len:
            # an instruction of the 8087 with its wait, which the assembler puts there
            t = 'fwait' if i.mnemonic == Mnemonic.WAIT else s.format(i, o) if s.fix.get(o) != 'db' else None
            if t is None: s.dbwhy[o] = 'encoding'; body.append(s.dbline(o, i))
            else: body.append('        ' + t)
            s.items.append(('ins', o, n, s.line0)); return n
        t = s.branch_target(i)
        if t is not None and s.fix.get(o) != 'db' and not s.lo <= t < s.hi and (s.para, t) not in s.fsyms and not (o + n - 2) in s.F: s.dbwhy[o] = 'a jump to a place that has no name'
        f = s.F.get(o + n - 2)
        if t is not None and f and not f['rel'] and s.fix.get(o) != 'db':
            s.items.append(('ins', o, n, s.line0)); body.append(f'        {s.fmt.format_mnemonic(i):<7} {"near ptr " if i.mnemonic != Mnemonic.CALL else ""}{s.src.name(f)[0]}'); return n
        if s.b(o)[0] == 0x0E and any(x in s.F for x in range(o + 2, o + 4)) and s.fix.get(o) is None: s.fix[o] = 'plain'
        s.assume = False; k = super().emit_ins(o, body)
        if s.assume and s.fix.get(o) != 'db': body[-1] = f'        assume  ds:{s.assume}\n{body[-1]}\n        assume  ds:{s.src.data_segment or "nothing"}'
        if s.dbwhy.get(o) == 'assembly error': s.dbwhy[o] = 'encoding'
        return k

    def format(s, i, o):
        s.cur = o; return super().format(i, o)

    def spots(s, o):
        """[(byte in the instruction, bytes, the fixup)] at o"""
        return [(x - o, objwrite.SIZE[s.F[x]['loc']], s.F[x]) for x in range(o, o + s.size_of.get(o, 1)) if x in s.F and not s.src.fpu(s.F[x])]

    def fields(s, i, o):
        w = s.size_of[o] - i.len; d = Decoder(16, s.b(o + w, i.len), ip=o); co = d.get_constant_offsets(d.decode()); out = []
        for x, n, f in s.spots(o):
            if n == 4: out.append((x, 4, s.src.name(f)[0], 'far'))
            elif co.has_displacement and x == w + co.displacement_offset: continue
            elif f['loc'] == 2 and i.op_count and i.op0_kind == OpKind.FAR_BRANCH16: out.append((x, 2, None, 'relocdisp'))
            else: out.append((x, 2, s.src.value(f), 'seg'))
        return out

    def memtext(s, i, m):
        w = s.size_of[s.cur] - i.len; d = Decoder(16, s.b(s.cur + w, i.len), ip=s.cur); co = d.get_constant_offsets(d.decode())
        f = next((f for x, n, f in s.spots(s.cur) if co.has_displacement and x == w + co.displacement_offset), None)
        if not f: return super().memtext(i, m)
        size, seg, inner = m.group(1), m.group(2), m.group(3); regs = [r for r in re.split(r'[+-]', inner) if r in ('bx', 'bp', 'si', 'di')]
        if f['loc'] == 2: raise Unwritten('a segment as a displacement')
        t, group = s.src.name(f); size = size + ' ptr ' if size else ''; mine = s.src.data_segment
        if i.memory_segment == Register.DS and i.segment_prefix == Register.NONE:
            if group == mine: return f'{size}{group}:{t}' + (f'[{"+".join(regs)}]' if regs else '')
            if group is None: s.assume = s.seg if f['target'][0] == 0 else 'nothing'        # DS is this segment here, or the one of a name of another object
        if seg == 'cs' and group is None: return f'{size}cs:{t}' + (f'[{"+".join(regs)}]' if regs else '')
        return f'{size}{seg or ("ss" if i.memory_segment == Register.SS else "ds")}:[{"+".join([*regs, s.src.value(f)])}]'

    def dbline(s, o, i, note=''):
        """the instruction as bytes, its addresses by name"""
        n = s.size_of[o]; out = s.src.fields(s.k, o - s.lo, s.b(o, n), {x: f for x, _, f in s.spots(o)}, plain=True); t = s.fmt.format(i)
        return '\n'.join(f'        {x:<40}; {t} {note if s.dbwhy.get(o) != "encoding" else ""}'.rstrip() if k == 0 else '        ' + x for k, x in enumerate(out))

    def emit_data(s, o, body):
        if o in s.room and s.src.open:
            n = s.room[o] - o; body.append(s.src.open.room(n, next(x[3] for x in s.src.C if x[0] == s.k and x[1] + s.lo == o))); s.last_why = None; s.items.append(('room', o, n, s.line0)); return n
        if o in s.room:
            n = s.room[o] - o; body += [f'; from its C, in files/{s.src.stem}.C', f'        db      {hx(n)} dup (?)']; s.last_why = None; s.items.append(('room', o, n, s.line0)); return n
        j = bisect.bisect_right(s._w, o) - 1; e, why = s.why[j][1:]; end = o + 1
        for x in s.also.get(o, ()): body.append(f'{x} label byte')
        f = s.F.get(o)
        if f and f['loc'] == 3 and o + 2 in s.labels: f, s.F[o + 2] = s.src.halves(f); s.F[o] = f
        # an address is written whole: a name inside a word of it is said by its distance from here, and a reason that ends there ends behind it
        inner = {y for x in range(o, min(e, s.hi)) if x in s.F for y in range(x + 1, x + objwrite.SIZE[s.F[x]['loc']])}
        while end < s.hi and (end in inner or end < e and end not in s.labels): end += 1
        for x in range(o + 1, end):
            for n in [*([s.labels[x]] if x in s.labels else ()), *s.also.get(x, ())]: body.append(f'{n} equ $+{x - o}')
        t = s.src.reason(why); L = s.src.fields(s.k, o - s.lo, s.b(o, end - o), {x - o: s.F[x] for x in range(o, end) if x in s.F})
        if why != s.last_why or s.last_end != o: body.append(f'; data: {t}')
        s.last_why, s.last_end = why, end; body += ['        ' + x for x in L]; s.items.append(('data', o, end - o, s.line0)); s.reasons[o] = why, end - o; return end - o

    def run(s):
        s.last_how = s.last_why = s.last_end = None; s.reasons = {}; s.dbwhy = {k: v for k, v in s.dbwhy.items() if k in s.fix}; s.assume = False; return super().run()


class Source:
    """the assembler of one object"""
    def __init__(s, P, cm, stem, b, place, data={}, C=()):
        """C: compiled()'s spans, for which the source leaves room"""
        s.P = P; s.cm = cm; s.stem = stem; s.b = b; s.C = list(C); s.made = None; s.o = omffix.fixups(b); s.end = extent(b); s.wanted = {}; s.data_at = data
        own(s.o)
        s.near = in_dgroup(P, s.o); s.open = None                 # (srcdir.Open: for the directory that is the user's)
        s.fixups = [f for f in s.o['fixups'] if not s.compiled(f['seg'], f['off'])]; s.fx = {(f['seg'], f['off']): f for f in s.fixups}; s.kind = {}; s.publics = defaultdict(lambda: defaultdict(list))
        for n, (k, a) in s.o['pubs'].items(): s.publics[k][a].append(n)
        s.group = {k: g[0] for g in s.o['groups'] if g for k in g[1]}; s.data_segment = s.o['groups'][1][0] if len(s.o['groups']) > 1 else next((g[0] for g in s.o['segs'] if g and g[1] == 'DATA'), None)
        s.many = sum(k in place for k in range(len(s.o['segs']))) > 1; s.gens = {k: Segment(s, k, *place[k]) for k in sorted(place)}
        s.emulated = any(s.fpu(f) for f in s.fixups)
        for f in s.fixups:
            m, i = f['target']
            if m == 2 and not s.fpu(f): s.declare(s.o['ext'][i], f)
            elif m == 0 and f['loc'] != 2: s.local(i, f['held'])
        for k, g in s.gens.items():
            for a, L in s.publics[k].items(): g.names[a + g.lo] = L[0]; g.also[a + g.lo] = L[1:]
            for a, n in s.wanted.get(k, {}).items(): g.names.setdefault(a + g.lo, n)

    def compiled(s, k, a, inside=False):
        """does the place a of segment k lie in a function that comes from its C"""
        return any(k == q and lo + inside <= a < hi for q, lo, hi, _ in s.C)

    def clash(s):
        """the functions from C into which something of the assembler points"""
        L = [(k, a) for D in (s.publics, s.wanted) for k, v in D.items() for a in v]; return {n for q, lo, hi, n in s.C if any(k == q and lo < a < hi for k, a in L)}

    def fpu(s, f): m, i = f['target']; return m == 2 and re.fullmatch(r'F[IJ][A-Z]RQQ', s.o['ext'][i]) is not None

    def declare(s, n, f):
        k = 'near' if not f['rel'] else 'far' if f['loc'] == 3 and f['seg'] in s.gens else 'byte'; was = s.kind.get(n)
        if was and 'near' in (k, was[0]) and k != was[0] and was[0] == 'near': k = 'near'
        elif was and k == 'byte': k = was[0]
        s.kind[n] = k, f['seg'] if k == 'near' else 0

    def local(s, k, a):
        """the label of the place a of segment k of the object"""
        if s.publics[k].get(a): return s.publics[k][a][0]
        g = s.gens.get(k)
        if not 0 <= a <= s.o['segs'][k][2]: a = 0
        base = f'{"L" if g else "D"}{f"{g.para:04X}_" if g and s.many else "" if g or k == 2 else f"{k}_"}{a + (g.lo if g else s.data_at.get(k, 0)):04X}'
        s.wanted.setdefault(k, {})[a] = base; return base

    def name(s, f):
        """(what a fixup names, with what is added; the group or segment it is counted from, or None: its own)"""
        m, i = f['target']; v = f['held']; fm, fi = f['frame']
        if m == 0:
            n = s.local(i, v); a = v if 0 <= v <= s.o['segs'][i][2] else 0; v = v - a
        elif m == 2: n = s.o['ext'][i]
        else:
            if f['loc'] != 2: raise Unwritten('an address with a group for its target')
            n = s.o['groups'][i][0]
        v = v - 0x10000 if v >= 0x8000 else v; g = None
        if fm == 1: g = s.o['groups'][fi][0]
        elif m == 2 and n in s.near and f['loc'] != 2 and fm == 5: g = 'DGROUP'
        # (without a group, as in huge, the assembler counts from the segment it assumes, not from the variable's own, unless told)
        elif m == 0 and not s.group and i not in s.gens and (fm == 5 or fi == i): g = s.o['segs'][i][0]
        elif fm == 0 and (0, fi) != f['target'] and not (m == 2 and fi == f['seg'] and fi in s.gens): g = s.o['segs'][fi][0]
        return n + (f'+{hx(v)}' if v > 0 else f'-{hx(-v)}' if v else ''), g

    def value(s, f):
        """a fixup's word as an operand"""
        if f['loc'] == 2: m, i = f['target']; return s.o['segs'][i][0] if m == 0 else s.o['groups'][i][0] if m == 1 else 'seg ' + s.o['ext'][i]
        n, g = s.name(f); return f'offset {g}:{n}' if g else f'offset {n}'

    def reason(s, why): return WHY.get(why, why)

    @staticmethod
    def halves(f):
        """the two fixups that a far address is, for one whose second word has a name"""
        return {**f, 'loc': 1}, {**f, 'loc': 2, 'held': 0, 'target': f['frame'] if f['frame'][0] == 1 else f['target']}

    def fields(s, k, a, b, F, plain=False):
        """the directives of the bytes b at a of segment k: F: {byte in b: its fixup}"""
        out = []; row = []; x = 0
        def flush():
            if row: out.append('db      ' + ','.join(row)); row.clear()
        while x < len(b):
            f = F.get(x)
            if f:
                flush(); n = objwrite.SIZE[f['loc']]
                if x + n > len(b): raise Unwritten(f'a fixup at {a + x:X} that goes on behind its data')
                t, g = s.name(f); out.append(f'dd      {g + ":" if g else ""}{t}' if n == 4 else f'dw      {t}-$-2' if not f['rel'] else f'dw      {s.value(f)}'); x += n; continue
            z = x
            while not plain and z < len(b) and z not in F and 0x20 <= b[z] < 0x7F and b[z] != 0x27: z += 1
            t = b[x:z].decode('latin1')
            if z - x >= 4 and sum(c.isalpha() or c in " .,!?'-:" for c in t) * 10 >= len(t) * 8:
                flush()
                for q in range(0, len(t), 60): out.append(f"db      '{t[q:q + 60]}'")
                if z < len(b) and b[z] == 0 and z not in F: out[-1] += ',0'; z += 1
                x = z; continue
            z = x
            while not plain and z < len(b) and z not in F and b[z] == 0: z += 1
            if z - x >= 8: flush(); out.append(f'db      {hx(z - x)} dup (0)'); x = z; continue
            row.append(hb(b[x])); x += 1
            if len(row) == 12: flush()
        flush(); return out

    # ------------------------------------------------------------ data
    def why_data(s, k):
        """[(from, to, why)] of the bytes of a segment of data that have a value"""
        n = s.end.get(k, 0); name = s.o['segs'][k][0]; F = {a: f for (q, a), f in s.fx.items() if q == k}; at = s.data_at.get(k); P = s.P; why = [None] * n
        if name in ('_INIT_', '_EXIT_'): why = ['start-up'] * n
        elif at is not None:
            for what, D in ('string', P.strings), ('constant', P.consts):
                for v, m in D.items():
                    for x in range(max(0, v - at), min(n, v - at + (m if isinstance(m, int) else 8))): why[x] = what
            for v in P.values:
                if at <= v < at + n and why[v - at] is None: why[v - at] = 'variable'
            seen = sorted({v for v in P.count if P.count[v]}); j = bisect.bisect_left(seen, at)
            for q, v in enumerate(seen[j:], j):
                if v >= at + n: break
                e = min(at + n, seen[q + 1] if q + 1 < len(seen) else at + n); size = P.sizes.get(v) if hasattr(P, 'sizes') and isinstance(P.sizes.get(v), int) else None
                for x in range(v - at, e - at):
                    if why[x] is None: why[x] = 'variable' if x - (v - at) < (size or 2) else 'behind'
        for a, f in F.items():
            for x in range(a, min(n, a + objwrite.SIZE[f['loc']])): why[x] = 'pointer'
        out = []
        for x, w in enumerate(why):
            w = w or 'unknown'
            if out and out[-1][2] == w: out[-1][1] = x + 1
            else: out.append([x, x + 1, w])
        return out

    def data(s, k):
        """the lines of a segment of data, and its reasons"""
        n = s.end.get(k, 0); ln = s.o['segs'][k][2]; F = {a: f for (q, a), f in s.fx.items() if q == k}; marks = sorted({*s.publics[k], *s.wanted.get(k, {})}); out = []; b = s.o['data'][k]; x = 0; R = s.why_data(k)
        for a, f in list(F.items()):
            # (a name for the second half of a far address: the halves are written one by one)
            if f['loc'] == 3 and a + 2 in marks: F[a], F[a + 2] = s.halves(f)
        inner = {x for a, f in F.items() for x in range(a + 1, a + objwrite.SIZE[f['loc']])}; marks = [x for x in marks if x not in inner]
        rooms = s.open.rooms.get(k, {}) if s.open else {}
        cuts = sorted({*marks, *(r[0] for r in R), *rooms, n, ln}); j = 0; last = None
        while x < ln or x in marks:
            for m in s.publics[k].get(x) or ([s.wanted[k][x]] if x in s.wanted.get(k, {}) else []): out.append(f'{m} label byte')
            if x >= ln: break
            e = next(c for c in cuts if c > x)
            # (a name inside a word of an address is said by its distance from what is in front)
            while e in inner: e = next(c for c in cuts if c > e)
            for y in range(x + 1, e):
                for m in s.publics[k].get(y) or ([s.wanted[k][y]] if y in s.wanted.get(k, {}) else []): out.append(f'{m} equ $+{y - x}')
            if x in rooms:
                size, what = rooms[x]; e = x + size; out += [f'{m} equ $+{y - x}' for y in range(x + 1, e) for m in s.publics[k].get(y) or ([s.wanted[k][y]] if y in s.wanted.get(k, {}) else [])] + [s.open.room(size, what)]; last = None; x = e; continue
            if x >= n:
                out.append(f'        db      {hx(e - x)} dup (?)'); x = e
                if s.o['segs'][k][1] != 'BSS': s.count['room'] += e - cuts[cuts.index(e) - 1]
                continue
            while R[j][1] <= x: j += 1
            w = R[j][2]
            if w != last: out.append(f'; {s.reason(w)}'); last = w
            out += ['        ' + t for t in s.fields(k, x, b[x:e], {a - x: f for a, f in F.items() if x <= a < e})]; s.count[w] += e - x; x = e
        return out

    # ------------------------------------------------------------ all of it
    def text(s):
        o = s.o; s.count = defaultdict(int); s.code = defaultdict(int); G = [(k, *g) for k, g in enumerate(o['segs']) if g]; head = lambda k, n, c: f"{n:<8} segment {ALIGN[o['align'][k]]} public '{c}'"
        names = {n for _, n, _, _ in G}
        if len(names) != len(G): raise Unwritten('two segments of one name')
        L = [f'; /* opts: /ml{" /e" if s.emulated else ""} */', f'; {s.stem}: written from the EXE by tools/objasm.py, as a first draft. An instruction stands where something shows that there is code,', '; and a data directive where nothing does, with the reason over it.', *(s.open.head if s.open else [f'; The room left for a function is for its C, in files/{s.stem}.C: objasm.py puts what the compiler makes of it into the object.'] if s.C else []), '']
        for k, n, c, _ in G: L += [head(k, n, c), f'{n:<8} ends']
        for g in o['groups'][1:]: L.append(f"{g[0]:<8} group   {','.join(o['segs'][k][0] for k in g[1])}")
        L += [f'        extrn   {n}:{k}' for n, (k, q) in sorted(s.kind.items()) if k != 'near'] + [f'        public  {n}' for n in sorted(o['pubs'])] + ['']
        body = {k: g.text() for k, g in s.gens.items()}
        # (the data come first: the assembler goes over the source once, and wants to know a variable when an instruction names it)
        for k, n, c, ln in sorted(G, key=lambda g: g[0] in s.gens):
            if not ln and not s.publics[k]: continue
            L += [head(k, n, c)]; g = s.gens.get(k)
            if g:
                cpu = g.cpu(); base = f'        assume  cs:{n},ds:{s.data_segment or "nothing"}'; L += [base, *([f'        {cpu}'] if cpu else []), '        ' + ('.387' if cpu == '.386' else '.8087')] + (['        ' + ('jumps' if g.jumps else 'nojumps')] if any(x.jumps for x in s.gens.values()) else []) + [f'        extrn   {x}:near' for x, (q, w) in sorted(s.kind.items()) if q == 'near' and w == k]
                # (an item can be more than one line)
                at = [0]
                for x in body[k]: at.append(at[-1] + x.count('\n') + 1)
                g.hdrlines = 0; g.first = sum(x.count('\n') + 1 for x in L); g.lines = at[-1]; g.items = [(a, b, c, at[d]) for a, b, c, d in g.items]; L += body[k]
                if ln > s.end.get(k, 0): L.append(f'        db      {hx(ln - s.end.get(k, 0))} dup (?)'); s.count['room'] += ln - s.end.get(k, 0)
            else: L += s.data(k)
            L += [f'{n:<8} ends', '']
        return '\n'.join(L + ['        end']) + '\n'

    def tally(s):
        """({how it is shown: bytes of instructions}, {why: bytes of data directives}) of the source as it was written last"""
        code = defaultdict(int); data = defaultdict(int, s.count)
        for g in s.gens.values():
            for kind, o, n, _ in g.items:
                if kind != 'ins': continue
                if o in g.dbwhy: data['encoding'] += n
                else: h = g.cm.how.get(o + g.segbase); code[h if h in ('likely', 'unseen') else 'shown'] += n
            for w, n in g.reasons.values(): data[w] += n
        return dict(code), dict(data)

    def judge(s, log, b):
        """'' when the assembled object b says what the copy does; else what to do: mends what it can and gives None, or gives why it can not"""
        errs = [(int(m.group(1)), m.group(2)) for m in re.finditer(r'\*\*Error\*\* \S+\((\d+)\) (.*)', log)]
        if errs:
            did = False
            for ln, msg in errs:
                for k, g in s.gens.items():
                    if g.first < ln <= g.first + g.lines:
                        o = asmgen.line_offset(g, None, ln - g.first)
                        if o is not None and o in g.ins and g.fix.get(o) != 'db': g.fix[o] = 'db'; did = True
            return None if did else f'{errs[0][1]} (line {errs[0][0]})'
        if b is None: return 'no object: ' + ' '.join(log.split()[-12:])
        a = omffix.fixups(b); did = False; names = [g and g[0] for g in a['segs']]; ends = extent(b)
        for k, g in s.gens.items():
            if g.seg not in names: return f'no segment {g.seg}'
            q = names.index(g.seg); mask = bytearray(a['segs'][q][2])
            for f in a['fixups']:
                if f['seg'] == q: mask[f['off']:f['off'] + objwrite.SIZE[f['loc']]] = b'\1' * objwrite.SIZE[f['loc']]
            got = a['data'][q][:ends.get(q, 0)]; got = bytes(got).ljust(g.hi - g.lo, b'\0') if g.room else got
            bad = asmgen.compare(g, bytes(got), mask)
            for o, why in bad.items():
                if g.fix.get(o) == 'db' or o not in g.ins: return f'{g.seg} at {o:X}: {why}, and it can not be written otherwise: {g.evidence.get(o)}'
                asmgen.mend(g, o, why); did = True
        if did: return None
        s.made = fill(b, s.b, [c[:3] for c in s.C]) if s.C else b; return unlike(effect(s.b, s.near), effect(s.made, s.near))


def assembler(cfg):
    """the config for TASM: [toolchain] stage's TASM.EXE, or EXHUME_TASM's; None without one"""
    d = os.environ.get('EXHUME_TASM'); L = [p for p in cfg.stage if os.path.basename(p).upper() == 'TASM.EXE'] + ([os.path.join(d, 'TASM.EXE')] if d else [])
    L = [p for p in L if os.path.exists(p)]
    if not L: return None
    c = copy.copy(cfg); c.stage = L[:1]; c.includes = []; return c


def assemble(cfg, where, jobs):
    """{stem: (the log, its object or None)} of the sources {stem: text}, eight to a session of DOS"""
    c = copy.copy(cfg); c.build = os.path.join(where, 'obj'); os.makedirs(where, exist_ok=True); L = []
    for n, t in jobs.items(): p = os.path.join(where, n + '.ASM'); open(p, 'w', encoding='latin1', newline='').write(t.replace('\n', '\r\n')); L.append(p)
    def read(n):
        p = os.path.join(c.build, n, 'BUILD.LOG'); q = os.path.join(c.build, n, n + '.OBJ'); return open(p, encoding='latin1').read() if os.path.exists(p) else '', open(q, 'rb').read() if os.path.exists(q) else None
    build.build(c, L, batch=8, jobs=cfg.asm_jobs)
    return {n: read(n) for n in jobs}


def told(x):
    """why there is no source of one object: what cannot be written, or what in this program was not foreseen. The others have theirs all the same"""
    return str(x) if isinstance(x, Unwritten) else f'{type(x).__name__}: {x}'


def sources(units, run, rounds=9):
    """assembles each Source until it says what its copy does: {stem: (text, object or None, why not, rounds)}. run: {stem: text} -> {stem: (log, object)}"""
    out = {}; todo = {}
    def again(u, n):
        try: t = u.text(); todo[u.stem] = u, t, n
        except Exception as x: out[u.stem] = '', None, told(x), n
    for u in units: again(u, 1)
    while todo:
        now, todo = todo, {}; got = run({n: t for n, (_, t, _) in now.items()})
        for n, (u, t, k) in now.items():
            log, b = got[n]
            try: why = u.judge(log, b)
            except Exception as x: why = told(x)
            if why is None and k < rounds: again(u, k + 1)
            else: out[n] = t, u.made if why == '' else None, why if why is not None else f'not settled in {rounds} rounds', k
    return out


# ---------------------------------------------------------------- the program's
class Assembly:
    """the assembler of a program: which objects of the link's plan have one, and the names the copies are given for it.
    relink.plan asks it for the names, and gives it the objects it has written"""
    def __init__(s, P, more=None, objs={}, laid=()): s.P = P; s.more = more; s.objs = objs; s.laid = set(laid); s.copies = {}

    def wanted(s): return {n: tuple(a) for n, a in s.more.names.items()} if s.more else {}

    def place(s, out, rows):
        """gives the copies among the plan's objects their names, and puts an assembled one in the place of its copy"""
        for j, (st, kind, a, d) in enumerate(rows):
            if kind not in ('copied', 'between') or not a + d and not st.startswith('I'): continue
            p = os.path.join(out, st + '.OBJ'); b = open(p, 'rb').read()
            if s.more: b = s.more.give(b, *layout(s.P, st, omffix.fixups(b)))
            s.copies[st] = b
            if st in s.objs: b = s.objs[st]; rows[j] = (st, 'assembled', a, d)
            open(p, 'wb').write(b)

    def save(s, d):
        json.dump(dict(rows={f'{k:X}': v for k, v in s.more.rows.items()}, names=s.more.names, objects=sorted(s.objs), laid=sorted(s.laid)), open(os.path.join(d, 'names.json'), 'w'), indent=1)
        for n, b in s.objs.items(): open(os.path.join(d, n + '.OBJ'), 'wb').write(b)

    @classmethod
    def load(cls, P, d):
        p = os.path.join(d, 'names.json')
        if not os.path.exists(p): return None
        j = json.load(open(p)); return cls(P, More(P, {int(k, 16): v for k, v in j['rows'].items()}, j['names']), {n: open(os.path.join(d, n + '.OBJ'), 'rb').read() for n in j['objects']}, j['laid'])


def layout(P, st, o):
    """({segment: (where its first byte is in the image, its paragraph)} of the code, {segment: its offset in DGROUP} of the data) of an object of the plan"""
    m = next((m for m in P.mods if m.name == st), None) or next((b for b in P.bare.values() if b.name == st), None) if st not in ('SEGMENTS', 'TAIL') else None; code = {}; data = {}; seen = False
    for k, g in enumerate(o['segs']):
        if not g or not g[2]: continue
        if st == 'SEGMENTS': code[k] = P.far_spans[g[0]]
        elif g[1] == 'CODE' and not seen:
            lo = m.start if m else int(st[1:], 16); code[k] = lo, P.para(lo); seen = True
        elif m and g[1] == 'DATA' and not g[0].startswith('_I') and not g[0].startswith('_E') and k not in data: data[k] = m.data[0]
        elif m and g[1] == 'BSS': data[k] = m.bss[0]
    return code, data


def pieces(P, rows, right):
    """codemap.py's pieces of the plan's objects. right: the files whose C is right"""
    out = [codemap.Piece(m.start, m.end, P.para(m.start), m.name, m.name in right) for m in P.mods if m.end > m.start]
    for st, kind, n, _ in rows:
        if kind == 'between' and st[0] == 'G' and n: lo = int(st[1:], 16); out.append(codemap.Piece(lo, lo + n, P.para(lo), st))
        elif st == 'SEGMENTS':
            L = sorted(P.far_spans.values()); end = L[0][0] + n
            for (lo, p), e in zip(L, [x[0] for x in L[1:]] + [end]): out.append(codemap.Piece(lo, e, p, f'S{p:04X}'))
    return out


def worse(P, base, c, rows, errs):
    """the assembled objects that make the link c differ from the EXE where the one with copies, base, does not"""
    on = {r[0] for r in rows if r[1] == 'assembled'}
    if c is None: named = {n for n in on for e in errs if re.search(rf'\\b{n}\\b', e)}; return named or on
    if c['equal'] or base == c: return set()
    same = all(c['differ'].get(k, 0) <= base['differ'].get(k, 0) for k in c['differ']) and c['relocations'] == base['relocations'] and c['linked'] == base['linked'] and c.get('whole') == base.get('whole')
    if same and not base['equal']: return set()
    return {k for k in c['differ'] if k in on and c['differ'][k] > base['differ'].get(k, 0)} or on


def faults(text):
    """yields (what, the source with one thing changed): the number of an instruction, or the first byte of a data directive.
    Which byte of the program that is, the assembled object says"""
    L = text.split('\n'); what = {'instruction': r'(        (?:mov|cmp|add|sub|and|or|xor|test) .*,)(\d[0-9A-F]*h?)$', 'datum': r'(        db      )(\d[0-9A-F]*h?)(?=,|$)'}
    for k, x in what.items():
        for j, l in enumerate(L):
            m = re.match(x, l)
            # (the bytes of an instruction, which has its text beside or over them, are no datum)
            if not m or k == 'datum' and (';' in l or any(';' in q and q[:1] != ';' for q in L[max(0, j - 3):j])): continue
            v = int(m.group(2)[:-1], 16) if m.group(2)[-1] == 'h' else int(m.group(2)); yield k, '\n'.join(L[:j] + [m.group(1) + hx(v ^ 1) + l[m.end():]] + L[j + 1:])


def moved(was, now):
    """[(segment, place)] of the bytes that differ between two objects, or None when more than bytes does"""
    a, b = effect(was), effect(now)
    return None if any(a[k] != b[k] for k in a if k != 'data') else [(k, x) for k in a['data'] for x, (p, q) in enumerate(zip(a['data'][k], b['data'][k])) if p != q]


def program(P, files, d, replace, exact, run, C={}):
    """writes into the directory d the assembler of all that the link of P would copy, and its objects, and leaves them in P.source for the link: ({object: {'linked',
    'why' not, 'rounds', 'instructions': {how shown: bytes}, 'data': {why: bytes}}}, []), or (None, the errors) when the link with copies fails already.
    files, replace: relink.link's; exact: the places of the functions that are right in their file; run: {stem: text} -> {stem: (log, object)}, in a directory;
    C: {module that is not right as a whole: (the object of its C, the same without `static`, its functions that are right)}, for compiled()"""
    import relink
    work = os.path.join(d, 'work'); P.source = None; base, rows, _, errs = relink.link(P, files, os.path.join(work, 'copies'), replace)
    if base is None: shutil.rmtree(d); return None, errs
    cm = codemap.CodeMap(P, pieces(P, rows, {e['name'] for e in files if e['exe'] == 'equal'}), exact); P.source = Assembly(P, More.of(P, cm)); ref = os.path.join(work, 'named'); os.makedirs(ref)
    relink.plan(P, files, ref, replace, P.unnamed); out = {}
    mods = {m.name: m for m in P.mods}; by = {}; objs = {}; laid = set(); dropped = {}; asm = lambda jobs: run(os.path.join(work, 'src'), jobs)
    def write(names, C):
        """writes and assembles the sources of these objects, with room for the functions of C"""
        units = []
        for st in names:
            b = P.source.copies[st]; at = layout(P, st, omffix.fixups(b)); fns = list(C[st][2]) if st in C else []
            try:
                while True:
                    ref, spans = compiled(P, mods[st], b, *C[st][:2], fns) if fns else (b, []); u = Source(P, cm, st, ref, *at, C=spans); no = u.clash()
                    if not no: break
                    fns = [f for f in fns if f.name not in no]
                by[st] = u; units.append(u)
            except Exception as x: out[st] = '', None, told(x), 0; by.pop(st, None)
        got = sources(units, asm); out.update(got)
        for u in units:
            b = got[u.stem][1]; like = P.source.copies[u.stem]; objs.pop(u.stem, None); laid.discard(u.stem)
            if b and (P.flat or P.table.order and order(omffix.fixups(b)) != order(omffix.fixups(like))): b = lay(b, like); laid.add(u.stem)
            if b: objs[u.stem] = b
        again = [u.stem for u in units if u.C and u.stem not in objs]
        if again: write(again, {})
    write(list(P.source.copies), C)
    # the link says whether they serve: one that makes it differ where the copies do not is written without the functions from C, and then left out
    P.source.objs = objs
    while objs:
        c, now, _, errs = relink.link(P, files, os.path.join(work, 'linked'), replace, P.unnamed); bad = worse(P, base, c, now, errs)
        if not bad: break
        again = [n for n in bad if by[n].C]
        if again: write(again, {}); continue
        for n in bad: dropped[n] = ' / '.join(errs[:2]) or 'the link with it differs from the EXE where the one with the copy does not'; del objs[n]
    P.source.laid = laid & set(objs); res = {}
    for n, (t, b, why, rounds) in sorted(out.items()):
        with open(os.path.join(d, n + '.ASM'), 'w', encoding='latin1', newline='') as o: o.write(t.replace('\n', '\r\n'))
        code, data = by[n].tally() if t else ({}, {}); res[n] = dict(linked=n in objs, why=why or dropped.get(n, ''), rounds=rounds, C=[list(x) for x in by[n].C] if t else [], instructions=code, data=data)
    P.source.units = {n: by[n] for n in objs}; P.source.save(d); json.dump(res, open(os.path.join(d, 'assembler.json'), 'w'), indent=1)
    ask, wrong = cm.false_alarms(); json.dump(dict(stretches=cm.stretches[0], routines=cm.stretches[1], bytes=cm.stretches[2], control=dict(asked=ask, wrong=wrong)), open(os.path.join(d, 'unseen.json'), 'w'), indent=1)
    if os.environ.get('EXHUME_KEEP') is None: shutil.rmtree(work)
    return res, []

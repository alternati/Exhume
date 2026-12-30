"""Judge one C file, compiled whole, against the EXE it was recovered from, for tools/exe2c.py's step `files`.

The decompiler writes a file and compares its object with the one tools/exeobj.py made. That object can be
wrong, and a comparison with it does not show it. Here the file's object is put where the file lies in the
EXE, its fixups are resolved as the linker would, and every byte is compared with the EXE's: nothing of the
recovered object is used but the places and the names' addresses.

- a function is right when its bytes are the EXE's with each name at the address the program has it at
  (`mine`), and each string and constant the same as the text at the address the EXE uses
- `_DATA` is right when all its bytes are the EXE's there, addresses included
- `_BSS` has no bytes: it is right when each variable lies at its address, and the length is the EXE's
- the file is right when code, `_DATA`, `_BSS` and the places of the relocations are

A file whose code and `_DATA` are right by name and whose `_BSS` has the same variables with the same sizes,
in another order, is told apart (`order`): the compiler orders them by its table of names, and the names
are the decompiler's."""
import re, struct, hugedata
from collections import namedtuple
import fixups as omffix, fpu
from iced_x86 import FlowControl, OpKind

CALL, NEAR_BRANCH = FlowControl.CALL, OpKind.NEAR_BRANCH16
W = lambda b, a: struct.unpack_from('<H', b, a)[0]
# what the decompiler calls bytes that nothing names, by their place in the file's segment; with letters before and
# after it when the order of _BSS asks for them (`g_bss_3f1_aaaava`)
PLACE = re.compile(r'_?(?:[A-Za-z]+_)?(data|bss)_([0-9a-f]+)(?:_[a-z]+)?$')
Verdict = namedtuple('Verdict', 'file functions data bss why')    # file: equal, order, differs


class Placed:
    """an object with its segments at their places: code (linear), data and bss (offsets in DGROUP)"""

    def __init__(s, P, m, objb, named=None):
        """named: the object of the same text without `static`: the same bytes, and a name for each static"""
        s.P, s.m = P, m; s.o = omffix.fixups(objb); s.n = omffix.fixups(named) if named else s.o; seg = s.o['segs']
        find = lambda t: next((i for i, g in enumerate(seg) if g and t(g)), None)
        s.code = find(lambda g: P.cfg.is_code_class(g[1])); s.data = find(lambda g: g[0] == '_DATA' or P.huge and g[1] == 'DATA'); s.bss = find(lambda g: g[0] == '_BSS')
        s.other = [g[0] for i, g in enumerate(seg) if g and g[2] and i not in (s.code, s.data, s.bss)]
        s.base = {s.code: m.start - P.dg, s.data: m.data[0], s.bss: m.bss[0]}        # as offsets from DGROUP
        s.size = lambda k: seg[k][2] if k else 0; s.data_para = P.dpara.get(P.para(m.start), P.r.dgroup)             # DGROUP's, but in huge
        s.pubs = {}
        for n, (g, a) in s.n['pubs'].items(): s.pubs.setdefault(g, []).append((a, n))
        for v in s.pubs.values(): v.sort()

    def address(s, name):
        """where the program has a name, from DGROUP; None if nothing says"""
        P = s.P; x = PLACE.match(name)
        if x: return s.base[s.data if x.group(1) == 'data' else s.bss] + int(x.group(2), 16)
        a = P.given.get(name)
        if not a: return None
        p, o = a.split(':'); return int(o, 16) if p == 'DS' else int(p, 16) * 16 + int(o, 16) - P.dg

    def segment(s, name):
        """the paragraph the program reaches a routine by: one in a segment of its own is not in the files'"""
        return int(s.P.given[name].split(':')[0], 16)

    def frame(s, how, own):
        """the paragraph a fixup is counted from; own: that of the segment its target is in"""
        m, i = how
        if m == 1: return s.P.r.dgroup
        if m == 0 and i in (s.data, s.bss): return (s.base[i] + s.P.dg) // 16         # the segment's own, not its group's
        if m == 4 or m == 0: return s.P.para(s.m.start)
        return own

    def owner(s, g, off):
        """(name, how far in it) of a place of the object"""
        L = [(a, n) for a, n in s.pubs.get(g, ()) if a <= off]
        return (L[-1][1], off - L[-1][0]) if L else (None, off)

    def resolve(s, k, byname):
        """segment k's bytes with its fixups resolved, {places that are relocated}, and [(place, what is not
        known or not the same)]. byname: each name at the program's address; else each where the object has it"""
        P = s.P; b = bytearray(s.o['data'][k]); rel = set(); bad = []
        for f in s.o['fixups']:
            if f['seg'] != k: continue
            at = f['off']; here = s.there(k, at, byname) - at; m, t = f['target']; held = (W(b, at) if f['loc'] in (1, 3, 5) else 0) + f['disp']; name = s.o['ext'][t] if m == 2 else None
            if name in fpu.NAMES:
                if P.fp.get(here + at + P.dg) != name: bad.append((at, f'{name} where the EXE has none'))
                continue
            if m == 1: v = 0
            elif m == 2:
                v = s.address(name)
                if v is None: bad.append((at, f'{name} has no address')); continue
            else: v = s.base[t]
            to = v; v += held
            if m == 0 and byname and not (f['loc'] == 2 and t in (s.data, s.bss)):
                n, d = s.owner(t, held); a = s.address(n) if n else None
                if t == s.data and (a is None or s.literal(held)):
                    # a string or constant: the same text where the EXE points to
                    e = s.P.virtual(s.data_para, W(P.image, here + P.dg + at)) if P.huge else W(P.image, here + P.dg + at); q = s.same_text(held, e)
                    if not q: bad.append((at, f'another text at {e:04X}'))
                    v = e
                elif a is None: bad.append((at, f'nothing says where +{held:X} is')); continue
                else: v = a + d
            para = s.segment(name) if name and v < 0 else P.para(v + P.dg) if m == 0 and t == s.code else s.data_para if m == 0 else P.paragraph_of(to)[0]
            if f['rel']:
                # what the linker writes is counted from the frame the object names, which can be another than the
                # segment the target is in: C that takes a function for an array says DGROUP. What is not
                # within 64K of its frame it does not link
                # What the bytes hold is added in 16 bits: a place before the variable is one too
                para = s.frame(f['frame'], para); v = v + P.dg - para * 16
                if not 0 <= to + P.dg - para * 16 <= 0xFFFF: bad.append((at, f'{name or "a place of the file"} is out of reach of the segment it is taken from'))
            if f['loc'] in (1, 5): struct.pack_into('<H', b, at, (v if f['rel'] else v - here - at - 2) & 0xFFFF)
            elif f['loc'] == 2: struct.pack_into('<H', b, at, para); rel.add(at)
            elif f['loc'] == 3: struct.pack_into('<HH', b, at, v & 0xFFFF, para); rel.add(at + 2)
            else: bad.append((at, 'a fixup of another kind'))
        return s.calls(b) if byname and k == s.code else bytes(b), rel, bad

    def there(s, k, at, byname):
        """the EXE's place, from DGROUP, of a place of the object. A function that is not in the file moves
        those behind it"""
        n, d = s.owner(k, at) if byname and k == s.code else (None, 0)
        return s.P.fn_named[n] + d - s.P.dg if n in s.P.fn_named else s.base[k] + at

    def calls(s, b):
        """the near calls inside the file, which the compiler resolved: each to where the program has the function"""
        P = s.P; b = bytearray(b); held = {f['off'] for f in s.o['fixups'] if f['seg'] == s.code}
        for a, n in s.pubs.get(s.code, ()):
            f = P.at.get(P.fn_named.get(n))
            for i, _ in f.code if f else ():
                at = a + i.ip - f.start
                if i.flow_control != CALL or i.op0_kind != NEAR_BRANCH or at + 3 > len(b) or b[at] != 0xE8 or at + 1 in held: continue
                q, d = s.owner(s.code, (at + 3 + W(b, at + 1)) & 0xFFFF)
                if q in P.fn_named: struct.pack_into('<H', b, at + 1, (P.fn_named[q] + d - i.ip - 3) & 0xFFFF)
        return bytes(b)

    def literal(s, off):
        """is this place of _DATA behind every variable of the file? there its strings and constants are"""
        v = s.pubs.get(s.data, ()); return not v or off >= s.pool

    @property
    def pool(s):
        """where the file's strings begin: the recovered file says how long the last variable is"""
        if not hasattr(s, '_pool'):
            v = s.pubs.get(s.data, []); s._pool = 0
            if v:
                a, n = v[-1]; e = s.address(n); T = sorted([x for x in (*s.P.strings, *s.P.consts) if e is not None and x > e] + [s.m.data[1]])
                s._pool = a + (T[0] - e if e is not None else 0)
        return s._pool

    def same_text(s, off, e):
        d = s.o['data'][s.data]; n = d.find(b'\0', off); n = (n if n >= 0 else len(d)) + 1 - off
        n = s.P.consts.get(e, n); return bytes(d[off:off + n]) == s.P.ds[e:e + n]


def stand_ins(m, text):
    """the C of a whole file with an empty function in the place of each one it left out (`#if 0`): the call of a far function that the file defines
    above is a near one behind PUSH CS, four bytes, and of any other a far one, five. So one that is left out makes those that call it differ"""
    def block(b):
        q = b[1] in names and re.search(r'^extern ([^\n;(]*\b' + re.escape(b[1].lstrip('_')) + r')\(([^\n()]*)\);', text, re.M)      # what its callers are given; without it, none calls it
        a = ', '.join(x if x.strip() in ('', 'void', '...') else f'{x.strip()} a{k}' for k, x in enumerate(q[2].split(','), 1)) if q else ''
        return b[0] + (f'\n{q[1]}({a}) {{ }}      /* {STANDS} */' if q else '')
    names = {f.name for f in m.fns}
    return re.sub(r'(?ms)^/\* FUNCTION (\S+) [^\n]*\n#if 0\n(.*?)^#endif', block, text)

STANDS = 'stands for the one that is left out'

def judge(P, m, objb, named):
    """the Verdict of the file of module m"""
    x = Placed(P, m, objb, named); why = []; img = lambda a, n: P.image[a:a + n]
    if x.code is None: return Verdict('differs', {f.name: 'no code' for f in m.fns}, 'no', 'no', ['no code'])
    if x.other: why.append('segments of its own: ' + ' '.join(x.other))
    # the functions, each by its names
    code, rel, bad = x.resolve(x.code, True); starts = [(a, n) for a, n in x.pubs.get(x.code, [])]; fns = {}; names = {f.name: f for f in m.fns}
    for k, (a, n) in enumerate(starts):
        e = starts[k + 1][0] if k + 1 < len(starts) else len(code); f = names.get(n)
        if not f: why.append(f'{n} is no function of the file'); continue
        w = [t for at, t in bad if a <= at < e]; real = {r - f.start for r in P.rel if f.start <= r < f.end}
        if e - a != f.end - f.start: fns[n] = f'{e - a} bytes for {f.end - f.start}'
        elif code[a:e] != img(f.start, e - a): fns[n] = f'{sum(p != q for p, q in zip(code[a:e], img(f.start, e - a)))} bytes differ'
        elif w: fns[n] = w[0]
        elif {r - a for r in rel if a <= r < e} != real: fns[n] = 'other relocations'
        else: fns[n] = None
    for n in names: fns.setdefault(n, 'not in the file')
    good = not any(fns.values())
    # all of it, each thing where the object has it
    code, rel, bad = x.resolve(x.code, False); whole = good and code == img(m.start, m.end - m.start) and len(code) == m.end - m.start and not bad
    even = lambda v: v + (v & 1); data = ''; bss = ''
    if x.data and x.size(x.data) or m.data[1] > m.data[0]:
        n = x.size(x.data) if x.data else 0; want = P.ds[m.data[0]:m.data[1]]; d, r2, b2 = x.resolve(x.data, False) if n else (b'', set(), [])
        real = {r - P.dg - m.data[0] for r in P.rel if m.data[0] <= r - P.dg < m.data[1]}
        if even(n) != even(len(want)) and want[n:].strip(b'\0') or n > even(len(want)): data = f'{n} bytes for {len(want)}'
        elif d != want[:n]: data = f'{sum(p != q for p, q in zip(d, want))} bytes differ'
        elif even(n) != even(len(want)): data = f'{len(want) - n} bytes of zeros at its end are missing'
        elif r2 != real or b2: data = b2[0][1] if b2 else 'other relocations'
        if data and n:                                       # by name: is it only what it points to in _BSS that moved?
            d, r2, b2 = x.resolve(x.data, True)
            if d == want[:n] and even(n) == even(len(want)) and r2 == real and not b2: data = 'order'
        if not data and P.huge and m.data[1] > P.held_data and hugedata.bytes_end(objb, x.data) > max(0, P.held_data - m.data[0]): data = 'zeros at its end that the image does not have'
    n = x.size(x.bss) if x.bss else 0; have = {q: (a, x.address(q)) for a, q in x.pubs.get(x.bss, ())}; lo, hi = m.bss
    moved = [q for q, (a, v) in have.items() if v is None or v != lo + a]
    if moved: bss = 'order' if all(v is not None for _, v in have.values()) else 'a name without an address'
    if even(n) != even(hi - lo): bss = (bss + ', ' if bss else '') + f'{n} bytes for {hi - lo}'
    if bss.startswith('order'):
        # the same variables, with the same sizes? Between two of them there can be a byte that aligns the second
        A = sorted((v, q) for q, (_, v) in have.items()); B = sorted((a, q) for q, (a, _) in have.items()); T = sorted({v for v in P.starts if lo <= v < hi}); gap = lambda L, end: {q: (L[k + 1][0] if k + 1 < len(L) else end) - v for k, (v, q) in enumerate(L)}
        there, here = gap(A, hi), gap(B, n); wrong = [f'{q} has {here[q]} bytes for {there[q]}' for _, q in A if abs(here[q] - there[q]) > 1]
        # `bss_NN` where nothing refers to is what the decompiler puts in bytes no variable is known to have
        more = [q for v, q in A if v not in T and not (PLACE.match(q) and v not in P.count)]; less = [v for v in T if v not in {v for v, _ in A}]
        if more or less: wrong = [f'{len(more)} that the EXE does not show, {len(less)} missing'] + wrong
        if wrong: bss = 'other variables: ' + ', '.join(wrong[:3])
    if whole and not data and not bss and not why: return Verdict('equal', fns, data, bss, why)
    return Verdict('order' if good and not why and data in ('', 'order') and bss.startswith('order') else 'differs', fns, data, bss, why)

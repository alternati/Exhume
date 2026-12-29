"""Which library modules are in the EXE, for tools/exeobj.py: mapsmall.py's search says where a block of a
module is found; this says which of them are the module.

- A module is where all its code is. mapsmall.py looks for a module's other blocks in the code too, and a
  `_BSS` of forty zeros is in any forty zeros.
- The emulator's library, or the one for a real 8087, is a library too. Its FPINIT comes before the others,
  and so does its part of `_DATA`.
- So is GRAPHICS.LIB, and the C++ streams' (OLDSTRM): the toolchain has them, and mapsmall.py does not look there."""
import os, re, struct
from itertools import accumulate
import omf, fixups as omffix
from rulebook import N

FLOAT = ('EMU.LIB', 'FP87.LIB')


def code_size(P, objb):
    """the length of the module's code"""
    return next((g[2] for g in omf.module_masked(objb)[1] if P.cfg.is_code_class(g[1]) and g[2]), None)


def others(P):
    """the toolchain's other libraries that a program can be linked with: those of no model, and of this one"""
    if 'otherlibs' not in P.rules: return []
    d = os.path.dirname(P.r.lib_file(f'C{P.model.upper()}.LIB'))
    return sorted(f.upper() for f in os.listdir(d) if re.fullmatch(rf'GRAPHICS|OLDSTRM{P.model}' + ('|OVERLAY' if getattr(P, 'ovl', None) else ''), f[:-4], re.I) and f[-4:].upper() == '.LIB')


def bss_lengths(P):
    """the length of _BSS in each module of the library that the link has, but the start-up's: those found by their code, and
    those the linker pulls because one of them asks for a name (as TLINK does: the first library that has it)"""
    idx = {}; libs = list(dict.fromkeys(v[1].split(':')[0] for a, v in sorted(P.libmods.items()) if ':' in v[1])); c = f'C{P.model.upper()}.LIB'
    for lib in [x for x in libs if x != c] + [c]:
        d = open(P.r.lib_file(lib), 'rb').read(); page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
        while p < len(d) and d[p] == 0x80:
            e = p
            while d[e] != 0x8A: e += 3 + struct.unpack_from('<H', d, e + 1)[0]
            e += 3 + struct.unpack_from('<H', d, e + 1)[0]; o = omffix.fixups(d[p:e]); what = f"{lib}:{d[p + 4:p + 4 + d[p + 3]].decode('latin1')}"; p = ((e + page - 1) // page) * page
            for q in o['pubs']: idx.setdefault(q, (what, o))
    have = {v[1] for v in P.libmods.values()}; defined = {q for v in P.libmods.values() for q in v[3]['pubs']}; todo = [q for v in P.libmods.values() for q in v[3]['ext'] if q]
    bss = lambda o: sum(g[2] for g in o['segs'] if g and g[0] == '_BSS'); out = [bss(v[3]) for a, v in P.libmods.items() if a]
    while todo:
        q = todo.pop()
        if q in defined or q not in idx: continue
        what, o = idx[q]; defined |= set(o['pubs'])
        if what not in have: have.add(what); out.append(bss(o)); todo += [x for x in o['ext'] if x]
    return out


def same(b, data, mask):
    """are the bytes b the module's, but for its fixups?"""
    return len(b) == len(data) and all(m or x == y for x, y, m in zip(b, data, mask))


def search(P, libs, one=False):
    """the modules of these libraries, as library_modules() gives those of C's and the mathematics'. one: a program
    has only one of the libraries"""
    out = []
    for lib in libs:
        try: d = open(P.r.lib_file(lib), 'rb').read()
        except SystemExit: continue
        page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
        while p < len(d) and d[p] == 0x80:
            name, segs, blocks, masks, end = omf.module_masked(d, p)
            # the overlay manager has a segment of code of its own, _OVRTEXT_
            k = next((k for k, g in enumerate(segs, 1) if (g[0] == '_TEXT' or lib == 'OVERLAY.LIB' and P.cfg.is_code_class(g[1])) and g[2]), None)
            if k and k in blocks and sum(not m for m in masks[k]) >= N['search_bytes']:
                pat = b''.join(b'.' if m else re.escape(bytes(blocks[k][i:i + 1])) for i, m in enumerate(masks[k]))
                hits = [m.start() for m in re.finditer(pat, P.r.image[:P.text_end], re.S)]
                if len(hits) == 1: out.append((hits[0], len(blocks[k]), f'{lib}:{name}', d[p:end]))
            p = ((end + page - 1) // page) * page
        if out and one: break
    return out


def floats(P):
    """the modules of the 8087's libraries, as library_modules() gives the others. They are looked for in the EXE as
    it is: FPINIT works with the emulator's interrupts, and the linker did not make them there"""
    return search(P, FLOAT, True)


def found(P):
    """[(offset, size, FILE:MODULE, object)]"""
    L = list(P.r.library_modules())
    if 'blocks' not in P.rules: return L
    L = [m for m in L if code_size(P, m[3]) == m[1]]
    if 'emulator' in P.rules and P.fp: L = sorted(L + floats(P), key=lambda m: m[0])
    have = {m[0] for m in L}; L = sorted(L + [m for m in search(P, others(P)) if m[0] not in have], key=lambda m: m[0])
    # a module inside another is a piece of it that looks like one; two at one place have the same code, and gaps() tells
    # them by what they call
    return [m for m in L if not any(x is not m and (x[0] <= m[0] and m[0] + m[1] <= x[0] + x[1]) and (x[0], x[1]) != (m[0], m[1]) for x in L) and sum((x[0], x[1]) == (m[0], m[1]) for x in L) == 1]


def rising(L):
    """the longest run of L, with gaps, that never falls; of equal ones, the one that ends first"""
    best = []                                                    # for each place: (length, the place before)
    for k, x in enumerate(L):
        n, j = max(((best[j][0], -j) for j in range(k) if L[j] <= x), default=(0, 1)); best.append((n + 1, -j))
    if not L: return []
    k = max(range(len(L)), key=lambda k: (best[k][0], -k)); out = []
    while k >= 0: out.append(L[k]); k = best[k][1]
    return out[::-1]


def data_modules(P):
    """[(a public, place in DGROUP, publics)] of the libraries' modules that have only data, no code that says where
    they are, and that no module found asks for: where the library's data have all their bytes, once. One of a few
    bytes (`_fmode`) has to fill what is between two modules that are known, and be the only one that does"""
    if 'dataonly' not in P.rules: return []
    hi = P.dgroup_end() if P.huge else P.libmods[0][2].get('_BSS', (0, 0))[0]; data = [(b, b + n) for a, v in P.libmods.items() if a for g, (b, n) in v[2].items() if g == '_DATA' and n]; lo = min((b for b, _ in data), default=hi)
    known = sorted({r for r in P.ranges + data if lo <= r[0] < hi} | {(hi, hi)}); even = lambda v: v + (v & 1); have = set(P.libdata.values()); mods = []; out = []
    holes = [(even(a), b) for a, b in zip(accumulate((r[1] for r in known), max), (r[0] for r in known[1:])) if b > even(a)]
    for lib in (f'C{P.model.upper()}.LIB', f'MATH{P.model.upper()}.LIB'):
        d = open(P.r.lib_file(lib), 'rb').read(); page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
        while p < len(d) and d[p] == 0x80:
            name, segs, body, mask, end = omf.module_masked(d, p); k = next((k for k, g in enumerate(segs, 1) if g[0] == '_DATA' and g[2]), None); pubs = {n: v for n, v in omf.publics(d[p:end]).items() if v[0] == k}
            if k in body and pubs and not any(g[2] and P.cfg.is_code_class(g[1]) for g in segs) and not set(pubs) & have: mods.append((min(pubs), bytes(body[k]), mask[k], pubs))
            p = ((end + page - 1) // page) * page
    is_at = lambda m, b: same(P.image[P.dg + b:P.dg + b + len(m[1])], m[1], m[2])
    for m in mods:
        if len(m[1]) < N['data_bytes'] or not any(m[1]): continue
        at = [b for b in range(even(lo), hi - len(m[1]) + 1, 2) if is_at(m, b)]
        if len(at) == 1: out.append((m[0], at[0], m[3]))
    for a, b in holes:
        fit = [m for m in mods if len(m[1]) < N['data_bytes'] and even(a + len(m[1])) == b and is_at(m, a)]
        if len(fit) == 1 and all(len(q) == 1 for q in [[h for h in holes if even(h[0] + len(fit[0][1])) == h[1] and is_at(fit[0], h[0])]]): out.append((fit[0][0], a, fit[0][3]))
    return out


def table(P, which):
    """the rows of the start-up's table `_INIT_` or `_EXIT_`, whose limits C0 names: [(place, near or far, priority,
    linear address of the function)]"""
    c0 = P.libmods[0]; o = c0[3]; group = which.strip('_')[0] + 'GROUP'; g = next((k for k, x in enumerate(o['groups']) if x and x[0] == group), None)
    para = next((P.rel[f['off']] for f in o['fixups'] if f['loc'] == 2 and f['target'] == (1, g) and f['off'] in P.rel), None)
    lo, hi = c0[2].get(which), c0[2].get(which + 'END_' if which[-1] != '_' else which[:-1] + 'END_')
    if para is None or not lo or not hi: return []
    out = []
    for a in range(para * 16 + lo[0], para * 16 + hi[0] - 5, 6):
        kind, first, off, seg = struct.unpack_from('<BBHH', P.image, a); out.append((a, kind, first, off + (seg * 16 if a + 4 in P.rel else 0)))
    return out


def loose(P):
    """[(file, place in DGROUP, bytes of _DATA, object)] of the toolchain's objects that a program names to the linker
    (WILDARGS.OBJ). One has no code, but a row in the start-up's table for a function of the library: it is there
    when the EXE's table has the row, no module of the library makes it, and its data are where its names are"""
    if 'looseobj' not in P.rules: return []
    out = []; d = os.path.dirname(P.r.lib_file(P.r.startup()))
    made = {o['ext'][f['target'][1]] for _, _, _, o in P.libmods.values() for f in o['fixups'] if f['target'][0] == 2 and o['segs'][f['seg']][1] == 'INITDATA'}
    asked = {n for r in table(P, '_INIT_') for n in P.libcode.get(r[3], ())} - made; at = {n: v for v, n in P.libdata.items()}
    for name in sorted(os.listdir(d)):
        if not name.upper().endswith('.OBJ') or re.match(r'C0', name, re.I): continue
        o = omffix.fixups(open(os.path.join(d, name), 'rb').read()); k = next((k for k, g in enumerate(o['segs']) if g and g[0] == '_DATA' and g[2]), None)
        if k is None or not asked & {o['ext'][f['target'][1]] for f in o['fixups'] if f['target'][0] == 2 and o['segs'][f['seg']][1] == 'INITDATA'}: continue
        b = {at[n] - a for n, (g, a) in o['pubs'].items() if g == k and n in at}
        if len(b) == 1: out.append((name.upper(), b.pop(), o['segs'][k][2], o))
    return out


def gaps(P):
    """[(offset, size, FILE:MODULE, object)] of the modules that the search cannot tell: shorter than it looks for
    (`kbhit` has six bytes), or with the code of another but for their fixups (`delete`'s). The linker lays the library's
    modules one behind the other, so what is between two of them is modules too: a gap is filled when exactly one
    row of them has its bytes (or more, the same but for the names), each fixup to a place that has that name"""
    if 'short' not in P.rules: return []
    mods = []; rank = {}; spans = sorted((a, a + v[0]) for a, v in P.libmods.items()); placed = {v[1] for v in P.libmods.values()}; libs = [f'C{P.model.upper()}.LIB', f'MATH{P.model.upper()}.LIB']
    end = min([P.segments[1][0] if P.far_code and len(P.segments) > 1 else P.text_end])
    for lib in libs:
        d = open(P.r.lib_file(lib), 'rb').read(); page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
        while p < len(d) and d[p] == 0x80:
            name, segs, code, mask, e = omf.module_masked(d, p); k = next((k for k, g in enumerate(segs, 1) if P.cfg.is_code_class(g[1]) and g[2]), None); rank[f'{lib}:{name}'] = len(rank)
            if k in code and f'{lib}:{name}' not in placed and len(code[k]) == segs[k - 1][2]: mods.append((f'{lib}:{name}', bytes(code[k]), mask[k], d[p:e], k))
            p = ((e + page - 1) // page) * page
    known = {}
    for a, names in P.libcode.items():
        for n in names: known.setdefault(n, a)

    def fits(at, m):
        name, code, mask, objb, k = m
        if not same(P.image[at:at + len(code)], code, mask): return False
        o = omffix.fixups(objb)
        for n, (g, a) in o['pubs'].items():
            if g == k and known.get(n, at + a) != at + a: return False
        for f in o['fixups']:
            if f['seg'] != k or f['target'][0] != 2 or (f['loc'], f['rel']) not in ((1, False), (3, True)): continue
            n = o['ext'][f['target'][1]]; w = lambda b, a: struct.unpack_from('<H', b, a)[0]; x = at + f['off']; held = w(code, f['off'])
            to = w(P.image, x + 2) * 16 + w(P.image, x) - held if f['loc'] == 3 else x + 2 + w(P.image, x) - held & 0xFFFF
            if known.get(n, to) != to or to in P.libcode and n not in P.libcode[to]: return False
        return True

    def rows(at, end, used):
        """every row of modules from at to end; the bytes that align the next segment are zeros"""
        if at == end or end % 16 == 0 and end - at < 16 and not any(P.image[at:end]): yield []; return
        for m in mods:
            if m[0] not in used and at + len(m[1]) <= end and fits(at, m):
                for r in rows(at + len(m[1]), end, used | {m[0]}): yield [(at, len(m[1]), m[0], m[3])] + r
    out = []
    if 'handmade' in P.rules and P.far_code and len(P.segments) > 1 and P.segments[1][1] in P.unseen and len(spans) > 1:
        # nothing shows where the first segment behind the library's begins, but that it is in these sixteen bytes: a row up to one of them counts
        # when the library's own code calls each of its modules there
        a = spans[-1][1]; called = lambda r: r and all(any(x[0] + o in P.libcode and n in P.libcode[x[0] + o] for n, (g, o) in omffix.fixups(x[3])['pubs'].items()) for x in r)
        L = [r for b in range(max(a, end), end + 16) for r in rows(a, b, frozenset()) if called(r)] if a < end + 16 and end - a < N['gap_bytes'] else []
        if L: out += max(L, key=lambda r: r[-1][0] + r[-1][1])
    for (_, a), (b, _) in zip(spans[1:], spans[2:] + [(end, end)]):
        if out and b == end or not 0 < b - a < N['gap_bytes'] or b > end: continue
        L = []
        for r in rows(a, b, frozenset()):
            L.append(r)
            if len(L) > N['gap_rows']: break
        # two modules can be one but for their names (the two of `delete` in small): which it is, no byte says
        # but for one that another module of the library calls by its name
        named = lambda r: sum(bool(set(omffix.fixups(x[3])['pubs']) & P.libcode.get(x[0], set())) for x in r)
        L = [r for r in L if named(r) == max(map(named, L))]
        # and the linker takes the modules in the library's order, from its beginning again for what those it took ask for
        p, n = rank.get(P.libmods[max(x for x, y in spans if y == a)][1]), rank.get(P.libmods[b][1]) if b in P.libmods else None
        def sits(r):
            q = [x for x in (p, *(rank[x[2]] for x in r), n) if x is not None]; return sum(x > y for x, y in zip(q, q[1:]))
        if 'sits' in P.rules: L = [r for r in L if sits(r) == min(map(sits, L))]
        what = lambda o: ([bytes(x) for x in o['data'].values()], [(f, o['ext'][f['target'][1]] if f['target'][0] == 2 else '') for f in o['fixups']])
        if L and all([(x[0], what(omffix.fixups(x[3]))) for x in r] == [(x[0], what(omffix.fixups(x[3]))) for x in L[0]] for r in L): out += L[0]
    return out

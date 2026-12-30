"""What an EXE has besides its files' code and data and the libraries' modules, for tools/relink.py:

- the rows of the start-up's tables, `_INIT_` and `_EXIT_`: which functions run before `main` and after it
  (`#pragma startup`). C0 names the tables' limits; a row that names a function of the program is the program's
- code and data in segments of their own: behind the library's code, and behind the emulator's (class FAR_DATA)
- the toolchain's objects that are in no library (WILDARGS.OBJ; libplace.loose finds them)
- the order of the relocations, which is the order the linker met the fixups in
- the linker's switches that the EXE shows

Nothing here is recovered: the bytes are the EXE's, and relink.py counts them as copied."""
import os, struct
import libplace, objwrite

seg = lambda p: f'_seg_{p:04X}'                          # as exeobj.py names a segment nothing else names
far = lambda p: f'_far_{p:04X}'                          # as farcode.py names a far variable's


def placed(P, spans):
    """[(segment, place)] of the relocated words of a piece of the EXE in the order of its table; spans: [(segment,
    from, to)]. None when that order says nothing (reltable.py)"""
    return [(k, a - lo) for a in in_order(P) for k, lo, hi in spans if lo <= a < hi] or None


def in_order(P):
    """the places that the EXE relocates in the order of its table, where the linker wrote that; else none"""
    return P.table.places if P.table.order else []


def order(P, m):
    """[(segment, place)] of module m's relocated words, 1 its code, 2 its _DATA and 4 and 5 its rows (3 and 4 in huge, which has no _BSS), in the order of the EXE's table;
    None when that says nothing, as in an EXE that was packed"""
    d = P.dg + m.data[0], P.dg + m.data[1]
    where = {r[0] + 4: (k, 6 * n + 4) for k, (_, L) in enumerate(P.rows.get(m.name, ()), 4 - P.huge) for n, r in enumerate(L)}
    return [(1, a - m.start) if m.start <= a < m.end else (2, a - d[0]) if d[0] <= a < d[1] else where[a] for a in in_order(P) if m.start <= a < m.end or d[0] <= a < d[1] or a in where] or None


def before_library(P):
    """(where the library's code begins, where the start-up's ends)"""
    end = P.libspans[0][1]; first = min((a for a, _ in P.libspans[1:] if a >= (end if P.far_code else P.mods[-1].end)), default=None)
    if first is None: first = end if P.far_code else P.mods[-1].end
    # a segment that begins at a paragraph has zeros before it
    return (end if not any(P.image[end:first]) else first) if P.far_code else (first if any(P.image[P.mods[-1].end:first]) else P.mods[-1].end), end


def files_before(P, lo, hi):
    """how many files the linker met before the code [lo, hi): the relocations come in the order it met them"""
    at = {}
    for k, a in enumerate(in_order(P)):
        x = 'here' if lo <= a < hi else next((m.name for m in P.mods if m.start <= a < m.end), None)
        if x: at.setdefault(x, k)
    return sum(at.get(m.name, 1 << 30) < at['here'] for m in P.mods) if 'here' in at else 0


def mixed(P, m, objb):
    """has the EXE the relocations of module m in an order that the compiler gives no one file? objb: its object as
    the compiler would write it. A copy hides it, since it takes the EXE's order: the limits of the file can be wrong"""
    import fixups as omffix
    has = [(f['seg'], f['off'] + (2 if f['loc'] == 3 else 0)) for f in omffix.fixups(objb)['fixups'] if f['loc'] in (2, 3) and f['seg'] in (1, 2)]
    want = order(P, m) or []; both = set(has) & set(want); return [w for w in has if w in both] != [w for w in want if w in both]


def start_rows(P, wanted):
    """P.rows {module: [(`_INIT_` or `_EXIT_`, rows that name its functions)]}; the names go into wanted. The linker
    lays the rows in the order of the files: if they are in another, all are the last's"""
    P.rows = {}; lo, hi = P.code_span(); owner = lambda a: next((k for k, m in enumerate(P.mods) if m.start <= a < m.end), len(P.mods) - 1)
    for which in ('_INIT_', '_EXIT_'):
        man = [(x, x + v[0]) for x, v in P.libmods.items() if v[1].startswith('OVERLAY.LIB:')]      # the overlay manager's rows are its own: its code lies among the files
        L = [r for r in libplace.table(P, which) if lo <= r[3] < hi and not any(x <= r[3] < y for x, y in man)]; k = [owner(r[3]) for r in L]
        if k != sorted(k): k = [len(P.mods) - 1] * len(k)
        for q in sorted(set(k)): P.rows.setdefault(P.mods[q].name, []).append((which, [r for r, x in zip(L, k) if x == q]))
        for r in L: n = P.func(r[3]); p, o = P.given[n].split(':'); wanted[n] = int(p, 16), int(o, 16)


def rows(P, m):
    """module m's rows, as exeobj.module_object takes them"""
    return [(which, b''.join(bytes([kind, first]) + bytes(4) for _, kind, first, _ in L), {6 * k + 2: (3 if r[0] + 4 in P.rel else 1, P.func(r[3])) for k, r in enumerate(L)}) for which, L in P.rows.get(m.name, ())]


def rows_object(P, m):
    """an object with nothing but module m's rows, for a file whose C does not have them"""
    ext = []; segs = [(1, '_TEXT', 'CODE', b'')]; fx = {}
    for which, body, F in rows(P, m):
        ext += [n for _, n in F.values() if n not in ext]; segs.append((2, which, which.strip('_') + 'DATA', body))
        fx[len(segs)] = {a: (loc, True, (5, None), (2, ext.index(n) + 1)) for a, (loc, n) in F.items()}
    return objwrite.write('ROWS', segs, [], ext, [], fx), sum(len(s[3]) for s in segs)


def lost(P, where):
    """how many paragraphs the linked EXE has fewer than the program's before the first of its own segments, from the
    linker's map: far variables that nothing names, not even a relocated word"""
    import re
    if not os.path.exists(where): return 0                      # ([rebuild] link_opts can ask for no map; what the comparison says is so all the same)
    t = open(where, encoding='latin1').read(); at = re.search(r'^ ([0-9A-F]+)H \S+ \S+ _INIT_ ', t, re.M); r = libplace.table(P, '_INIT_')
    return max(0, r[0][0] // 16 - int(at.group(1), 16) // 16) if at and r else 0


def common(P, wanted):
    """(an object with nothing but common variables, their names): the near ones in the order of their places, as the linker lays
    them end to end by the order in which it meets them; the far ones from their end down, each a whole number of paragraphs.
    None if the program has none"""
    from context_omf import make_record
    nm = lambda n: bytes([len(n)]) + n.encode('latin1'); size = lambda v: bytes([v]) if v <= 0x80 else b'\x81' + struct.pack('<H', v) if v < 0x10000 else b'\x88' + struct.pack('<I', v)
    lo, hi = P.common; name = {a: n for n, a in sorted(wanted.items(), reverse=True)}; L = []
    at = sorted({lo} | {a[1] for a in wanted.values() if a[0] == 'DS' and lo <= a[1] < hi}) if lo < hi else []
    for v, e in zip(at, at[1:] + [hi]): L.append((name.get(('DS', v), f'_g_{v:04X}'), b'\x62' + size(e - v)))
    F = sorted(getattr(P, 'far_common', ()), reverse=True); low, top = P.far_room()
    if F and F[-1] > low: F.append(low)                         # ones that nothing uses, below the last that something does
    for p, e in zip(F, [top] + [16 * x for x in F]): L.append((name.get((p, 0), P.far_name(p)), b'\x61' + size(e - p * 16) + b'\x01'))
    if not L: return None
    recs = [make_record(0xB0, b''.join(nm(n) + b'\0' + x for n, x in L[k:k + 20])) for k in range(0, len(L), 20)]
    return b''.join([make_record(0x80, nm('COMMON')), make_record(0x96, nm('')), *recs, make_record(0x8A, b'\0')]), {n for n, _ in L}


def tail(P, wanted):
    """(an object, its bytes) of what the program has in DGROUP behind the stack: data in a class that C0 does not
    know (another language's CONST). None if there is none"""
    k = next(g[2] for g in P.libmods[0][3]['segs'] if g and g[0] == '_STACK'); at = (P.stack_at if P.huge else P.bss_end + 15 & ~15) + k; body = P.image[P.dg + at:]
    # with overlays the image holds the stack, and a module of the library can make it longer (the emulator's): the linker's table has its end
    if getattr(P, 'flat', None) and P.flat['ends'].get(P.flat['stack'], 0) - P.dg > at: at = P.flat['ends'][P.flat['stack']] - P.dg; body = P.image[P.dg + at:]
    if P.bss_end >= 0x10000 or not body or P.dg + at >= P.table.length and not getattr(P, 'flat', None): return None          # (or no more than an unpacker's zeros)
    fx = {a - P.dg - at: (2, True, (1, 1), (1, 1)) for a, v in P.rel.items() if a >= P.dg + at and v == P.r.dgroup}; b = bytearray(body)
    for a in fx: b[a:a + 2] = b'\0\0'
    return objwrite.write('TAIL', [(2, 'TAIL', 'CONST', bytes(b))], [('DGROUP', [1])], [], [(1, 1, [(n, a[1] - at) for n, a in wanted.items() if a[0] == 'DS' and a[1] >= at])], {1: fx}), len(body)


def place_of(P, n):
    a, b = P.given[n].split(':'); return 'DS' if a == 'DS' else int(a, 16), int(b, 16)


def far_pointers(P, p, lo, hi):
    """{where its second word is: (name, how far behind it)} of the far pointers in the far variables at the paragraph p, whose bytes are lo..hi. In C's
    data a relocated word is always the second of one. As a number the first would be wrong once what it points into has moved. A segment of code
    that something reaches as data has relocated words too, behind an instruction's first byte (`mov ax,DGROUP`): one that is no pointer to a variable or
    a function of the program says that the segment is not only variables, and nothing in it is taken for a pointer"""
    out = {}
    if p not in getattr(P, 'far_vars', ()): return out
    # (in huge each file's data are in a segment of their own, and the analysis has one space for them all)
    data = P.data_paras if P.huge else {P.r.dgroup}
    for at, v in P.rel.items():
        if not lo <= at < hi: continue
        w = struct.unpack_from('<H', P.image, at - 2)[0]; to = v * 16 + w
        if at - 2 < lo or at + 2 > hi or 0xB8 <= w >> 8 <= 0xBF or w >> 8 == 0x9A: return {}
        if P.huge and v in data: w = P.virtual(v, w)
        if v in data and P.mine(w): out[at] = 'data', w
        elif v not in data and (to in P.at or P.far_code and to in P.lib): out[at] = 'code', to
        elif v not in P.far_vars: return {}
    return {at: P.var(w) if k == 'data' else (P.func(w), 0) for at, (k, w) in out.items()}


def segments(P, wanted, unnamed=0):
    """(an object, its bytes) of what the program has in segments of its own behind the library's code or, with an
    emulator, behind that: other languages' code, far variables. Only a relocated word tells one segment from the
    next. As it is, with the relocated words and the names that others use. None if there is none. unnamed: the
    paragraphs before the first that a relocated word names, and the program's too (lost())"""
    # the start-up names what comes behind them: its own segments, and DGROUP. The library can have segments too
    # (the emulator), which the linker brings: the program's are those its files and their data reach
    lo = -(-P.text_end // 16); hi = min(v for a, v in P.rel.items() if a < P.libspans[0][1] and v >= lo); V = sorted({v for v in P.rel.values() if lo <= v < hi}); emulator = P.emulator()
    first, last = P.code_span(); end = lambda p: next((v for v in V if v > p), hi); man = [(x, x + v[0]) for x, v in P.libmods.items() if v[1].startswith('OVERLAY.LIB:')]             # the overlay manager lies among the files, and names its own segments
    new = {v for a, v in P.rel.items() if first <= a < last and not any(x <= a < y for x, y in man) or P.c0_data <= a - P.dg < P.lib_data} & set(V); S = set()
    while new: S |= new; new = {v for a, v in P.rel.items() if any(p * 16 <= a < end(p) * 16 for p in new)} & set(V) - S
    S = sorted(S)
    if not S and unnamed: S = [hi]                                 # none is named: they end where the start-up's begin
    if S and unnamed: S = [S[0] - unnamed, *(p for p in S if p < hi)]; V = sorted({*V, S[0]}); lo = S[0]
    if not S: return None
    # between the first and the last nothing of the library's: it comes before (the emulator's code) or has no byte
    V = [v for v in V if v >= S[0]]; hi = end(S[-1])
    if S != V[:len(S)] or S[0] != lo and not any(e < S[0] * 16 for e in emulator): return None
    behind = any(e < S[0] * 16 for e in emulator); cls = 'FAR_DATA' if behind or P.far_code else 'CODE'
    # the first may begin in the paragraph where the library's code ends
    at0 = max([S[0] * 16] + [b for b in [last, *(b for _, b in P.libspans)] if S[0] * 16 < b < S[0] * 16 + 16])
    P.far_spans = {f'S{p:04X}': (at0 if p == S[0] else p * 16, p) for p in S}
    num = {0: 1, **{p: k + 2 for k, p in enumerate(S)}}; ends = [*S[1:], hi]; segs = [(1, '_TEXT', 'CODE', b'')]; fx = {k + 1: {} for k in range(len(S) + 2)}; pubs = []; ext = []
    for p, e in zip(S, ends):
        o = at0 if p == S[0] else p * 16; body = bytearray(P.image[o:min(e * 16, P.flat['ends'].get(p, e * 16) if getattr(P, 'flat', None) else e * 16)]); k = num[p]
        far_ones = far_pointers(P, p, o, o + len(body))
        for at, v in P.rel.items():
            if not o <= at < o + len(body): continue
            if at in far_ones:
                n, off = far_ones[at]; wanted.setdefault(n, place_of(P, n))
                if n not in ext: ext.append(n)
                fx[k][at - 2 - o] = (3, True, (1, 1) if v == P.r.dgroup else (5, None), (2, ext.index(n) + 1)); body[at - 2 - o:at + 2 - o] = struct.pack('<HH', off, 0); continue
            if v == P.r.dgroup: t = (1, 1)
            elif v in num and not (v == 0 and P.far_code): t = (0, num[v])
            else:
                n = seg(v); wanted.setdefault(n, (v, 0))
                if n not in ext: ext.append(n)
                t = (2, ext.index(n) + 1)
            fx[k][at - o] = (2, True, (1, 1) if t == (1, 1) else (5, None), t); body[at - o:at - o + 2] = b'\0\0'
        segs.append((1 if o % 16 else 3, f'S{p:04X}', cls, bytes(body))); wanted.setdefault(far(p), (p, 0)); L = [(n, a[1] - (o - p * 16) & 0xFFFF) for n, a in wanted.items() if a[0] == p]
        pubs.append((0, k, L))
    segs.append((2, '_DATA', 'DATA', b''))
    spans = [(num[p], at0 if p == S[0] else p * 16, e * 16) for p, e in zip(S, ends)]
    return objwrite.write('SEGMENTS', segs, [('DGROUP', [len(segs)])], ext, pubs, fx, placed(P, spans)), hi * 16 - at0


def around(P, objs):
    """the program's objects with those of the toolchain that are in no library, each at its side"""
    return [P.r.lib_file(n) for n, first in P.linked_objs if first] + objs + [P.r.lib_file(n) for n, first in P.linked_objs if not first]


def options(P):
    """the linker's switches: the project's; and /i when the image holds the uninitialised data, as one linked for the
    debugger (/v) does"""
    o = P.r.link_opts(); whole = P.table.length > P.dg + P.stack_at if P.huge else P.table.length >= P.dg + P.bss_end > P.dg + P.bss_start
    return o + ' /i' if whole and 'slashi' in P.rules and '/i' not in o.lower() and not P.flat else o       # with /o the block is behind them: they are in the image whatever the switch

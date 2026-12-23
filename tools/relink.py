"""Link a recovered program again and compare it with its EXE, for tools/exe2c.py's step `link`.

What goes to TLINK, in the EXE's order:

- the start-up module, and what the linker takes out of the toolchain's libraries by itself
- each file that is right as a whole (wholefile.py): its C, compiled
- for each other file an object with the EXE's own bytes: *copied*. An equal EXE made of them proves
  nothing, so their bytes are counted, and the count is given with every comparison
- the code between two files that is no C file's (`G`...), and that in segments of its own behind the
  library's (SEGMENTS): copied too
- NAMES.OBJ, no bytes: the addresses of the library's variables and functions that something of the program
  uses and no public of the library names. They are numbers from the EXE, said as such

The control changes one thing at a time in the C of a file that is right (a constant, two variables of one
type, an initial value), links again, and wants to see the difference."""
import json, os, re, shutil, struct
import exediff, exeobj, fixups as omffix, objwrite, rebuild
from context_omf import make_record

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
nm = lambda n: bytes([len(n)]) + n.encode('latin1')
seg = lambda p: f'_seg_{p:04X}'                          # as exeobj.py names a segment nothing else names


def names_object(rows, ask=()):
    """an object with nothing but absolute names, rows [(name, paragraph, offset)], and externals, ask"""
    out = [make_record(0x80, nm('NAMES')), make_record(0x96, nm(''))] + [make_record(0x8C, b''.join(nm(n) + b'\0' for n in ask[k:k + 20])) for k in range(0, len(ask), 20)]
    for n, p, o in rows: out.append(make_record(0x90, b'\0\0' + struct.pack('<H', p) + nm(n) + struct.pack('<HB', o, 0)))
    return b''.join(out + [make_record(0x8A, b'\0')])


def unrelocated(P, lo, hi, o=None):
    """the EXE's relocated words in the code [lo, hi) that no fixup of the object o makes: [(place, paragraph)]"""
    has = {lo + f['off'] + (2 if f['loc'] == 3 else 0) for f in o['fixups'] if o['segs'][f['seg']][1] == 'CODE' and f['loc'] in (2, 3)} if o else set()
    return [(a, v) for a, v in sorted(P.rel.items()) if lo <= a < hi and a not in has]


def copied(P, m, wanted):
    """the object of module m with the EXE's bytes, and the names of `wanted` (a string another file seems to use)"""
    code = [r for r in P.refs if P.at[r.fn].module is m]; b = P.module_object(m, code, [r for r in P.dref if m.data[0] <= r.at - P.dg < m.data[1]])
    # a relocated word in code that no function was found in is a segment's all the same
    lost = unrelocated(P, m.start, m.end, omffix.fixups(b))
    if lost: b = P.module_object(m, code + [exeobj.Ref(at, v, 'seg', 'seg', True, 'relocated', None, at, loc=2) for at, v in lost], [r for r in P.dref if m.data[0] <= r.at - P.dg < m.data[1]])
    return named(P, m, b, wanted)


def named(P, m, b, wanted):
    """the object b of module m with those names among `wanted` too that lie in it and that it does not have: one
    more name for a place, no byte"""
    o = omffix.fixups(b); more = {}; at = {n: next((k for k, g in enumerate(o['segs']) if g and (g[0] == n or n == 'CODE' and P.cfg.is_code_class(g[1]))), None) for n in ('CODE', '_DATA', '_BSS')}
    for n, a in wanted.items():
        if n in o['pubs']: continue
        if a[0] == 'DS' and m.data[0] <= a[1] < m.data[1]: more.setdefault(at['_DATA'], []).append((n, a[1] - m.data[0]))
        elif a[0] == 'DS' and m.bss[0] <= a[1] < m.bss[1]: more.setdefault(at['_BSS'], []).append((n, a[1] - m.bss[0]))
        elif a[0] != 'DS' and m.start <= a[0] * 16 + a[1] < m.end: more.setdefault(at['CODE'], []).append((n, a[0] * 16 + a[1] - m.start))
    end = make_record(0x8A, b'\0'); extra = b''.join(make_record(0x90, bytes([k != at['CODE'], k]) + b''.join(nm(n) + struct.pack('<HB', a, 0) for n, a in L[q:q + 20])) for k, L in more.items() if k for q in range(0, len(L), 20))
    if not b.endswith(end): return b
    # the publics go before the data they do not depend on: any place before the end will do
    return b[:-len(end)] + extra + end


def between(P, lo, hi, wanted):
    """the code [lo, hi) that is no file's, as it is"""
    body = bytearray(P.image[lo:hi]); pubs = [(n, a[0] * 16 + a[1] - lo) for n, a in wanted.items() if a[0] != 'DS' and lo <= a[0] * 16 + a[1] < hi]
    ext = []; fx = {}
    for at, v in unrelocated(P, lo, hi):
        if v not in (0, P.r.dgroup) and seg(v) not in ext: ext.append(seg(v))
        fx[at - lo] = (2, True, (1, 1), (1, 1)) if v == P.r.dgroup else (2, True, (5, None), (2, ext.index(seg(v)) + 1) if v else (0, 1)); body[at - lo:at - lo + 2] = b'\0\0'
    return objwrite.write('GAP', [(1, '_TEXT', 'CODE', bytes(body)), (2, '_DATA', 'DATA', b'')], [('DGROUP', [2])], ext, [(0, 1, pubs)], {1: fx, 2: {}})


def segments(P, wanted):
    """(an object, its bytes) of the code in segments of its own behind the library's, where near code has only
    other languages' and nothing but a relocated word tells one segment from the next: as it is, with the
    relocated words and the names that others use. None if there is none"""
    # the start-up names what comes behind them: its own segments, and DGROUP. The library can have segments too
    # (the emulator), which the linker brings: the program's are those its files and their data reach
    lo = P.text_end // 16; hi = min(v for a, v in P.rel.items() if a < P.libspans[0][1] and v >= lo); V = sorted({v for v in P.rel.values() if lo <= v < hi})
    end = lambda p: next((v for v in V if v > p), hi); new = {v for a, v in P.rel.items() if P.mods[0].start <= a < P.mods[-1].end or P.c0_data <= a - P.dg < P.lib_data} & set(V); S = set()
    while new: S |= new; new = {v for a, v in P.rel.items() if any(p * 16 <= a < end(p) * 16 for p in new)} & set(V) - S
    S = sorted(S); hi = end(S[-1]) if S else hi
    if P.far_code or not S or S != V[:len(S)] or S[0] != lo: return None
    # the first may begin in the paragraph where the library's code ends
    at0 = max([lo * 16] + [b for _, b in P.libspans if lo * 16 < b < lo * 16 + 16])
    num = {0: 1, **{p: k + 2 for k, p in enumerate(S)}}; ends = [*S[1:], hi]; segs = [(1, '_TEXT', 'CODE', b'')]; fx = {k + 1: {} for k in range(len(S) + 2)}; pubs = []
    for p, e in zip(S, ends):
        o = at0 if p == lo else p * 16; body = bytearray(P.image[o:e * 16]); k = num[p]
        for at, v in P.rel.items():
            if not o <= at < e * 16 or v not in num and v != P.r.dgroup: continue
            fx[k][at - o] = (2, True, (1, 1), (1, 1)) if v == P.r.dgroup else (2, True, (5, None), (0, num[v])); body[at - o:at - o + 2] = b'\0\0'
        segs.append((1 if o % 16 else 3, f'S{p:04X}', 'CODE', bytes(body))); L = [(n, a[1] - (o - p * 16) & 0xFFFF) for n, a in wanted.items() if a[0] == p]
        if L: pubs.append((0, k, L))
    segs.append((2, '_DATA', 'DATA', b''))
    return objwrite.write('SEGMENTS', segs, [('DGROUP', [len(segs)])], [], pubs, fx), hi * 16 - at0


def plan(P, files, out, replace={}):
    """writes the objects into out; [(stem, kind, bytes of code, bytes of data)] in the link's order.
    replace: {module: an object to use for its C's}"""
    right = {e['name'] for e in files if e['exe'] == 'equal'}; objs = {m.name: replace.get(m.name) or open(os.path.join(P.out, 'files', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name in right}
    addr = {}
    for n, a in P.given.items(): p, o = a.split(':'); addr[n] = ('DS' if p == 'DS' else int(p, 16), int(o, 16))
    rec = {m.name: open(os.path.join(P.out, 'objects', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name not in right}
    used = {n for b in [*objs.values(), *rec.values()] for o in [omffix.fixups(b)] for n in {o['ext'][f['target'][1]] for f in o['fixups'] if f['target'][0] == 2}}
    wanted = {n: addr[n] for n in used if n in addr} | ({} if P.far_code else {seg(v): (v, 0) for a, v in P.rel.items() if P.mods[0].start <= a < P.mods[-1].end and v not in (0, P.r.dgroup)}); rows = []; have = set(); prev = None
    for m in P.mods:
        if prev is not None and m.start > prev and not P.far_code:
            b = between(P, prev, m.start, wanted); st = f'G{prev:04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(b); rows.append((st, 'between', m.start - prev, 0)); have |= set(omffix.fixups(b)['pubs'])
        b = named(P, m, objs[m.name], wanted) if m.name in objs else copied(P, m, wanted); open(os.path.join(out, m.name + '.OBJ'), 'wb').write(b); have |= set(omffix.fixups(b)['pubs'])
        rows.append((m.name, 'C' if m.name in right else 'copied', m.end - m.start, m.data[1] - m.data[0])); prev = m.end
    b = segments(P, wanted)
    if b: open(os.path.join(out, 'SEGMENTS.OBJ'), 'wb').write(b[0]); have |= set(omffix.fixups(b[0])['pubs']); rows.append(('SEGMENTS', 'between', b[1], 0))
    # what neither they nor the library's publics name
    import omf
    lib = set()
    for name in libraries(P) + [P.r.startup()]:
        d = open(P.r.lib_file(name), 'rb').read()
        lib |= publics(d)
    left = sorted(n for n in wanted if n not in have and n not in lib); base = [(n, P.r.dgroup if wanted[n][0] == 'DS' else wanted[n][0], wanted[n][1]) for n in left]
    # copied bytes do not say every name the original object asked the library for (`main` with parameters asks
    # for the arguments' set-up): each of its modules in the EXE is asked for
    ask = sorted({n for what, o in ((v[1], v[3]) for a, v in P.libmods.items() if a) for n in sorted(o['pubs'])[:1] if '@' not in n[:1]}) if len(right) < len(P.mods) else []
    if base or ask: open(os.path.join(out, 'NAMES.OBJ'), 'wb').write(names_object(base, ask)); rows.append(('NAMES', 'names', 0, 0))
    return rows, left


def publics(d):
    """every public of an object, or of a library's modules"""
    import omf
    if d[0] != 0xF0: return set(omf.publics(d))
    out = set(); page = W(d, 1) + 3; p = page
    while p < len(d) and d[p] == 0x80: end = omf.module_masked(d, p)[4]; out |= set(omf.publics(d[p:end])); p = ((end + page - 1) // page) * page
    return out


def libraries(P):
    """the libraries whose modules are in the EXE, in the order the linker took them"""
    out = []
    for off, (size, what, segs, o) in sorted(P.libmods.items()):
        lib = what.split(':')[0]
        if ':' in what and lib not in out: out.append(lib)
    c = f'C{P.model.upper()}.LIB'; return [x for x in out if x != c] + [c]


def compare(P, exe, rows):
    """{region: bytes that differ}, and what else the two EXEs do not have in common"""
    a, b = P.cfg.exe, exe; pa, pb = exediff.parse(a), exediff.parse(b); ia, ib = a[pa['hdr']:pa['end']], b[pb['hdr']:pb['end']]; out = {}
    spans = [(m.start, m.end, m.name) for m in P.mods] + [(P.dg + m.data[0], P.dg + m.data[1], m.name) for m in P.mods]
    for lo, hi in exediff.runs(ia, ib, 0, max(len(ia), len(ib))):
        for x in range(lo, hi):
            k = next((n for s, e, n in spans if s <= x < e), 'the library or the start-up'); out[k] = out.get(k, 0) + 1
    ra, rb = ([s * 16 + o for o, s in p['rel']] for p in (pa, pb))
    return dict(equal=a == b, image=len(ia), linked=len(ib), differ=out, header=[k for k in range(14) if pa['h'][k] != pb['h'][k]], relocations='the same' if ra == rb else 'another order' if sorted(ra) == sorted(rb) else f'{len(set(ra) - set(rb))} missing, {len(set(rb) - set(ra))} more')


def link(P, files, where, replace={}):
    """(the comparison, the plan) of one link in directory `where`; the comparison None, with the errors, if it failed"""
    shutil.rmtree(where, ignore_errors=True); os.makedirs(where); rows, left = plan(P, files, where, replace)
    objs = [P.r.lib_file(P.r.startup())] + [os.path.join(where, r[0] + '.OBJ') for r in rows]; P.r.link_errors = []
    rc, errs = P.r.tlink(objs, os.path.join(where, 'run'), 'PROG', libraries(P), P.r.link_opts()); exe = os.path.join(where, 'run', 'PROG.EXE')
    if errs or not os.path.exists(exe): return None, rows, left, errs or [f'TLINK gave no EXE (exit {rc})']
    c = compare(P, open(exe, 'rb').read(), rows)
    # an EXE that was packed and unpacked has its relocations sorted and a header that no linker wrote
    if not c['equal'] and not c['differ'] and c['image'] == c['linked'] and 'missing' not in c['relocations']:
        try: c['restyled'] = rebuild.restyle_header(open(exe, 'rb').read(), P.cfg.exe, exe); c['equal'] = open(exe, 'rb').read() == P.cfg.exe
        except SystemExit: pass
    return c, rows, left, []


def faults(P, files):
    """yields (what, module, text): one change each in the C of a file that is right: a constant of the code, two
    variables of one type used each in the other's place, an initial value. More than one of a kind: the
    first may not compile, or be the same program (`x < 1`, `x <= 0`)"""
    for e in files:
        if e['exe'] != 'equal': continue
        t = open(os.path.join(P.out, 'files', e['name'] + '.C'), encoding='latin1').read(); body = t.find('\n{\n')
        if body < 0: continue
        n = e['name']
        for m in re.finditer(r'(?<=[=<>+,(] )(\d+)(?=[;,) ])', t[body:]): yield 'constant', n, t[:body + m.start()] + str(int(m.group(1)) + 1) + t[body + m.end():]
        kinds = {}
        for m in re.finditer(r'^(?:extern )?((?:unsigned |signed )?(?:int|char|long)) (g_[0-9A-F]{4});', t, re.M):
            if re.search(rf'\b{m.group(2)}\b', t[body:]): kinds.setdefault(m.group(1), []).append(m.group(2))
        for v in kinds.values():
            for p in zip(v, v[1:]): w = dict(zip(p, p[::-1])); yield 'variables', n, t[:body] + re.sub(r'\bg_[0-9A-F]{4}\b', lambda m: w.get(m.group(0), m.group(0)), t[body:])
        for m in re.finditer(r'^[^\n(]*\bg_[0-9A-F]{4}(?:\[\d*\])* = \{?(\d+)', t, re.M): yield 'value', n, t[:m.start(1)] + str(int(m.group(1)) ^ 1) + t[m.end(1):]


def content(objb):
    """what an object gives the linker: not the times in its comments"""
    o = omffix.fixups(objb); return o['segs'], {k: bytes(v) for k, v in o['data'].items()}, o['pubs'], [(f, o['ext'][f['target'][1]] if f['target'][0] == 2 else '') for f in o['fixups']]

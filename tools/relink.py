"""Link a recovered program again and compare it with its EXE, for tools/exe2c.py's step `link`.

What goes to TLINK, in the EXE's order:

- the start-up module, and what the linker takes out of the toolchain's libraries by itself
- each file that is right as a whole (wholefile.py): its C, compiled
- for each other file an object with the EXE's own bytes: *copied*. An equal EXE made of them proves
  nothing, so their bytes are counted, and the count is given with every comparison
- the code between two files that is no C file's (`G`...): copied too
- NAMES.OBJ, no bytes: the addresses of the library's variables and functions that something of the program
  uses and no public of the library names. They are numbers from the EXE, said as such

The control changes one thing at a time in the C of a file that is right (a constant, two variables of one
type, an initial value), links again, and wants to see the difference."""
import json, os, re, shutil, struct
import exediff, fixups as omffix, objwrite
from context_omf import make_record

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
nm = lambda n: bytes([len(n)]) + n.encode('latin1')


def names_object(rows, ask=()):
    """an object with nothing but absolute names, rows [(name, paragraph, offset)], and externals, ask"""
    out = [make_record(0x80, nm('NAMES')), make_record(0x96, nm(''))] + [make_record(0x8C, b''.join(nm(n) + b'\0' for n in ask[k:k + 20])) for k in range(0, len(ask), 20)]
    for n, p, o in rows: out.append(make_record(0x90, b'\0\0' + struct.pack('<H', p) + nm(n) + struct.pack('<HB', o, 0)))
    return b''.join(out + [make_record(0x8A, b'\0')])


def copied(P, m, wanted):
    """the object of module m with the EXE's bytes, and the names among `wanted` that lie in it and that the
    recovered object does not have (a string another file seems to use)"""
    code = [r for r in P.refs if P.at[r.fn].module is m]; b = P.module_object(m, code, [r for r in P.dref if m.data[0] <= r.at - P.dg < m.data[1]])
    o = omffix.fixups(b); more = {1: [], 2: [], 3: []}
    for n, a in wanted.items():
        if n in o['pubs']: continue
        if a[0] == 'DS' and m.data[0] <= a[1] < m.data[1]: more[2].append((n, a[1] - m.data[0]))
        elif a[0] == 'DS' and m.bss[0] <= a[1] < m.bss[1]: more[3].append((n, a[1] - m.bss[0]))
        elif a[0] != 'DS' and m.start <= a[0] * 16 + a[1] < m.end: more[1].append((n, a[0] * 16 + a[1] - m.start))
    end = make_record(0x8A, b'\0'); extra = b''.join(make_record(0x90, bytes([k > 1, k]) + b''.join(nm(n) + struct.pack('<HB', a, 0) for n, a in L[q:q + 20])) for k, L in more.items() for q in range(0, len(L), 20))
    # the publics go before the data they do not depend on: any place before the end will do
    return b[:-len(end)] + extra + end


def between(P, lo, hi, wanted):
    """the code [lo, hi) that is no file's, as it is"""
    seg = P.para(lo); body = P.image[lo:hi]; pubs = [(n, a[0] * 16 + a[1] - lo) for n, a in wanted.items() if a[0] != 'DS' and lo <= a[0] * 16 + a[1] < hi]
    ext = []; fx = {1: {}}
    return objwrite.write('GAP', [(1, '_TEXT', 'CODE', body)], [], ext, [(0, 1, pubs)], fx)


def plan(P, files, out, replace={}):
    """writes the objects into out; [(stem, kind, bytes of code, bytes of data)] in the link's order.
    replace: {module: an object to use for its C's}"""
    right = {e['name'] for e in files if e['exe'] == 'equal'}; objs = {m.name: replace.get(m.name) or open(os.path.join(P.out, 'files', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name in right}
    addr = {}
    for n, a in P.given.items(): p, o = a.split(':'); addr[n] = ('DS' if p == 'DS' else int(p, 16), int(o, 16))
    rec = {m.name: open(os.path.join(P.out, 'objects', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name not in right}
    used = {n for b in [*objs.values(), *rec.values()] for o in [omffix.fixups(b)] for n in {o['ext'][f['target'][1]] for f in o['fixups'] if f['target'][0] == 2}}
    wanted = {n: addr[n] for n in used if n in addr}; rows = []; have = set(); prev = None
    for m in P.mods:
        if prev is not None and m.start > prev and not P.far_code:
            b = between(P, prev, m.start, wanted); st = f'G{prev:04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(b); rows.append((st, 'between', m.start - prev, 0)); have |= set(omffix.fixups(b)['pubs'])
        b = objs.get(m.name) or copied(P, m, wanted); open(os.path.join(out, m.name + '.OBJ'), 'wb').write(b); have |= set(omffix.fixups(b)['pubs'])
        rows.append((m.name, 'C' if m.name in right else 'copied', m.end - m.start, m.data[1] - m.data[0])); prev = m.end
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
    return compare(P, open(exe, 'rb').read(), rows), rows, left, []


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

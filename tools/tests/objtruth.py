"""Compare the objects tools/exeobj.py recovered from an EXE with the ones the compiler wrote (a
helper of test_exeobj.py, and a program of its own):

    python3 tools/tests/objtruth.py RECOVERED TRUE [--list]

RECOVERED is exeobj.py's output directory. TRUE holds, for a program built from known sources: the
modules' .OBJ files, the .ASM of each (`TCC -S`, which says where a file's strings begin: an object
does not), the linker's detailed map P.MAP and P.EXE. A fixup is found when the recovered objects have
one of the same kind at the same place of the EXE; what it points to is the value there, so what
can still be wrong is the kind of thing (code or data) and the name. Counts, not a verdict."""
import glob, json, os, re, struct, sys
from collections import Counter
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(here, '..'))
import fixups, omf, rebuild


def strings_of(asm):
    """({offsets in the pool that the file refers to}, size of the pool) from TCC's assembly output"""
    t = asm.decode('latin1'); refs = {int(x or 0) for x in re.findall(r's@(?:\+(\d+))?(?![\w@])(?!\s+label)', t.replace('s@\tlabel', ''))}
    m = re.search(r'^s@\s+label\s+byte\s*\n(.*?)^\w*_DATA\s+ends', t, re.S | re.M); n = 0
    for l in (m.group(1).split('\n') if m else []):
        k = re.match(r"\s*db\s+(.*?)\s*$", l)
        if not k: continue
        v = k.group(1)
        if v[0] in '\'"': n += len(v[1:-1].replace("''", "'"))
        elif 'dup' in v: n += int(v.split()[0])
        else: n += 1
    return refs, n


# what the stack check compares SP with: its fixup has the target's frame, as a function's has
DATA = {'___brklvl', '__stklen', '___STKLEN'}


def behind(rd):
    """where the overlays' code was read that goes in front of no file of the root (overlays.tsv of the recovery)"""
    return int(re.search(r", at ([0-9A-F]+)\n# stub", open(os.path.join(rd, 'overlays.tsv')).read()).group(1), 16)


def before(rd):
    """where each overlay's code was read (overlays.tsv of the recovery): in front of which place of the EXE, or None"""
    return [None if l.split('\t')[4] == '-' else int(l.split('\t')[4], 16) for l in open(os.path.join(rd, 'overlays.tsv')).read().splitlines() if not l.startswith('#')]


def own_data(o, i):
    """is segment i of the object the file's data, in no group: huge's FILE_DATA?"""
    g = o['segs'][i]; return bool(g) and g[1] == 'DATA' and g[0] != '_DATA' and g[0].endswith('_DATA') and not any(i in x[1] for x in o['groups'] if x)


def true_program(d, rd=None):
    """{'fix': {image address: (kind, space)}, 'near': {calls the compiler resolved}, strings, variables, spans}"""
    M = rebuild.read_map(os.path.join(d, 'P.MAP')); place = {}
    # an EXE with overlays that was read with their code inside the image (rd has overlays.tsv): the map's places, laid out so
    if rd and os.path.exists(os.path.join(rd, 'overlays.tsv')):
        import ovlflat
        e = open(os.path.join(d, 'P.EXE'), 'rb').read(); f = ovlflat.flat(e, before(rd), behind(rd))[1]; hdr = struct.unpack_from('<H', e, 8)[0] * 16; ov = {off - hdr: q * 16 for _, q, _, off, _ in f['overlays']}
        to = lambda a: ov[a] if a in ov else ovlflat.to(f, a)
        M = [(to(para * 16 + off) >> 4, to(para * 16 + off) & 15, n, cls, seg, mod) for para, off, n, cls, seg, mod in M]
    for para, off, n, cls, seg, mod in M:
        if cls != 'STUBSEG': place.setdefault((os.path.splitext(mod)[0].upper(), seg), (para * 16 + off, n))
    dg = next(p for p, o, n, c, g, m in M if g == '_DATA') * 16
    T = dict(fix={}, numbers=set(), strings=set(), vars={}, spans=[], dg=dg, publics={}, parts={}); named = []; reached = []; common = set()
    for p in sorted(glob.glob(os.path.join(d, '*.OBJ'))):
        st = os.path.splitext(os.path.basename(p))[0]; b = open(p, 'rb').read(); o = fixups.fixups(b)
        at = {i: place[(st, g[0])][0] for i, g in enumerate(o['segs']) if g and (st, g[0]) in place}
        code = next(i for i, g in enumerate(o['segs']) if g and g[1] == 'CODE'); T['spans'].append((at[code], at[code] + o['segs'][code][2], st))
        far = {i for i in range(1, len(o['segs'])) if own_data(o, i)}          # huge: the data are reached as far as code is, and the target tells them apart
        for f in o['fixups']:
            m, t = f['target']; a = at[f['seg']] + f['off']
            if far and f['rel'] and m == 0: T['fix'][a] = f['loc'], 'data' if t in far else 'code'; continue
            if far and f['rel'] and m == 2: named.append((a, f['loc'], o['ext'][t])); common |= set(o['common']); continue
            if f['loc'] == 3: sp = 'data' if f['frame'][0] == 1 else 'code'
            elif not f['rel']: sp = 'call'
            else: sp = 'data' if f['frame'][0] == 1 or m == 2 and o['ext'][t] in DATA else 'code'
            T['fix'][a] = (f['loc'], sp)
            if m == 2 and f['rel'] and f['loc'] != 3 and sp == 'code': reached.append((a, f['loc'], o['ext'][t]))         # a variable of DGROUP can be reached by its segment
        di = next((i for i, g in enumerate(o['segs']) if g and (g[0] == '_DATA' or i in far)), None)
        # the file's parts of _DATA and _BSS, by the function it begins with
        T['parts'][at[code]] = {k: next(((at[i] - dg, at[i] - dg + g[2]) for i, g in enumerate(o['segs']) if g and (g[0] == k or k == '_DATA' and i in far) and g[2] and i in at), None) for k in ('_DATA', '_BSS')}
        for n, (g, a) in o['pubs'].items():
            T['publics'][n] = at[g] + a
            if g != code: T['vars'][at[g] + a - dg] = n
        asm = os.path.join(d, st + '.ASM')
        if os.path.exists(asm) and di:
            refs, n = strings_of(open(asm, 'rb').read()); pool = at[di] + o['segs'][di][2] - n - dg
            fl = {int(x or 0) for x in re.findall(r'\bf(?:ld|add|subr?|mul|divr?|comp?)\s+[dqt]\w* ptr (?:DGROUP:)?s@(?:\+(\d+))?(?![\w@])', open(asm, encoding='latin1').read(), re.I)}
            T['strings'] |= {pool + r for r in refs - fl if r < n}; T['numbers'] |= {pool + r for r in fl if r < n}
            T.setdefault('pools', []).append((pool, pool + n, st))
    # (an external of a huge object says nothing of what it is: another file's variable, or the library's, or else a function)
    data = {n for n, a in T['publics'].items() if a >= dg}; code = {n for n, a in T['publics'].items() if a < dg}
    for a, loc, n in reached:
        if n in data and T['publics'][n] - dg < 0x10000 and any(x <= T['publics'][n] - dg < y for p in T['parts'].values() for k, r in p.items() if r for x, y in [r]): T['fix'][a] = loc, 'data'
    for a, loc, n in named: T['fix'][a] = loc, 'data' if n in data | common or n not in code and loc != 3 and '@' not in n else 'code'
    T['spans'].sort(); return T


def recovered(d):
    R = dict(fix={}, near=set(), mods=[], names={}, strings=set(), vars=set(), values=set(), consts=set())
    S = [l.rstrip('\n').split('\t') for l in open(os.path.join(d, 'modules.tsv')) if l[0] != '#']
    import config
    dg = config.load(os.path.join(d, 'exhume.toml')).dgroup_para * 16
    known = {l.split('\t')[1] for l in open(os.path.join(d, 'names.tsv')) if l.rstrip('\n').endswith('\tfunction')}
    f = os.path.join(d, 'nocode.tsv'); more = [l.rstrip('\n').split('\t') for l in open(f) if l[0] != '#'] if os.path.exists(f) else []          # huge with overlays: files with no function
    for m in S + [[x[0], None, None, x[1]] for x in more]:
        o = fixups.fixups(open(os.path.join(d, 'objects', m[0] + '.OBJ'), 'rb').read()); base = {1: int(m[1] or '0', 16), 2: dg + int(m[3].split('-')[0], 16)}
        if m[1]: R['mods'].append((int(m[1], 16), int(m[2], 16) + 1, m))
        far = {i for i in range(1, len(o['segs'])) if own_data(o, i)}
        for f in o['fixups']:
            if far and f['rel']:
                k, t = f['target']; R['fix'][base[f['seg']] + f['off']] = f['loc'], 'data' if t in far and k == 0 or k == 2 and o['ext'][t][:3] == '_g_' or k == 2 and f['loc'] != 3 and o['ext'][t] not in known and '@' not in o['ext'][t] else 'code'; continue
            sp = 'call' if not f['rel'] else 'data' if f['frame'][0] == 1 or f['target'][0] == 2 and (o['ext'][f['target'][1]] in DATA or f['loc'] != 3 and o['ext'][f['target'][1]][:3] == '_g_') else 'code'
            R['fix'][base[f['seg']] + f['off']] = (f['loc'], sp)
    for l in open(os.path.join(d, 'names.tsv')):
        if l[0] == '#': continue
        a, n, k, what = l.rstrip('\n').split('\t')
        if a[:3] == 'DS:': (R['strings'] if what.startswith("string") else R['consts'] if what.startswith("constant") else R["values"] if what.startswith("values") else R['vars']).add(int(a[3:], 16))
    return R


def compare(rd, td, listing=False):
    T, R = true_program(td, rd), recovered(rd); c = Counter(); lost = []
    exe = open(os.path.join(td, 'P.EXE'), 'rb').read()
    if os.path.exists(os.path.join(rd, 'overlays.tsv')): import ovlflat; exe = ovlflat.flat(exe, before(rd), behind(rd))[0]
    img = exe[struct.unpack_from('<H', exe, 8)[0] * 16:]
    spans = T['spans']; mod = lambda a: next((n for x, y, n in spans if x <= a < y), None)
    rmod = lambda a: next((n for n, (x, y, _) in enumerate(R['mods']) if x <= a < y), None)
    for a, (loc, sp) in sorted(T['fix'].items()):
        got = R['fix'].get(a)
        if sp == 'call':
            if got: c['calls: found'] += 1
            else:
                t = (struct.unpack_from('<H', img, a)[0] + a + 2) & 0xFFFF
                k = 'calls: resolved inside, two files taken for one' if rmod(a) is not None and rmod(a) == rmod(t) else 'calls: missed'
                c[k] += 1; lost.append((a, k))
        elif got is None: c['fixups: missed'] += 1; lost.append((a, f'missed {sp}'))
        elif got == (loc, sp): c['fixups: found'] += 1
        else: c['fixups: of another kind'] += 1; lost.append((a, f'{got} for {(loc, sp)}'))
    for a, (loc, sp) in sorted(R['fix'].items()):
        if a in T['fix']: continue
        k = 'calls: to the linker, one file taken for two' if sp == 'call' else 'fixups: invented'
        c[k] += 1; lost.append((a, k))
    for v in sorted(T['numbers']):
        k = 'constants: found' if v in R['consts'] else 'constants: taken for variables'
        c[k] += 1; lost.append((T['dg'] + v, k)) if k != 'constants: found' else None
    for v in sorted(R['consts'] - T['numbers']): c['variables: taken for constants'] += 1; lost.append((T['dg'] + v, 'variables: taken for constants'))
    for v in sorted(T['strings']):
        k = 'strings: found' if v in R['strings'] else 'strings: taken for variables' if v in R['vars'] else 'strings: not seen'
        c[k] += 1
        if k != 'strings: found': lost.append((T['dg'] + v, k))
    pool = lambda v: any(a <= v < b for a, b, _ in T.get('pools', []))
    for v in sorted(R['strings']):
        if v not in T['strings']: k = 'variables: taken for strings' if not pool(v) else 'strings: inside another'; c[k] += 1; lost.append((T['dg'] + v, k))
    c['variables: told as such'] = sum(not pool(v) for v in R['vars'])
    starts, mine = {a for a, b, _ in spans}, {a for a, b, _ in R['mods']}
    c['modules: limits found'] = len(starts & mine); c['modules: limits missed'] = len(starts - mine); c['modules: limits invented'] = len(mine - starts)
    c['modules: missed, though said to be possible there'] = 0
    for a in starts - mine:
        if any(int(m[6].split('-')[0], 16) <= a <= int(m[6].split('-')[1], 16) for _, _, m in R['mods']): c['modules: missed, though said to be possible there'] += 1
    # each limit with the run of functions it is said to lie in, against the true ones, one for one
    free = sorted(starts - {min(starts)}); p = os.path.join(rd, 'limits.tsv'); rows = [l.rstrip('\n').split('\t') for l in open(p) if l[0] != '#'] if os.path.exists(p) else []
    for r in sorted((r for r in rows if r[3] != 'unknown'), key=lambda r: int(r[2], 16)):
        a, b = int(r[1], 16), int(r[2], 16); h = [x for x in free if a <= x <= b]
        c[f'limits: {r[3]}, ' + ('its range holds a true one' if h else 'its range holds none')] += 1
        if h: free.remove(int(r[0], 16) if int(r[0], 16) in h else h[0])
        else: lost.append((int(r[0], 16), 'limits: ' + r[3] + ', none there'))
    c['limits: true ones that nothing shows'] = len(free)
    c['limits: true ones where the stage says that none can be'] = sum(not any(int(r[1], 16) <= x <= int(r[2], 16) for r in rows) for x in free)
    # what data.tsv says of each file's data: where its parts begin, and which names another file uses
    p = os.path.join(rd, 'data.tsv'); at = {m[0]: a for a, b, m in R['mods']}; ends = {a: b for a, b, _ in R['mods']}
    for r in [l.rstrip('\n').split('\t') for l in open(p) if l[0] != '#'] if os.path.exists(p) else []:
        a = at[r[0]]
        if r[4] == 'part':
            part = T['parts'].get(a, {}).get(r[1]) if any(x == a for x, y, _ in spans) else None
            if not part: continue
            how, *run = r[6].split(';')[0].split()[1:]; x, y = (int(v, 16) for v in run[0].split('-')) if run else (int(r[2], 16),) * 2
            c[f'data: a part begins there: {how}, ' + ('right' if int(r[2], 16) == part[0] else 'not there, but in the range' if x <= part[0] <= y else 'wrong')] += 1
            if not x <= part[0] <= y: lost.append((T['dg'] + part[0], f'data: {r[0]} {r[1]} begins there, not {r[2]} ({how})'))
        elif r[6].startswith('public'): c['data: public, ' + ('right' if int(r[2], 16) in T['vars'] else 'inside another variable, or static')] += 1
    T['found'], R['lost'] = R, lost
    if listing:
        for a, k in lost: print(f'  {a:05X} {"DS:%04X" % (a - T["dg"]) if a >= T["dg"] else mod(a)} {k}  value {struct.unpack_from("<H", img, a)[0]:04X}' if a + 2 <= len(img) else '')
    return c, T, R


if __name__ == '__main__':
    c, T, R = compare(sys.argv[1], sys.argv[2], '--list' in sys.argv)
    for k, v in sorted(c.items()): print(f'{v:6d}  {k}')

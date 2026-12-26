"""Measure the rules of the stage exe2c: what a program's result is with some of them off, or with another value of
one of its numbers (rulebook.py has them all).

    python3 tools/sieve.py stage   --config TOML --out DIR [--truth DIR] [--without A,B] [--set X=N,Y=N] [STEP ...]
    python3 tools/sieve.py objects --config TOML --out DIR [--truth DIR] [--trials DIR] VARIANT ...
    python3 tools/sieve.py compare BASE.json OTHER.json [...]

`stage` runs the steps of exe2c.py and writes DIR/result.json: the functions that match, the files, the link, what
objtruth.py counts against the true objects (--truth), and the time. The decompiler, the judge and TLINK are asked
once for each question: their answers are kept in $SIEVE_CACHE by the content of everything they are given, with the
seconds each took the first time. A run with a rule off then costs what the rule changes. What a run takes from the
cache is counted in result.json, and `time` has the seconds as if nothing had been there.

`objects` runs the analysis alone for each VARIANT (`-`: nothing off; `cuts,pads`; `trial=80`; both kinds joined by
`,`) and says which of its products are not the same: before the trials of the switches, and again with the trials of
a run of `stage` (--trials: its output). A rule that changes neither changes nothing the decompiler is given.

`compare` prints what one result has and the other has not.

--closed A,B: files of the true program whose functions are counted and not named."""
import hashlib, json, os, pickle, shutil, sys, tempfile, time, zlib
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here); sys.path.insert(1, os.path.join(here, 'tests'))
import exe2c, exeobj, relink, typeflow
try: import rulebook
except ImportError: rulebook = None                             # the stage as it was before its rules had names

STEPS = ('objects', 'switches', 'decompile', 'judge', 'files', 'link', 'report')


# ---------------------------------------------------------------- the cache
def digest(*parts):
    h = hashlib.sha256()
    for p in parts:
        b = p if isinstance(p, bytes) else repr(p).encode(); h.update(b'%d:' % len(b)); h.update(b)
    return h.hexdigest()


class Cache:
    def __init__(s, root): s.root = root; s.hits = s.asked = 0
    def path(s, k): return os.path.join(s.root, k[:2], k)

    def get(s, k):
        s.asked += 1
        try: v = pickle.loads(zlib.decompress(open(s.path(k), 'rb').read()))
        except (OSError, EOFError, zlib.error): return None
        s.hits += 1; return v

    def put(s, k, v):
        p = s.path(k); os.makedirs(os.path.dirname(p), exist_ok=True); fd, t = tempfile.mkstemp(dir=os.path.dirname(p))
        with os.fdopen(fd, 'wb') as o: o.write(zlib.compress(pickle.dumps(v), 1))
        os.replace(t, p)


def untimed(d):
    """an object without the times the compiler writes in it (the comments E9)"""
    if d[:1] != b'\x80': return d
    o = b''; i = 0
    while i + 3 <= len(d):
        n = int.from_bytes(d[i + 1:i + 3], 'little'); r = d[i:i + 3 + n]; i += 3 + n
        o += r[:5] + b'TIME' + r[9:-1] if r[0] == 0x88 and r[4:5] == b'\xe9' else r
    return o


def _both(job):
    """one function by the decompiler: (key, (the dict exe2c._run gives, the packed result exe2c._alone gives))"""
    key, path, name, opts, budget = job; t0 = time.time(); blob = None
    try:
        r = exe2c._tool['d'].decompile(exe2c._object(path, opts, open(path, 'rb').read()), name, opts, budget)
        out = dict(verdict=r.verdict, text=r.text, score=r.score, why=list(r.why or []), gotos=r.gotos, compiles=r.compiles); blob = pickle.dumps(r)
    except Exception as x: out = dict(verdict='INCOMPLETE', text='', score=None, why=[f'the decompiler stopped: {type(x).__name__}: {x}'], gotos=0, compiles=0)
    out['seconds'] = time.time() - t0; return key, (out, blob)


# ---------------------------------------------------------------- the stage, asking the cache first
class Stage(exe2c.Stage):
    def __init__(s, *a, cache, controls=True, **k):
        super().__init__(*a, **k); s.cache = cache; s.spent = {}; s.jobs = {}; s.controls = controls; s.step = ''
        s.who = digest(*(open(os.path.join(s.decompiler, 'tools', f), 'rb').read() for f in sorted(os.listdir(os.path.join(s.decompiler, 'tools'))) if f.endswith('.py')))
        s.tlink = s.r.tlink; s.r.tlink = s.linked

    def given(s, path):
        """an object file with its two lists"""
        return open(path, 'rb').read(), *(open(f'{path[:-4]}.{x}').read() for x in ('strings', 'constants'))

    def count(s, seconds, n=1): s.spent[s.step] = s.spent.get(s.step, 0) + seconds; s.jobs[s.step] = s.jobs.get(s.step, 0) + n

    def pool(s, jobs, run=exe2c._run):
        if run is exe2c._join or not jobs: return super().pool(jobs, run)
        whole = run is exe2c._whole; seen = {}
        def key(j):
            if j[1] not in seen: seen[j[1]] = digest(*s.given(j[1]))
            if whole: return digest('whole', s.who, seen[j[1]], list(j[2]), j[3], *(x for n, b in sorted(j[4].items()) for x in (n, b or b'')), sorted(j[5].items()) if j[5] is not None else None)
            return digest('one', s.who, seen[j[1]], j[2], list(j[3]), j[4])
        K = {j[0]: key(j) for j in jobs}; got = {k: s.cache.get(c) for k, c in K.items()}; left = [j for j in jobs if got[j[0]] is None]
        new = super().pool(left, exe2c._whole if whole else _both)
        for k, v in new.items(): s.cache.put(K[k], v); got[k] = v
        for v in got.values(): s.count((v if whole else v[0])['seconds'])
        return got if whole else {k: v[1] if run is exe2c._alone else v[0] for k, v in got.items()}

    def judge(s, files, where=None):
        same = digest(*(open(os.path.join(s.out, f), 'rb').read() for f in ('symbols.tsv', 'constants.tsv')), s.P.model, s.P.cfg.exe, sorted(s.P.given))
        table = lambda p: os.path.join(s.out, 'targets', os.path.basename(p)[:-2] + '.tsv')
        K = {p: digest('judge', same, open(p, 'rb').read(), *(open(os.path.join(s.out, 'targets', f), 'rb').read() for f in s.tables(p))) for p in files}
        got = {p: s.cache.get(k) for p, k in K.items()}; left = [p for p in files if got[p] is None]; t0 = time.time(); new = super().judge(left, where); each = (time.time() - t0) / max(1, len(left))
        for p, v in new.items(): got[p] = v, each; s.cache.put(K[p], got[p])
        for v in got.values(): s.count(v[1])
        return {p: v[0] for p, v in got.items()}

    def tables(s, p):
        n = os.path.basename(p)[:-2]; return sorted(f for f in os.listdir(os.path.join(s.out, 'targets')) if f.split('.')[0] == n)

    def linked(s, objs, outdir, name, libs, opts, overlaid=()):
        # (the files that are overlaid are part of the link: nothing is added to the key of one that has none)
        k = digest('tlink', [os.path.basename(o) for o in objs], *(untimed(open(o, 'rb').read()) for o in objs), name, list(libs), opts, s.P.model, *(['overlaid', sorted(overlaid)] if overlaid else [])); v = s.cache.get(k); os.makedirs(outdir, exist_ok=True)
        if v is None:
            t0 = time.time(); r = s.tlink(objs, outdir, name, libs, opts, overlaid); f = {x: open(os.path.join(outdir, x), 'rb').read() for x in (name + '.EXE', name + '.MAP') if os.path.exists(os.path.join(outdir, x))}
            v = r, f, time.time() - t0
            if f or r[1]: s.cache.put(k, v)
        for x, b in v[1].items(): open(os.path.join(outdir, x), 'wb').write(b)
        s.count(v[2]); return v[0]


def closed_spans(truth, names):
    """the code of those files of the true program, from the linker's map"""
    import objtruth
    return [(a, b) for a, b, n in objtruth.true_program(truth)['spans'] if n in names] if truth and names else []


def stage(o):
    out = o['out']; shutil.rmtree(out, ignore_errors=True); os.makedirs(out); config = os.path.join(out, 'exhume.toml'); shutil.copy(o['config'], config)
    keep = set_up(o); rules = tuple(r for r in exeobj.RULES if r not in o['without']); cache = Cache(os.environ['SIEVE_CACHE'])
    S = Stage(config, True, rules, cache=cache)
    if not o.get('controls'): relink.faults = lambda P, files: ()
    res = dict(without=sorted(o['without']), set=o['set'], steps={}, failed=None); t0 = time.time()
    for x in o['steps'] or STEPS:
        S.step = x; t = time.time()
        try: getattr(S, 'step_' + x)()
        except (Exception, SystemExit) as e:
            import traceback; traceback.print_exc(); res['failed'] = f'{x}: {type(e).__name__}: {e}'[:300]; break
        res['steps'][x] = round(time.time() - t, 1)
    res.update(wall=round(time.time() - t0, 1), time={k: round(v, 1) for k, v in S.spent.items()}, jobs=S.jobs, asked=cache.asked, hits=cache.hits)
    hidden = closed_spans(o['truth'], o['closed']); inside = lambda a: any(x <= a < y for x, y in hidden); J = lambda f: json.load(open(os.path.join(S.out, f))) if os.path.exists(os.path.join(S.out, f)) else None
    F = J('exe2c.json')
    if F:
        ok = [f for f in F if f.get('match')]; res.update(functions=len(F), match=len(ok), doubtful=sum(bool(f.get('doubtful')) for f in ok), closed_match=sum(inside(f['start']) for f in ok))
        res['matching'] = {f'{f["start"]:05X}': bool(f.get('doubtful')) for f in ok if not inside(f['start'])}
    W = J('files.json')
    if W: res['files'] = {e['name']: [e['whole'], e['exe'], e['bytes'] + e['data']] for e in W}; res['equal'] = sum(e['exe'] == 'equal' for e in W)
    L = J('link.json')
    if L: c = L['compare']; res['link'] = dict(equal=bool(c and c['equal']), differ=sum(c['differ'].values()) if c else None, errors=L['errors'][:3], C=sum(L['bytes']['C'][:2]), copied=sum(L['bytes'][k][0] + L['bytes'][k][1] for k in ('copied', 'between')), relocations=c and c['relocations'], header=c and c['header'], controls=L['controls'], **({'whole': c['whole'], 'stamp': c.get('stamp')} if c and c.get('whole') else {}))
    if o['truth'] and os.path.exists(os.path.join(S.out, 'data.tsv')): import objtruth; res['truth'] = dict(objtruth.compare(S.out, o['truth'])[0])
    json.dump(res, open(os.path.join(out, 'result.json'), 'w'), indent=1)
    if not o.get('keep'):                                      # what a comparison does not need
        for d in ('obj', 'link', 'control', 'files', 'headers', 'map', 'targets', 'src'): shutil.rmtree(os.path.join(S.out, d), ignore_errors=True)
    print(line(res))


def line(r):
    t = r.get('truth', {}); g = lambda k: t.get(k, 0); l = r.get('link') or {}
    return f"match {r.get('match')}-{r.get('doubtful')}d of {r.get('functions')} equal {r.get('equal')}/{len(r.get('files', ()))} link {'EQUAL' if l.get('equal') else 'NOT ' + str(l.get('differ')) + ' ' + str(l.get('errors'))} addr {g('fixups: found')}/{g('fixups: missed')}/{g('fixups: invented')} limits {g('modules: limits found')}/{g('modules: limits missed')}/{g('modules: limits invented')} wall {r['wall']} asked {r['asked']} hits {r['hits']}" + (f" FAILED {r['failed']}" if r['failed'] else '')


# ---------------------------------------------------------------- the analysis alone
def set_up(o):
    """the numbers of --set; what they were"""
    if not rulebook: return {}
    old = dict(rulebook.N)
    for k, v in o['set'].items():
        if k not in rulebook.N: sys.exit(f'sieve: no number {k}')
        rulebook.N[k] = type(rulebook.N[k])(v)
    own(); return old


def own():
    """the numbers that typeflow.py has under names of its own"""
    for k in ('deep', 'rounds', 'many'): setattr(typeflow, k.upper(), rulebook.N[k])


# ---------------------------------------------------------------- the flow of types, once for the same question
class Told:
    """what the steps after typeflow.settle ask of its Flow: the words of the data, and whether there are near pointers"""
    def __init__(s, words, near): s._words = words; s._near = near
    def words(s): return s._words
    def nodes(s): return [0]
    def why(s, n): return {'near': 0} if s._near else {}


def remembered(cache, settle):
    def asked(P):
        f = lambda f: (f.start, f.end, f.code_end, f.pascal, f.framed, f.fn and (sorted(f.fn.tables.items()), sorted(f.fn.tabat.items()), sorted(f.fn.search.items())))
        ref = lambda r: tuple(getattr(r, k) for k in r.__slots__)
        k = digest('flow', hashlib.sha256(b''.join(open(os.path.join(here, x), 'rb').read() for x in ('typeflow.py', 'cfunc.py', 'farcode.py'))).hexdigest(), P.image, P.model, [ref(r) for r in P.refs], P.doubts, [f(x) for x in P.fns], sorted(P.lib.items()), sorted(P.libdata.items()), P.ranges, sorted(P.proto.items()), sorted(P.gives.items()),
                   sorted(P.rel.items()), P.dg, P.c0_data, P.lib_data, P.bss_start, P.lib_bss, P.bss_end, P.text_end, getattr(P, 'segments', None), sorted(P.far_vars), [r for r in rulebook.FLOW if r in P.rules], [rulebook.N[r] for r in rulebook.FLOW if r in rulebook.N], [rulebook.N[x] for x in ('text_long', 'text_share')])
        v = cache.get(k)
        if v is None:
            t = time.time(); settle(P); v = [ref(r) for r in P.refs], P.doubts, P.flow.words(), any('near' in P.flow.why(n) for n in P.flow.nodes()), time.time() - t; cache.put(k, v)
        P.refs = []
        for x in v[0]:
            r = exeobj.Ref.__new__(exeobj.Ref); P.refs.append(r)
            for n, y in zip(r.__slots__, x): setattr(r, n, y)
        P.doubts[:] = v[1]; P.flow = Told(*v[2:4])
    return asked


def products(P):
    """{what: digest} of what the analysis gives the steps after it"""
    d = os.path.join(P.out, 'objects'); T = lambda n: open(os.path.join(P.out, n)).read()
    return dict(objects=digest(*(x for f in sorted(os.listdir(d)) for x in (f, open(os.path.join(d, f), 'rb').read()))), names=digest(sorted(P.given.items())), doubts=digest(T('doubts.tsv')), limits=digest(T('limits.tsv')), data=digest(T('data.tsv')), switches=digest(T('switches.tsv')),
                library=digest(sorted((a, v[0], v[1]) for a, v in P.libmods.items()), P.only_data, P.linked_objs, P.more_libs, sorted(P.odd), sorted(P.unused), sorted(P.consts.items()), sorted(P.maybe), sorted(P.held), sorted(P.sizes.items())))


def variant(text):
    off, num = [], {}
    for x in text.split(','):
        if '=' in x: k, v = x.split('='); num[k] = float(v) if '.' in v else int(v)
        elif x != '-': off.append(x)
    return off, num


def analysed(o, text):
    """{'first': products, 'trials': products with the trials of a finished run, 'truth': counts, 'time'}"""
    off, num = variant(text); keep = set_up(dict(set=num)); t0 = time.time(); d = tempfile.mkdtemp(prefix='sieve'); config = os.path.join(d, 'exhume.toml'); shutil.copy(o['config'], config)
    try:
        P = exeobj.Program(config, os.path.join(d, 'rec'), True, tuple(r for r in exeobj.RULES if r not in off)).analyse(); P.write(); r = dict(first=products(P), time=round(time.time() - t0, 2))
        t = o.get('trials') and os.path.join(o['trials'], 'trial.json')
        if t and os.path.exists(t):
            P.trial = {int(a, 16): {tuple(x == '+' for x in c): v for c, v in q.items()} for a, q in json.load(open(t)).items()}; f = os.path.join(o['trials'], 'firm.json')
            P.firm = set(json.load(open(f))) if os.path.exists(f) and 'firm' in P.rules else set(); P.modules(P.cfg.c_opts); P.write(); r['trials'] = products(P)
        if o['truth']: import objtruth; r['truth'] = dict(objtruth.compare(P.out, o['truth'])[0])
        return r
    except (Exception, SystemExit) as x: return dict(failed=f'{type(x).__name__}: {x}'[:300])
    finally:
        shutil.rmtree(d, True)
        if rulebook: rulebook.N.update(keep); own()


def objects(o):
    os.makedirs(o['out'], exist_ok=True); base = analysed(o, '-'); R = {'-': base}
    for v in o['steps']:
        r = R[v] = analysed(o, v)
        r['differs'] = ['failed'] if 'failed' in r else [f'{k}:{w}' for k in ('first', 'trials') for w in base.get(k, ()) if r[k][w] != base[k][w]]
        r['counts'] = {k: r.get('truth', {}).get(k, 0) - base.get('truth', {}).get(k, 0) for k in {*r.get('truth', ()), *base.get('truth', ())} if r.get('truth', {}).get(k, 0) != base.get('truth', {}).get(k, 0)}
        json.dump(R, open(os.path.join(o['out'], 'objects.json'), 'w'), indent=1)
        print(v, r.get('failed') or r['differs'], r['counts'], flush=True)


def compare(paths):
    b = json.load(open(paths[0]))
    for p in paths[1:]:
        r = json.load(open(p)); m, n = b.get('matching', {}), r.get('matching', {}); f, g = b.get('files', {}), r.get('files', {}); eq = lambda F: {k for k, v in F.items() if v[1] == 'equal'}
        t = {k: (b.get('truth', {}).get(k, 0), r.get('truth', {}).get(k, 0)) for k in sorted({*b.get('truth', ()), *r.get('truth', ())}) if b.get('truth', {}).get(k, 0) != r.get('truth', {}).get(k, 0)}
        print(p, 'lost', sorted(m.keys() - n.keys()), 'gained', sorted(n.keys() - m.keys()), 'closed', r.get('closed_match', 0) - b.get('closed_match', 0), 'files lost', sorted(eq(f) - eq(g)), 'gained', sorted(eq(g) - eq(f)), 'link', b.get('link', {}).get('equal'), r.get('link', {}).get('equal'), t, r['failed'] or '')


def main(a):
    if rulebook and not os.environ.get('SIEVE_PLAIN'): typeflow.settle = remembered(Cache(os.environ['SIEVE_CACHE']), typeflow.settle)
    if a and a[0] == 'compare': return compare(a[1:])
    if not a or a[0] not in ('stage', 'objects'): sys.exit(__doc__)
    what = a.pop(0); o = dict(config=None, out=None, truth=None, trials=None, without=[], set={}, closed=[], steps=[])
    while a:
        x = a.pop(0)
        if x in ('--config', '--out', '--truth', '--trials'): o[x[2:]] = os.path.abspath(a.pop(0))
        elif x in ('--without', '--closed'): o[x[2:]] = a.pop(0).split(',')
        elif x == '--set': o['set'] = variant(a.pop(0))[1]
        elif x in ('--controls', '--keep'): o[x[2:]] = True
        else: o['steps'].append(x)
    bad = [r for r in o['without'] if r not in exeobj.RULES]
    if bad or not o['config'] or not o['out']: sys.exit(f'sieve: no rule {bad[0]}' if bad else __doc__)
    (stage if what == 'stage' else objects)(o)


if __name__ == '__main__': main(sys.argv[1:])

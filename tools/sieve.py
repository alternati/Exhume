"""Measure the rules of the stage exe2c: what a program's result is with some of them off, or with another value of
one of its numbers (rulebook.py has them all).

    python3 tools/sieve.py stage   --config TOML --out DIR [--truth DIR] [--without A,B] [--set X=N,Y=N] [STEP ...]
    python3 tools/sieve.py objects --config TOML --out DIR [--truth DIR] [--trials DIR] VARIANT ...
    python3 tools/sieve.py compare BASE.json OTHER.json [...]

    python3 tools/sieve.py programs LIST --out DIR [...]        all the programs of a list: sieverun.py says how
    python3 tools/sieve.py clean [--cache DIR] [--days N]       removes from the cache what no run has used in N days

`stage` runs the steps of exe2c.py and writes DIR/result.json: the functions that match, the files, the link, what
objtruth.py counts against the true objects (--truth), and the time. The decompiler, the judge and TLINK are asked
once for each question: their answers are kept in $SIEVE_CACHE by all that decides them (answers.py), with the
seconds each took the first time, for all the runs that name that directory. A run with a rule off then costs what the
rule changes. What a run takes from the cache is counted in result.json, and `time` has the seconds as if nothing had
been there. DIR/asked.json has every question, its key and the run its answer is from.

`objects` runs the analysis alone for each VARIANT (`-`: nothing off; `cuts,pads`; `trial=80`; both kinds joined by
`,`) and says which of its products are not the same: before the trials of the switches, and again with the trials of
a run of `stage` (--trials: its output). A rule that changes neither changes nothing the decompiler is given.

`compare` prints what one result has and the other has not.

--closed A,B: files of the true program whose functions are counted and not named."""
import contextlib, functools, json, os, pickle, random, shutil, sys, tempfile, time, tomllib
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here); sys.path.insert(1, os.path.join(here, 'tests'))
import answers, config, exe2c, exeobj, rebuild, relink, rulebook, typeflow
from answers import digest

STEPS = ('objects', 'switches', 'decompile', 'judge', 'files', 'assembler', 'link', 'report')
CACHE = []                                                      # the one of this process


# ---------------------------------------------------------------- how many work at once
class Turn:
    """one of the places of $SIEVE_TURNS (`N:DIRECTORY`): of all the processes of a run, over all its programs, N compute at a
    time and the others wait. A place is a lock on a file, so one whose process dies is free. Without it nothing waits"""
    def __init__(s): n, _, s.dir = os.environ.get('SIEVE_TURNS', '0:').partition(':'); s.n = int(n); s.f = None

    def take(s):
        if not s.n: return s
        import fcntl
        with open(os.path.join(s.dir, 'next'), 'w') as line:       # who is first here looks for a place: nobody passes by the others
            fcntl.flock(line, fcntl.LOCK_EX)
            while True:
                for k in range(s.n):
                    f = open(os.path.join(s.dir, str(k)), 'w')
                    try: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB); s.f = f; return s
                    except OSError: f.close()
                time.sleep(0.01)

    def give(s):
        if s.f: s.f.close(); s.f = None

    __enter__ = take
    def __exit__(s, *x): s.give()


def _start(*a):
    with Turn(): exe2c._start(*a)


def _turned(run, job):
    with Turn(): return run(job)


def _both(job):
    """one function by the decompiler: (key, (the dict exe2c._run gives, the packed result exe2c._alone gives))"""
    key, path, name, opts, budget = job; t0 = time.time(); blob = None
    try:
        r = exe2c.steady(exe2c._tool['d'].decompile(exe2c._object(path, opts, open(path, 'rb').read()), name, opts, budget))
        out = dict(verdict=r.verdict, text=r.text, score=r.score, why=list(r.why or []), gotos=r.gotos, compiles=r.compiles)
        # (how long it took is no part of what a file is made from, nor in how many steps: those depend on the order in which Python has the members of a set, another in each process)
        for x in ('seconds', 'work'):
            if hasattr(r, x): setattr(r, x, 0)
        blob = pickle.dumps(r)
    except Exception as x: out = dict(verdict='INCOMPLETE', text='', score=None, why=[f'the decompiler stopped: {type(x).__name__}: {x}'], gotos=0, compiles=0)
    out['seconds'] = time.time() - t0; return key, (out, blob)


# ---------------------------------------------------------------- the stage, asking the cache first
def passing(kind, a):
    """an answer that says what happened to the machine and not to the question: it is not kept"""
    if kind == 'judge': return not a[0] and (a[1] == 'build: no object' or a[1].endswith('no output'))
    if kind == 'link': return not a[0][1] and not any(x.endswith('.EXE') for x in a[1])
    # (nor what the clock said: exe2c.Stage.instead)
    return 'late' in (a[0] if kind == 'one' else a) or any(x.startswith(('the decompiler stopped: MemoryError', 'the decompiler stopped: OSError')) for x in (a[0] if kind == 'one' else a)['why'])


class Stage(exe2c.Stage):
    """asked: [(what was asked, its key, the digest of the answer, the run it is from)]. kinds: the questions whose answers are kept. An answer is kept as soon as it is
    there, so a run that is stopped goes on where it was. told_late: are the functions that had no answer at the limit of time to be remembered too, with that limit,
    and not asked again with the same? A run that measures does not: the clock would then be in the cache"""
    def __init__(s, *a, cache, kinds=('one', 'whole', 'judge', 'link'), told_late=False, **k):
        super().__init__(*a, **k); s.cache = cache; s.kinds = kinds; s.told_late = told_late; s.asks = {}; s.spent = {}; s.jobs = {}; s.step = ''; s.asked = []; s.seen = {}; s.main = Turn()
        s.who = answers.Who(cache, s.cfg, s.decompiler, s.lib, s.include); s.tlink = s.r.tlink; s.r.tlink = s.linked; tool = s.r.tool
        def held(*a, **k):                                      # (a tool the stage itself waits for works in the stage's place)
            with contextlib.nullcontext() if s.main.f else Turn(): return tool(*a, **k)
        s.r.tool = held

    def ask(s, kind, L, answer):
        """{name: answer} of the questions L, {name: (what it is called, its key, the question)}. answer(names, keep): {name: (answer, seconds)}
        of those the cache has not; it may call keep(name, answer, seconds) for each before"""
        got = {n: s.cache.get(k) for n, (_, k, _) in L.items()}; left = [n for n in L if got[n] is None]; s.main.give()
        def keep(n, a, sec):
            if not passing(kind, a): got[n] = s.cache.put(L[n][1], kind, L[n][2], a, sec)
        if s.told_late and len(left) < len(L) > 1: print(f'  {s.step}: {len(L) - len(left)} of {len(L)} answers are there from before', flush=True)
        try: new = answer(left, keep) if left else {}
        finally: s.main.take()
        for n, (a, sec) in new.items():
            if got[n] is None: got[n] = dict(answer=a, seconds=sec, run=s.cache.run) if passing(kind, a) else s.cache.put(L[n][1], kind, L[n][2], a, sec)
        for n, e in got.items():
            s.spent[s.step] = s.spent.get(s.step, 0) + e['seconds']; s.jobs[s.step] = s.jobs.get(s.step, 0) + 1
            if not passing(kind, e['answer']): s.asked.append((f'{kind} {L[n][0]}', L[n][1], e['told'], e['run']))
        return {n: e['answer'] for n, e in got.items()}

    def kept(s, path, opts):
        """the names in the cache of an object and its two lists, which the decompiler is given in every model (exe2c._object)"""
        if path not in s.seen: s.seen[path] = tuple(s.cache.blob(open(p, 'rb').read()) for p in (path, *(f'{path[:-4]}.{x}' for x in ('strings', 'constants'))))
        return s.seen[path]

    def known(s, L, by, left):
        """what an earlier run found to pass its limit, for workers.work"""
        s.asks = {n: (answers.digest('late', L[n][1]), L[n][0]) for n in left} if s.told_late else {}
        for n, (k, _) in s.asks.items():
            e = s.cache.entry(k); g = s.same(by[n])
            if e and g and not (s.cache.fresh and e['run'] != s.cache.run): s.late[g] = max(s.late.get(g, 0), e['answer'])
        return [by[n] for n in left]

    def passed(s, job, late):
        if late.limit and job[0] in s.asks: k, what = s.asks[job[0]]; s.cache.put(k, 'late', what, late.limit, late.limit)

    def pool(s, jobs, run=exe2c._run):
        by = {j[0]: j for j in jobs}; s.seen.clear()
        if not jobs: return {}
        if run in (exe2c._join, exe2c._given):
            s.main.give()
            try: return s.workers_of(run, jobs)
            finally: s.main.take()
        if run is exe2c._whole:
            L = {n: (os.path.basename(j[1]), *answers.whole(s.cache, s.who, s.kept(j[1], j[2]), j[2], j[3], j[4], j[5])) for n, j in by.items()}
            return s.ask('whole', L, lambda left, keep: {n: (a, a['seconds']) for n, a in s.workers_of(exe2c._whole, s.known(L, by, left), lambda j, a: keep(j[0], a, a['seconds'])).items()})
        L = {n: (' '.join((j[2], *j[3], str(j[4]))), *answers.one(s.cache, s.who, s.kept(j[1], j[3]), j[2], j[3], j[4])) for n, j in by.items()}
        got = s.ask('one', L, lambda left, keep: {n: (a, a[0]['seconds']) for n, a in s.workers_of(_both, s.known(L, by, left), lambda j, a: keep(j[0], a, a[0]['seconds'])).items()})
        return {n: a[1] if run is exe2c._alone else a[0] for n, a in got.items()}

    def workers_of(s, run, jobs, keep=None): return super().pool(jobs, run, _start, keep, _turned)

    def instead(s, run, late, start=_start):
        """as exe2c's, and for a question that has both answers, both"""
        if run is not _both: return super().instead(run, late, start)
        a, b = super().instead(exe2c._run, late, start), super().instead(exe2c._alone, late, start); return {k: (a[k], b[k]) for k in late}

    def judge(s, files, where=None):
        if not files: return {}
        if 'judge' not in s.kinds: return super().judge(files, where)
        raw = tomllib.load(open(s.r.dcfg_path, 'rb')); text = lambda p: open(p, 'rb').read().decode('latin1'); stem = lambda p: os.path.basename(p)[:-2]; T = os.path.join(s.out, 'targets')
        exe, *tables = (s.cache.blob(open(p, 'rb').read()) for p in (raw['binary']['exe'], os.path.join(s.out, 'symbols.tsv'), os.path.join(s.out, 'constants.tsv')))
        of = {}
        for f in sorted(os.listdir(T)): of.setdefault(f.split('.')[0], []).append((f, text(os.path.join(T, f))))
        L = {p: (stem(p), *answers.judged(s.cache, s.who, raw, exe, tables, s.P.far_code, stem(p), text(p), of[stem(p)])) for p in files}
        def new(left, keep):
            t = time.time(); r = super(Stage, s).judge(left, where); t = (time.time() - t) / len(left); return {p: (answers.cleared(v, where or s.out), t) for p, v in r.items()}
        return s.ask('judge', L, new)

    def assemble(s, *a):
        """(TASM's answers are not kept: they cost less than a file's compiles, and a kind of their own would be another key for every answer there is)"""
        s.main.give()
        try:
            with Turn(): return super().assemble(*a)
        finally: s.main.take()

    def linked(s, objs, outdir, name, libs, opts, overlaid=()):
        if 'link' not in s.kinds: return s.tlink(objs, outdir, name, libs, opts, overlaid)
        q = answers.link(s.cache, s.who, [(os.path.basename(o), s.cache.blob(answers.untimed(open(o, 'rb').read()))) for o in objs], name, [(x, answers.content(s.r.lib_file(x))) for x in libs], opts, overlaid)
        def new(left, keep):
            t = time.time()
            with Turn(): r = s.tlink(objs, outdir, name, libs, opts, overlaid)
            return {0: ((r, answers.linked(outdir, name)), time.time() - t)}
        r, F = s.ask('link', {0: (name, *q)}, new)[0]; os.makedirs(outdir, exist_ok=True)
        for x, b in F.items(): open(os.path.join(outdir, x), 'wb').write(b)
        return r


def closed_spans(truth, names):
    """the code of those files of the true program, from the linker's map"""
    if not truth or not names: return []
    import objtruth
    return [(a, b) for a, b, n in objtruth.true_program(truth)['spans'] if n in names]


# the tables of a configuration that the stage does not read, or that only say where a project has its own files
NOT_THE_STAGES = ('project', 'port', 'run', 'map')


def placed(path, d):
    """a copy of a configuration in d, where the stage writes. What it reads is where it was, and it writes nowhere but in d: the
    places a project gives its own files (build, src, targets, symbols, matched, map, queue, [exe2c] out, [rebuild] out) are not taken"""
    c = config.Config(path); raw = json.loads(json.dumps(c.raw)); at = lambda t, k: t.__setitem__(k, os.path.normpath(os.path.join(c.root, os.path.expanduser(t[k])))) if t.get(k) else None
    for t, k in (('binary', 'exe'), ('binary', 'listing'), ('toolchain', 'home'), ('exe2c', 'decompiler')): at(raw.get(t, {}), k)
    raw = {k: v for k, v in raw.items() if k not in NOT_THE_STAGES}; raw['project'] = dict(name=c.name, root='.')
    for t in ('exe2c', 'rebuild'): raw.get(t, {}).pop('out', None)
    raw['toolchain']['stage'] = [os.path.normpath(os.path.join(c.root, x)) for x in raw['toolchain'].get('stage', [])]
    p = os.path.join(d, 'exhume.toml'); open(p, 'w').write(rebuild.toml_dump(raw)); return p


@contextlib.contextmanager
def kept_in(out):
    """what this process and the ones it starts write for a while goes into out/.tmp, and is gone at the end"""
    d = os.path.join(out, '.tmp'); os.makedirs(d, exist_ok=True); was = os.environ.get('TMPDIR'), tempfile.tempdir; os.environ['TMPDIR'] = tempfile.tempdir = d
    try: yield d
    finally:
        tempfile.tempdir = was[1]; os.environ.pop('TMPDIR') if was[0] is None else os.environ.update(TMPDIR=was[0]); shutil.rmtree(d, True)


def stage(o):
    shutil.rmtree(o['out'], ignore_errors=True); os.makedirs(o['out'])
    with kept_in(o['out']): staged(o)


def staged(o):
    out = o['out']; conf = placed(o['config'], out)
    keep = set_up(o); rules = tuple(r for r in exeobj.RULES if r not in o['without']); cache = CACHE[0]
    S = Stage(conf, True, rules, cache=cache); S.main.take()
    if not o.get('controls'): relink.faults = lambda P, files: (); S.assembler_controls = lambda *a: []
    res = dict(without=sorted(o['without']), set=o['set'], steps={}, failed=None); t0 = time.time()
    for x in o['steps'] or STEPS:
        S.step = x; t = time.time()
        try: getattr(S, 'step_' + x)()
        except (Exception, SystemExit) as e:
            import traceback; traceback.print_exc(); res['failed'] = f'{x}: {type(e).__name__}: {e}'[:300]; break
        res['steps'][x] = round(time.time() - t, 1)
    res.update(wall=round(time.time() - t0, 1), time={k: round(v, 1) for k, v in S.spent.items()}, jobs=S.jobs, asked=cache.asked, hits=cache.hits, damaged=cache.damaged, differ=cache.differ, flows=cache.flows, settled=cache.settled, run=cache.run)
    hidden = closed_spans(o['truth'], o['closed']); inside = lambda a: any(x <= a < y for x, y in hidden); J = lambda f: json.load(open(os.path.join(S.out, f))) if os.path.exists(os.path.join(S.out, f)) else None
    F = J('exe2c.json')
    if F:
        ok = [f for f in F if f.get('match')]; res.update(functions=len(F), match=len(ok), doubtful=sum(bool(f.get('doubtful')) for f in ok), closed_match=sum(inside(f['start']) for f in ok), compiles=sum(f['compiles'] for f in F))
        res['hand'] = [f['name'] for f in F if f.get('hand')]; res['late'] = [f['name'] for f in F if 'late' in f]; res['matching'] = {f'{f["start"]:05X}': bool(f.get('doubtful')) for f in ok if not inside(f['start'])}
    W = J('files.json')
    if W: res['files'] = {e['name']: [e['whole'], e['exe'], e['bytes'] + e['data']] for e in W}; res['equal'] = sum(e['exe'] == 'equal' for e in W)
    L = J('link.json')
    if L: c = L['compare']; res['link'] = dict(equal=bool(c and c['equal']), differ=sum(c['differ'].values()) if c else None, errors=L['errors'][:3], C=sum(L['bytes']['C'][:2]), copied=sum(L['bytes'][k][0] + L['bytes'][k][1] for k in ('copied', 'between')), assembled=sum(L['bytes'].get('assembled', (0, 0))[:2]), sources=L.get('sources'), relocations=c and c['relocations'], header=c and c['header'], controls=L['controls'], **({'whole': c['whole'], 'stamp': c.get('stamp')} if c and c.get('whole') else {}))
    if o['truth'] and os.path.exists(os.path.join(S.out, 'data.tsv')): import objtruth; res['truth'] = dict(objtruth.compare(S.out, o['truth'])[0])
    text = lambda d: [(f, open(os.path.join(S.out, d, f), 'rb').read()) for f in sorted(os.listdir(os.path.join(S.out, d))) if f.endswith(('.C', '.ASM'))] if os.path.isdir(os.path.join(S.out, d)) else []
    res['texts'] = {d: digest(*(x for f in text(d) for x in f)) if text(d) else None for d in ('src', 'files', 'asm')}
    json.dump(S.asked, open(os.path.join(out, 'asked.json'), 'w')); json.dump(res, open(os.path.join(out, 'result.json'), 'w'), indent=1)
    if not o.get('keep'):                                      # what a comparison does not need
        for d in ('obj', 'link', 'control', 'files', 'asm', 'headers', 'map', 'targets', 'src'): shutil.rmtree(os.path.join(S.out, d), ignore_errors=True)
    print(line(res))


def line(r):
    t = r.get('truth', {}); g = lambda k: t.get(k, 0); l = r.get('link') or {}
    return f"match {r.get('match')}-{r.get('doubtful')}d of {r.get('functions')} equal {r.get('equal')}/{len(r.get('files', ()))} link {'EQUAL' if l.get('equal') else 'NOT ' + str(l.get('differ')) + ' ' + str(l.get('errors'))} addr {g('fixups: found')}/{g('fixups: missed')}/{g('fixups: invented')} limits {g('modules: limits found')}/{g('modules: limits missed')}/{g('modules: limits invented')} wall {r['wall']} asked {r['asked']} hits {r['hits']}" + (f" STOPPED BY THE CLOCK {len(r['late'])}: {' '.join(r['late'][:5])}" if r.get('late') else '') + (f" FAILED {r['failed']}" if r['failed'] else '')


# ---------------------------------------------------------------- the analysis alone
def set_up(o):
    """the numbers of --set; what they were"""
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
    """typeflow.settle, asked once. $SIEVE_FLOWS (`SEED:SHARE`): that share of what the cache answers is asked again and compared"""
    who = answers.Who(cache, None, None, None); seed, _, share = os.environ.get('SIEVE_FLOWS', '0:0').rpartition(':'); chance = random.Random(seed)
    ref = lambda r: tuple(getattr(r, k) for k in r.__slots__)
    def new(P): t = time.time(); settle(P); return ([ref(r) for r in P.refs], P.doubts, P.flow.words(), any('near' in P.flow.why(n) for n in P.flow.nodes())), time.time() - t
    def asked(P):
        k = who.key('flow', *flow_question(P)); e = cache.get(k); again = e and chance.random() < float(share)
        if e is None or again:
            v, t = new(P); cache.settled += 1
            if again: cache.flows.append((k, answers.same('flow', e['answer'], v)))
            else: cache.put(k, 'flow', None, v, t)
            return
        v = e['answer']; P.refs = []
        for x in v[0]:
            r = exeobj.Ref.__new__(exeobj.Ref); P.refs.append(r)
            for n, y in zip(r.__slots__, x): setattr(r, n, y)
        P.doubts[:] = v[1]; P.flow = Told(*v[2:4])
    return asked


# what typeflow.settle reads of a Program besides what flow_question() takes apart, and what follows from the rest: test_sieve.py looks
# at what it does read. (based, dpara, stack_at: huge changes the instructions themselves, by these)
FLOW_READS = ('model', 'doubts', 'ranges', 'dg', 'c0_data', 'lib_data', 'bss_start', 'lib_bss', 'bss_end', 'text_end', 'segments', 'stack_at', 'held_data', 'huge', 'far_code', 'far_data', 'args')
FLOW_SORTED = ('lib', 'libdata', 'proto', 'gives', 'rel', 'dpara')
FLOW_IF_ANY = ('near_of', 'other_ds')                      # what few programs have: nothing in the key of the others


def flow_question(P):
    f = lambda f: (f.start, f.end, f.code_end, f.pascal, f.framed, f.fn and (sorted(f.fn.tables.items()), sorted(f.fn.tabat.items()), sorted(f.fn.search.items())))
    return (P.image, [tuple(getattr(r, k) for k in r.__slots__) for r in P.refs], [f(x) for x in P.fns], *(getattr(P, x, None) for x in FLOW_READS), *(sorted(getattr(P, x, {}).items()) for x in FLOW_SORTED), sorted(P.far_vars), sorted(getattr(P, 'based', ())),
            [r for r in rulebook.FLOW if r in P.rules], [rulebook.N[r] for r in rulebook.FLOW if r in rulebook.N], [rulebook.N[x] for x in ('text_long', 'text_share')], *(sorted(getattr(P, x).items()) for x in FLOW_IF_ANY if getattr(P, x, None)))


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
    off, num = variant(text); keep = set_up(dict(set=num)); t0 = time.time(); d = tempfile.mkdtemp(prefix='sieve'); conf = placed(o['config'], d)
    try:
        P = exeobj.Program(conf, os.path.join(d, 'rec'), True, tuple(r for r in exeobj.RULES if r not in off)).analyse(); P.write(); r = dict(first=products(P), time=round(time.time() - t0, 2))
        t = o.get('trials') and os.path.join(o['trials'], 'trial.json')
        if t and os.path.exists(t):
            P.trial = {int(a, 16): {tuple(x == '+' for x in c): v for c, v in q.items()} for a, q in json.load(open(t)).items()}; f = os.path.join(o['trials'], 'firm.json')
            P.firm = set(json.load(open(f))) if os.path.exists(f) and 'firm' in P.rules else set(); P.modules(P.cfg.c_opts); P.write(); r['trials'] = products(P)
        if o['truth']: import objtruth; r['truth'] = dict(objtruth.compare(P.out, o['truth'])[0])
        return r
    except (Exception, SystemExit) as x: return dict(failed=f'{type(x).__name__}: {x}'[:300])
    finally:
        shutil.rmtree(d, True)
        rulebook.N.update(keep); own()


def objects(o):
    with kept_in(o['out']): compared(o)


def compared(o):
    base = analysed(o, '-'); R = {'-': base}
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
    if a and a[0] == 'compare': return compare(a[1:])
    if a and a[0] in ('programs', 'clean'): import sieverun; return sieverun.main(a)
    if not a or a[0] not in ('stage', 'objects'): sys.exit(__doc__)
    os.environ.setdefault('PYTHONPYCACHEPREFIX', os.path.join(os.path.abspath(os.environ['SIEVE_CACHE']), 'pyc'))       # (Python writes beside what it reads otherwise)
    CACHE.append(answers.Cache(os.environ['SIEVE_CACHE'], bool(os.environ.get('SIEVE_FRESH')), os.environ.get('SIEVE_RUN') or f'{time.strftime("%Y%m%d-%H%M%S")}-{os.getpid()}')); typeflow.settle = remembered(CACHE[0], typeflow.settle)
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

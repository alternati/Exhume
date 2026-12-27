"""The stage exe2c.py on every program of a list, at the price of what has changed since the last run.

    python3 tools/sieve.py programs LIST --out DIR [--cache DIR] [--processes N] [--sample N] [--seed S] [--full]
                                    [--go-on] [--only A,B] [--without A,B] [--set X=N,Y=N]
    python3 tools/sieve.py clean [--cache DIR] [--days N]

LIST is a file of the project's, not Exhume's; its paths are from where it stands:

    [[program]]
    name = "small"
    config = "small/exhume.toml"        as exe2c.py takes it
    truth = "small/true"                its own objects and map, for objtruth.py (optional)
    closed = ["A", "B"]                 files whose functions are counted and not named
    totals = true                       nothing of it by name goes into the summary, nor is printed
    steps = ["objects"]                 the steps of sieve.py stage (all)
    last = true                         only when all the others are done

A program whose fingerprint (the stage's code, the decompiler, the library, the toolchain, the judge, the configuration and the
EXE) already has a result is not run again: the result is taken, and from which run is said. The others run with the cache of
answers.py, which asks what the change reaches. What changed in the last run goes first, then the cheapest.

Then a sample of the answers that came from the cache is asked again: N of them at random (300: enough to see, 19 times in 20, a
fault that is in one of a hundred), and all that changed in the run before. An answer that is another one makes the run fail, and
the next has to be --full. Such a run takes nothing from the cache of before, and says which answers there were other than its
own. It is needed too when answers.py has changed, and never for the library, the toolchain, the decompiler, the judge or the
stage: each is in the key of what it decides, and the run says so.

A tool that fails, or a link that was equal in the last run and is not, stops the run; with --go-on it goes to the end. A run
that stopped or failed leaves no results for the next to take. DIR/summary.json has all of it. The exit code is 0, or 1 for such a run, or
2 when a full run is needed.

Nothing is written outside the directories of --out and --cache, whatever the configurations say: what the stage writes of a
program is in DIR/NAME, with its results in DIR/NAME/build/exe2c. So several runs can go at a time, each with its --out.

--processes: how many compute at a time in all. --cache: $SIEVE_CACHE, else ~/.cache/exhume-sieve. clean: what no run used in N days (30)."""
import concurrent.futures as cf, functools, json, multiprocessing as mp, os, random, re, shutil, signal, subprocess, sys, tempfile, time, tomllib
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import answers, config, includes, sieve, tcc101
from answers import digest

FIELDS = {'name', 'config', 'truth', 'closed', 'totals', 'steps', 'last'}
PARTS = ('cache', 'stage', 'decompiler', 'library', 'toolchain', 'judge')
SAMPLE = 300
STAGE = [os.path.join(here, n + '.py') for n in ('sieve', 'mapsmall', 'build', 'match', 'verify')]      # its own code, and what it runs by name
TRUTH = [os.path.join(here, 'fixups.py'), os.path.join(here, 'tests', 'objtruth.py')]


def programs(path, only=()):
    """the programs of a list"""
    d = os.path.dirname(os.path.abspath(path)); at = lambda p: os.path.normpath(os.path.join(d, os.path.expanduser(p))); out = []
    for p in tomllib.load(open(path, 'rb')).get('program', []):
        bad = p.keys() - FIELDS or {'name', 'config'} - p.keys()
        if bad: sys.exit(f'sieve: {path}: {p.get("name", "a program")}: {"unknown" if p.keys() - FIELDS else "no"} {", ".join(sorted(bad))}')
        out.append(dict(p, config=at(p['config']), truth=at(p['truth']) if p.get('truth') else None))
        for k in ('config', 'truth'):
            if out[-1][k] and not os.path.exists(out[-1][k]): sys.exit(f'sieve: {p["name"]}: there is no {out[-1][k]}')
    names = [p['name'] for p in out]; bad = sorted({n for n in names if names.count(n) > 1} | set(only) - set(names))
    # (each has a directory of its name in --out, which is emptied first, and a NAME.log)
    odd = [n for n in names if not re.fullmatch(r'\w[\w.+ -]*', n) or n == 'summary.json' or n.endswith('.log')]
    if odd: sys.exit(f'sieve: {path}: no name for a directory: {", ".join(odd)}')
    if bad or not out: sys.exit(f'sieve: {path}: ' + (f'not one program of that name: {", ".join(bad)}' if bad else 'no programs'))
    return [p for p in out if not only or p['name'] in only]


class Program:
    def __init__(s, p, cache, o):
        env = dict(os.environ); s.cfg = c = config.Config(p['config']); os.environ.clear(); os.environ.update(env)       # (the DOS it names is for its own program)
        s.__dict__.update(p); s.closed = p.get('closed', []); s.totals = p.get('totals', False); s.steps = p.get('steps', []); s.last = p.get('last', False); e = c.raw.get('exe2c', {})
        d = os.environ.get('EXHUME_DECOMPILER') or e.get('decompiler') or sys.exit(f'sieve: {s.name}: no decompiler: [exe2c] decompiler, or EXHUME_DECOMPILER')
        s.who = answers.Who(cache, c, os.path.normpath(os.path.join(c.root, os.path.expanduser(d))), str(tcc101.default_library()))
        w = s.who
        s.input = digest(answers.content(c.exe_path) or sys.exit(f'sieve: {s.name}: there is no {c.exe_path}'), answers.settings(c.raw), json.dumps({k: v for k, v in e.items() if k != 'out'}, sort_keys=True), c.raw.get('rebuild', {}).get('link_opts'), c.listing and answers.content(c.listing))
        s.parts = dict(cache=w['cache'], stage=digest(answers.code(cache, *STAGE, leave=('sieverun',)), w['python']), decompiler=w['decompiler'], library=digest(w['library'], w['server']), toolchain=digest(answers.files(c.home), w['dos']), judge=w['judge'])
        s.does = digest(s.closed, s.steps, sorted(o['without']), sorted(o['set'].items()), answers.files(s.truth) if s.truth else None, answers.code(cache, *TRUTH) if s.truth else None)
        s.fingerprint = digest(s.input, s.does, sorted(s.parts.items())); s.id = digest(s.name, s.input, s.closed, s.steps, sorted(o['without']), sorted(o['set'].items()))


class Kept:
    """what a run leaves the next, in the cache's directory, as JSON: results/FINGERPRINT, last/PROGRAM, state, full (why one is needed)"""
    def __init__(s, cache): s.cache = cache
    def path(s, *p): return os.path.join(s.cache.root, *p)

    def get(s, *p):
        b = s.cache.read(s.path(*p)); return json.loads(b) if b is not None else None

    def put(s, v, *p): s.cache.write(s.path(*p), json.dumps(v).encode())


def changes(old, new, named=True):
    """{count: [before, now]} of two results, and the names of what one has and the other not"""
    if not old: return None
    L = lambda r: r.get('link') or {}; T = lambda r: r.get('truth') or {}; out = {}
    def put(k, a, b):
        if a != b: out[k] = [a, b]
    for k in ('functions', 'match', 'doubtful', 'closed_match', 'equal', 'compiles', 'failed'): put(k, old.get(k), new.get(k))
    for k in ('equal', 'differ', 'errors'): put(f'link {k}', L(old).get(k), L(new).get(k))
    for k in sorted({*T(old), *T(new)}): put(k, T(old).get(k, 0), T(new).get(k, 0))
    for k in ('src', 'files'): (old.get('texts') or {}).get(k) == (new.get('texts') or {}).get(k) or out.setdefault('C texts', [k]).append(k)
    if 'C texts' in out: out['C texts'] = sorted(set(out['C texts']))
    if not named: return {k: v for k, v in out.items() if k != 'link errors'}
    a, b = old.get('matching') or {}, new.get('matching') or {}; eq = lambda r: {k for k, v in (r.get('files') or {}).items() if v[1] == 'equal'}
    for k, x, y in (('functions', a.keys(), b.keys()), ('files', eq(old), eq(new))):
        if x - y: out[f'{k} lost'] = sorted(x - y)
        if y - x: out[f'{k} gained'] = sorted(y - x)
    return out


def summed(p, r, was, reused):
    """a program's part of the summary: null for what is not known"""
    L = r.get('link') or {}; r = r or {}
    e = dict(name=p.name, input=p.input, functions=r.get('functions'), exact=r.get('match'), doubtful=r.get('doubtful'), files=len(r['files']) if r.get('files') is not None else None, files_equal=r.get('equal'), link_equal=L.get('equal'), compiles=r.get('compiles'), truth=r.get('truth'), texts=r.get('texts'),
             seconds=r.get('wall'), asked=r.get('asked'), from_cache=r.get('hits'), failed=bool(r['failed']) if 'failed' in r else None, reused_from=reused, changed=changes(was, r, not p.totals) if r else None)
    return e if p.totals else dict(e, exact_functions=sorted(r['matching']) if r.get('matching') is not None else None, equal_files=sorted(k for k, v in r['files'].items() if v[1] == 'equal') if r.get('files') is not None else None, why=r.get('failed'))


def serious(r, was):
    """why a result stops the run, or None"""
    if not r or r.get('failed'): return 'a tool failed'
    a, b = ((x.get('link') or {}).get('equal') for x in (was or {}, r)); return 'its link was equal and is not' if a and not b else None


# ---------------------------------------------------------------- the programs
def run(L, o, cache, was, done):
    """runs the programs L, at most o['processes'] at a time, and gives each result to done(p, result); stops when that says so"""
    turns = tempfile.mkdtemp(prefix='sieve-turns'); going = {}; L = list(L); stop = False
    env = dict(os.environ, SIEVE_CACHE=cache.root, SIEVE_RUN=cache.run, SIEVE_FRESH='1' if cache.fresh else '', SIEVE_TURNS=f'{o["processes"]}:{turns}', PYTHONPYCACHEPREFIX=os.environ.get('PYTHONPYCACHEPREFIX') or os.path.join(cache.root, 'pyc'), TCC101_WORKERS=str(o['processes']), EXHUME_NATIVE_WORKERS='1', EXHUME_DOS_SESSIONS='1')
    try:
        while (L or going) and not stop:
            while L and len(going) < o['processes'] and not (L[0].last and going and not all(q.last for q, _ in going.values())):
                p = L.pop(0); out = os.path.join(o['out'], p.name)
                a = [sys.executable, os.path.join(here, 'sieve.py'), 'stage', '--config', p.config, '--out', out, '--controls', '--keep', *(['--truth', p.truth] if p.truth else []), *(['--closed', ','.join(p.closed)] if p.closed else []), *(['--without', ','.join(o['without'])] if o['without'] else []), *(['--set', ','.join(f'{k}={v}' for k, v in o['set'].items())] if o['set'] else []), *p.steps]
                with open(out + '.log', 'w') as log: going[subprocess.Popen(a, stdout=log, stderr=subprocess.STDOUT, cwd=p.cfg.root, env=dict(env, SIEVE_FLOWS=f'{o["seed"]} {p.name}:0.05'), start_new_session=True)] = p, out
            time.sleep(0.05)
            for c in [c for c in going if c.poll() is not None]:
                p, out = going.pop(c); f = os.path.join(out, 'result.json'); r = json.load(open(f)) if os.path.exists(f) else {'failed': f'the stage ended with {c.returncode}'}
                stop = done(p, r) or stop
    finally:
        for c in going:
            try: os.killpg(c.pid, signal.SIGKILL)
            except OSError: pass
            c.wait()
        shutil.rmtree(turns, True)
    return [p.name for p, _ in going.values()] + [p.name for p in L]


# ---------------------------------------------------------------- the sample
def _ask(root, job):
    """(key, None: the same answer, or what is wrong) of one answer asked again"""
    key, conf, where, lib, include = job; c = answers.Cache(root); e = c.entry(key)
    if e is None: return key, 'gone'
    try: v = answers.again(c, answers.Who(c, config.load(conf), where, lib, include), e)
    except LookupError: return key, 'gone'
    except (Exception, SystemExit) as x: return key, f'{e["kind"]}: it could not be asked again: {type(x).__name__}: {x}'[:300]
    return key, None if answers.same(e['kind'], e['answer'], v) else f'{e["kind"]}: another answer (kept by run {e["run"]})'


def sample(cache, held, before, o):
    """asks again: held {key: program} are the answers that came from the cache, before those of them that changed in the last
    run. ({key: what is wrong}, how many of each)"""
    pick = random.Random(o['seed']).sample(sorted(held), min(o['sample'], len(held))); ask = sorted(set(pick) | before); n = dict(seed=o['seed'], size=o['sample'], from_cache=len(held), at_random=len(pick), chance_of_one=round(len(pick) / len(held), 4) if held else None, changed_before=len(before), asked_again=len(ask))
    if not ask: return {}, dict(n, different=0, gone=0, seconds=0)
    t = time.time(); made = {}; d = tempfile.mkdtemp(prefix='sieve-headers')
    try:
        for p in {held[k].config: held[k] for k in ask}.values(): made[p.config] = includes.root(p.cfg.home, os.path.join(d, str(len(made))))
        jobs = [(k, p.config, p.who.where, p.who.lib, made[p.config], p.cfg) for k in ask for p in [held[k]]]
        # (one worker has one decompiler and one directory of headers: the programs of another toolchain go to other workers)
        got = {}; by = {}
        for j in jobs: by.setdefault((j[2], j[3], j[5].home, j[5].dos), []).append(j)
        os.environ['EXHUME_NATIVE_WORKERS'] = '1'
        for L in by.values():
            L = [(*j[:4], L[0][4]) for j in L]
            with cf.ProcessPoolExecutor(min(o['processes'], len(L)), mp_context=mp.get_context('spawn')) as ex: got.update(ex.map(functools.partial(_ask, cache.root), L))
    finally: shutil.rmtree(d, True)
    bad = {k: v for k, v in got.items() if v and v != 'gone'}; return bad, dict(n, different=len(bad), gone=sum(v == 'gone' for v in got.values()), seconds=round(time.time() - t, 1))


# ---------------------------------------------------------------- the run
def commit():
    r = subprocess.run(['git', '-C', here, 'rev-parse', 'HEAD'], capture_output=True, text=True); c = r.stdout.strip() or None
    d = subprocess.run(['git', '-C', here, 'status', '--porcelain', '--untracked-files=no', '.'], capture_output=True, text=True).stdout.strip() if c else ''
    return c and c + (' and changes that are not committed' if d else '')


def needed(kept, has):
    """(why a full run is needed, or None, [what has changed and is in the keys]). has: {part: its digests, over the programs of this run}"""
    old = kept.get('state'); mark = kept.get('full'); why = mark['why'] if mark and mark['cache'] == has['cache'] else None
    if not old: return why, []
    new = [k for k in PARTS if set(has[k]) - set(old['parts'][k])]
    return 'the cache or the way its keys are made has changed (tools/answers.py)' if 'cache' in new else why, [k for k in new if k != 'cache']


def runs(path, o):
    t0 = time.time(); o['out'] = os.path.abspath(o['out'])
    os.makedirs(o['out'], exist_ok=True)
    try: open(os.path.join(o['out'], 'summary.json'), 'x').close()                # (two runs at a time: the second finds the first's)
    except FileExistsError: sys.exit(f'sieve: {o["out"]} has a run already')
    try:
        with sieve.kept_in(o['out']): return ran(path, o, t0)
    finally:
        if not os.path.getsize(os.path.join(o['out'], 'summary.json')): os.unlink(os.path.join(o['out'], 'summary.json'))     # (it did not begin: the list was wrong)


def ran(path, o, t0):
    say = functools.partial(print, flush=True)
    cache = answers.Cache(o['cache'], o['full'], f'{time.strftime("%Y%m%d-%H%M%S")}-{os.getpid()}'); kept = Kept(cache); L = [Program(p, cache, o) for p in programs(path, o['only'])]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    has = {k: sorted({p.parts[k] for p in L}) for k in PARTS}; now = {k: v[0] if len(v) == 1 else digest(v) for k, v in has.items()}; why, moved = needed(kept, has); none = not os.path.isdir(kept.path('answers'))
    S = dict(run=cache.run, commit=commit(), hashes=now, mode='full' if o['full'] or none else 'incremental', why='asked for' if o['full'] else 'nothing is kept yet' if none else None if kept.get('state') else 'no run was complete yet', needs_full=None, changed_since=moved, processes=o['processes'], without=sorted(o['without']), set=o['set'],
             complete=False, stopped='it did not get to its end', sample=None, other_than_kept=None, seconds=None, programs=[])
    def end(code):
        S['seconds'] = round(time.time() - t0, 1); json.dump(S, open(os.path.join(o['out'], 'summary.json'), 'w'), indent=1); return code
    end(1); S['stopped'] = None                                 # (what is there if this process is killed)
    say(f'run {cache.run}: {S["mode"]}' + (f' ({S["why"]})' if S['why'] else '') + f', {len(L)} programs, {o["processes"]} processes')
    if why and not o['full']:
        S.update(needs_full=why, stopped='a full run is needed'); say(f'a full run is needed: {why}. Nothing was run: --full'); return end(2)
    for k in () if o['full'] else moved: say(f'the {k} changed: no full run is needed for it, ' + ('a program is run again for it, and an answer is asked again only where its own question is another' if k == 'stage' else 'it is in the key of every answer it decides, and those are asked again'))
    was = {p.name: kept.get('last', p.id) for p in L}; have = {} if o['full'] else {p.name: kept.get('results', p.fingerprint) for p in L}; R = {}; T = {}; done = {}
    def tell(p, r, asked, frm=None):
        R[p.name] = r; T[p.name] = asked; w = was[p.name]; e = done[p.name] = summed(p, r, w and w['result'], frm); L_ = r.get('link') or {}
        say(f'{p.name}: ' + (f'taken from run {frm}: ' if frm else '') + f"{r.get('match')}-{r.get('doubtful')} of {r.get('functions')} functions, {r.get('equal')} of {len(r.get('files') or ())} files, link {'none' if not L_ else 'equal' if L_.get('equal') else 'NOT equal'}" + ('' if frm else f", {r.get('wall')} s, {r.get('asked', 0) - r.get('hits', 0)} asked and {r.get('hits')} from the cache") + (f"; changed: {json.dumps(e['changed'])}" if e['changed'] else ''))
        bad = serious(r, w and w['result'])
        if bad and not S['stopped']: S['stopped'] = f'{p.name}: {bad}'; say(f'{p.name}: SERIOUS: {bad}' + ('' if p.totals else f' {r.get("failed") or ""}') + ('' if o['go_on'] else '. The run stops'))
        return bool(bad) and not o['go_on']
    for p in L:
        h = have.get(p.name)
        if h: tell(p, h['result'], h['asked'], h['run'])
    cost = lambda p: (was[p.name]['cost'] if was[p.name] else len(p.cfg.exe) / 50); todo = sorted((p for p in L if p.name not in R), key=lambda p: (p.last, not (was[p.name] and was[p.name]['changed']), cost(p)))
    def finished(p, r):
        f = os.path.join(o['out'], p.name, 'asked.json'); return tell(p, r, json.load(open(f)) if os.path.exists(f) else [])
    left = run(todo, o, cache, was, finished); S['programs'] = [done.get(p.name) or summed(p, {}, None, None) for p in L]
    if left: S['not_run'] = left
    if o['full']: S['other_than_kept'] = sum(len(r.get('differ', ())) for r in R.values()); say(f'{S["other_than_kept"]} answers are other than the cache had')
    flows = [same for p in todo for _, same in R.get(p.name, {}).get('flows', ())]
    if S['stopped'] and not o['go_on']: say(f'STOPPED ({S["stopped"]}): this is no complete run'); return end(1)
    held = {k: p for p in L for _, k, _, r in T[p.name] if r != cache.run}; before = {k for p in L for k in (was[p.name] or {}).get('changed', ()) if k in held}
    bad, S['sample'] = sample(cache, held, before, o); S['sample'].update(flows=len(flows), different=len(bad) + flows.count(False)); n = S['sample']
    say(f"sample: seed {n['seed']}, {n['at_random']} of {n['from_cache']} at random"  + (f" (the chance to see one bad answer: {n['chance_of_one']:.1%})" if n['chance_of_one'] else '') + f" and {n['changed_before']} that changed in the last run: {n['asked_again']} asked again in {n['seconds']} s, and {n['flows']} flows; {n['different']} different" + (f", {n['gone']} no longer kept" if n['gone'] else ''))
    for k, v in bad.items(): say(f'  {k[:16]} {v}')
    if n['different']:
        S.update(stopped=S['stopped'] or 'an answer of the cache is not what is answered now', needs_full='an answer of the cache was wrong'); kept.put(dict(why=f'run {cache.run} found {n["different"]} answers of the cache that are not what is answered now', keys=sorted(bad), cache=has['cache']), 'full')
        say('FAILED: a full run is needed: --full'); return end(1)
    if S['stopped']: say(f'FAILED ({S["stopped"]}): this is no complete run'); return end(1)
    S['complete'] = True
    for p in L:
        w = was[p.name]; told = {}
        for q, k, a, _ in (w or {}).get('asked', ()): told.setdefault(q, set()).add(a)
        new = sorted({k for q, k, a, _ in T[p.name] if a not in told.get(q, ())}) if w and p.name in {x.name for x in todo} else []
        if p.name in {x.name for x in todo}: kept.put(dict(run=cache.run, result=R[p.name], asked=T[p.name], out=os.path.join(o['out'], p.name)), 'results', p.fingerprint)
        kept.put(dict(run=cache.run, result=R[p.name], asked=T[p.name], changed=new, cost=sum((R[p.name].get('time') or {}).values()) or R[p.name].get('wall') or 0), 'last', p.id)
    if not o['only']: kept.put(dict(run=cache.run, parts=has), 'state')          # (what the last run over the whole list was made with)
    if o['full'] and os.path.exists(kept.path('full')) and not o['only']: os.unlink(kept.path('full'))
    say(f'complete, in {time.time() - t0:.0f} s'); return end(0)


def main(a):
    o = dict(out=None, cache=os.environ.get('SIEVE_CACHE') or os.path.expanduser('~/.cache/exhume-sieve'), processes=tcc101.default_workers(), sample=SAMPLE, seed=None, full=False, go_on=False, only=[], without=[], set={}, days=30); what = a[0]; a = a[1:]; rest = []
    try:
        while a:
            x = a.pop(0); k = x[2:].replace('-', '_')
            if x in ('--full', '--go-on'): o[k] = True
            elif x in ('--processes', '--sample', '--seed', '--days'): o[k] = int(a.pop(0))
            elif x in ('--out', '--cache'): o[k] = a.pop(0)
            elif x in ('--only', '--without'): o[k] = a.pop(0).split(',')
            elif x == '--set': o[k] = sieve.variant(a.pop(0))[1]
            elif x[:2] == '--': raise ValueError(x)
            else: rest.append(x)
    except (IndexError, ValueError): sys.exit(__doc__)
    if what == 'clean':
        gone, left = answers.Cache(o['cache']).clean(o['days']); print(f'{gone[0]} files removed ({gone[1] / 1e6:.0f} MB), {left[0]} left ({left[1] / 1e6:.0f} MB)'); return 0
    if len(rest) != 1 or not o['out'] or o['processes'] < 1: sys.exit(__doc__)
    if o['seed'] is None: o['seed'] = random.SystemRandom().randrange(1 << 31)
    return sys.exit(runs(rest[0], o))

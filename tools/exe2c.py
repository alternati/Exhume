"""The C of a stripped Turbo C++ 1.01 program, by tools alone: the EXE's modules as objects
(tools/exeobj.py), each file's switches, a decompiler that works from objects, and the project's own
verdict on every function (match.py and verify.py).

    python3 tools/exe2c.py [--config PATH] [--no-listing] [--limit S] [--trial-limit S] [--file-limit S] [--fresh] [--source DIR] [--discard] [STEP ...]

--limit, --trial-limit and --file-limit are the keys below of the same names, in seconds, and win over them; 0: no limit. What the decompiler
answered is kept beside the output, in <out>.answers, as it comes, so a step that was stopped goes on where it was; --fresh forgets it first.
--source: where the step `source` writes. --discard: go on, though sources in the output were changed by hand, and write over them.

Steps, in order (all when none is named):
    objects     the EXE's functions, modules, data, fixups and names (exeobj.py)
    switches    -G, -O and -Z of each module where its code does not show them: each function is
                decompiled under every setting its code allows; a file has the setting under which
                most of its functions come back exact, and a file ends where the setting changes
    decompile   every function of every object, under its module's switches
    judge       each C the decompiler calls exact, compiled by the project's toolchain (build.py), then
                match.py and verify.py: a match is both. The decompiler's EXACT is only a candidate.
                A match with a constant that could be an address or a number, and nothing says which
                (typeflow.unsettled), or with a number made a pointer, is a doubtful one: it is counted
                apart, and doubtful.tsv says why
    files       each file as one C file, functions and data together, if the decompiler writes them
                (`whole`), compiled whole and compared with the EXE byte by byte (wholefile.py): files.tsv
                has the decompiler's verdict, against the object, and the EXE's. A file that is not
                right takes no match away from its functions
    assembler   TASM source for all the rest (objasm.py): the files that are not right, the code between files and
                the segments behind the library's. What is an instruction there and what is data, and how
                that is known, codemap.py says. A source is taken when the assembler makes of it what the
                EXE has. Without a TASM.EXE there is none, and the link copies the bytes
    link        the program linked again (relink.py): the files that are right from their C, the others
                from their assembler, or where there is none from the EXE's own bytes, the library by TLINK;
                compared with the EXE, with the bytes of each kind counted; then a changed constant, two
                exchanged variables and a changed initial value in the C, and a changed instruction and
                datum in the assembler, which must each be seen
    source      a directory of the program's sources that is the user's, to change and to build with one command (srcdir.py,
                srcbuild.py): [exe2c] source, or --source DIR. One that has changes in it is never written over
    control     what sees a mistake: in each matching source two globals of one type change places; a
                floating variable that it only reads is written as the number it begins with; and each
                matching function is done again from an object with a planted fault (a fixup missing,
                invented, pointing to the next variable) or under one switch changed. All of it is
                built under control/: src/, targets/ and obj/ stay as the judge left them
    report      report.md and report.json

It reads the EXE, the listing when there is one, exhume.toml, the toolchain, and nothing of the
project's own (C sources, target tables, symbols.tsv). Everything goes to [exe2c] out (default
<build>/exe2c), deleted first by `objects`. No model is called; the same inputs give the same files.

[exe2c] in exhume.toml:
    decompiler = "PATH"     the decompiler's checkout (tools/decompile.py and tools/objview.py in it);
                            the environment's EXHUME_DECOMPILER wins. It is not part of Exhume
    out = "build/exe2c"
    source = "source"       the user's directory
    budget = 400            compiles a function may take; switches_budget = 20 while trying switches
    switches_budget_of = { "1A2B" = 40 }    the same for one function, by the address it has in files/ and functions.tsv
    limit = 600             seconds of the processor's time that a function may take, and a whole file with file_limit = 600 or a trial of
                            switches with trial_limit = 150. What passes it is INCOMPLETE, says so, and is counted apart
    faults = 60             matching functions the control plants faults in, evenly spread; 0: all
The tc101 port's library (TCC101_LIB) is the decompiler's compiler. docs/exe2c.md has the rest."""
import functools, inspect, json, os, pickle, re, shutil, struct, sys, time
import concurrent.futures as cf
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import compiled, config, exeobj, fixups, fpu, includes, objwrite, typeflow, objasm, relink, wholefile, workers, reltable, ovlflat, srcdir
from rulebook import N
from exeobj import setting, switched

STEPS = ('objects', 'switches', 'decompile', 'judge', 'files', 'assembler', 'link', 'source', 'control', 'report')


# what a step reads that another one writes: [(file of the output, that step)]
NEEDS = dict(switches=[('summary.json', 'objects')], decompile=[('summary.json', 'objects')], judge=[('exe2c.json', 'decompile')], files=[('exe2c.json', 'decompile')], assembler=[('files.json', 'files')],
             link=[('files.json', 'files')], source=[('link.json', 'link')], control=[('exe2c.json', 'decompile'), ('doubtful.tsv', 'judge')], report=[('exe2c.json', 'decompile')])


def lacks(out, step):
    """what the step has to have and has not, in words, or None"""
    L = [(f, w) for f, w in NEEDS.get(step, ()) if not os.path.exists(os.path.join(out, f))]
    if not L: return None
    todo = {step}
    def want(x):
        for f, w in NEEDS.get(x, ()):
            if not os.path.exists(os.path.join(out, f)): todo.update({w} | ({'switches'} if w == 'decompile' else set())); want(w)
    want(step); todo = [x for x in STEPS if x in todo]
    return f'the step `{step}` reads {" and ".join(f"{f}, which the step `{w}` writes" for f, w in L)}, and it is not in {out}. Run: {" ".join(todo)}' + ('  (or no step at all: that runs them all)' if todo[0] == 'objects' else '')


def unfit(e, given=False):
    """why an EXE can not be read, in words, or None. given: the configuration says where DGROUP is"""
    if len(e) < 0x20 or e[:2] not in (b'MZ', b'ZM'): return 'it is no DOS EXE: it does not begin with MZ'
    w = lambda i: struct.unpack_from('<H', e, i)[0]; by = next((n for n, there in (('LZEXE', e[0x1C:0x20] in (b'LZ09', b'LZ91')), ('PKLITE', b'PKLITE' in e[0x1C:0x60].upper()), ('EXEPACK', b'Packed file is corrupt' in e), ('DIET', b'dlz' in e[:0x100])) if there), None)
    if by: return f'it is packed by {by}, so what is in it is not the program: unpack it first, with a tool that writes the EXE as it was, and give that one'
    at = w(8) * 16 + (w(0x16) * 16 + w(0x14) & 0xFFFFF)
    if not given and (at >= len(e) or e[at] != 0xBA): return 'it does not begin with the start-up code of Turbo C++ 1.01 (C0x.OBJ). Either something has packed it, and it has to be unpacked first, or another compiler made it, and then this is not the tool'
    end = (w(4) - 1) * 512 + w(2) if w(2) else w(4) * 512
    if e[end:end + 4] == b'FBOV' and not ovlflat.rows_at(e): return "it has overlays, and their block says that the linker's table of segments is where there is none: a tool has written the EXE again and lost it"
    return reltable.unread(e)


def unsaid(cfg):
    """what the stage takes for what a configuration does not say. The profile's own switches are some program's, and here they would be an answer to what is asked"""
    t = cfg.raw.setdefault('toolchain', {})
    if not cfg.home or not os.path.isdir(cfg.home): sys.exit(f'exe2c: [toolchain] home has to be the directory of Turbo C++ 1.01, with TLINK.EXE, LIB and INCLUDE in it: {cfg.home or "it is not given"}')
    cfg.c_opts_given = 'c_opts' in t
    if not cfg.c_opts_given: cfg.c_opts = t['c_opts'] = '-m' + (exeobj.seen_model(cfg) or 's')
    if not cfg.stage: cfg.stage = t['stage'] = [cfg.home]
    if not cfg.native and os.environ.get('EXHUME_NATIVE') is None: cfg.native = t['native'] = 'tcc101'


# ---------------------------------------------------------------- in a worker process
_tool = {}


def _start(path, lib, root):
    os.environ['TCC101_LIB'] = lib; os.environ['TCC101_ROOT'] = root
    sys.path.insert(0, os.path.join(path, 'tools'))
    import decompile, objview
    _tool.update(d=decompile, o=objview, objs={}, lists=[x for x in ('strings', 'constants') if x in inspect.signature(objview.Object).parameters])


def _object(path, opts, data):
    """the decompiler's object. One that takes them is told where the strings and the floating constants are; one
    that does not finds them itself"""
    rows = lambda x: [[int(n) for n in l.split()] for l in open(f'{path[:-4]}.{x}')]; more = {}
    if 'strings' in _tool['lists']: more['strings'] = [r[0] for r in rows('strings')]
    if 'constants' in _tool['lists']: more['constants'] = [tuple(r) for r in rows('constants')]
    try: return _tool['o'].Object(data, opts, **more)
    except ValueError:                                         # one that knows no list of a segment of another name, as a file's data has in huge
        if '-mh' not in opts: raise
        return _tool['o'].Object(data, opts)


def steady(v, own=True):
    """what the decompiler gave, without the places in memory that Python writes of an object in a text (`<Call object at 0x7f..>`):
    they are others in each process. What has none stays the same object"""
    if isinstance(v, str): return re.sub(r' object at 0x[0-9a-f]+>', ' object>', v) if ' object at 0x' in v else v
    if type(v) in (list, tuple): n = [steady(x, False) for x in v]; return v if all(a is b for a, b in zip(v, n)) else type(v)(n)
    if type(v) is dict: n = {k: steady(x, False) for k, x in v.items()}; return v if all(v[k] is n[k] for k in v) else n
    if own:                                                     # the result itself, and not what it may lead to
        for k, x in list(getattr(v, '__dict__', {}).items()): setattr(v, k, steady(x, False))
    return v


def _run(job):
    """(key, result) of one function: the decompiler's stable call"""
    key, path, name, opts, budget = job; t0 = time.time()
    try:
        k = (path, tuple(opts))
        if k not in _tool['objs']:
            _tool['objs'].clear(); _tool['objs'][k] = open(path, 'rb').read()
        ob = _object(path, opts, _tool['objs'][k])
        r = steady(_tool['d'].decompile(ob, name, opts, budget))
        out = dict(verdict=r.verdict, text=r.text, score=r.score, why=list(r.why or []), gotos=r.gotos, compiles=r.compiles)
    except Exception as x:                       # the tool's own failure: said, and the function has no C
        out = dict(verdict='INCOMPLETE', text='', score=None, why=[f'the decompiler stopped: {type(x).__name__}: {x}'], gotos=0, compiles=0)
    out['seconds'] = time.time() - t0
    return key, out


def _alone(job):
    """(key, the decompiler's own result of one function, packed for the process that writes its file)"""
    key, path, name, opts, budget = job
    try: return key, pickle.dumps(steady(_tool['d'].decompile(_object(path, opts, open(path, 'rb').read()), name, opts, budget)))
    except Exception as x: return key, None


def _given(job):
    """(key, one result of _alone with a parameter that the function does not use, or None): (key, the result under -k-, the one without). In a whole
    file it is written as `f(unused) int unused; {`: nothing says what the callers in the file give it, and so the compiler does not compare"""
    key, was, now = job; a, r = (b and pickle.loads(b) for b in (was, now))
    if a is not None and a.verdict == 'EXACT' or r is None or r.verdict != 'EXACT' or not r.parts or not r.parts['sig'].endswith('(void)'): return key, None
    r.parts['sig'] = r.parts['sig'][:-5] + 'unused)'; r.parts['old'] = ['int unused;']; r.text = r.text.replace('(void)\n{', '(unused)\nint unused;\n{', 1); return key, pickle.dumps(r)


def _join(job):
    """(key, (one map of new names, what is wrong)) of the files' maps: whole.join_names"""
    import whole
    return job[0], whole.join_names(job[1], job[2])


def _whole(job):
    """(key, result) of one file: decompile.whole. names: the new names of the program's variables to use; None:
    it may give some itself"""
    key, path, opts, budget, fns, names = job; t0 = time.time()
    try:
        ob = _object(path, opts, open(path, 'rb').read())
        import whole
        w = steady(whole.whole(ob, opts, budget, {n: pickle.loads(b) for n, b in fns.items()} if all(fns.get(n) for n in ob.funcs) else None, **({'names': names} if 'names' in inspect.signature(whole.whole).parameters else {})))
        out = dict(verdict=w.verdict, text=w.text, funcs={n: list(v) for n, v in w.funcs.items()}, data=[list(d) for d in w.data], why=list(w.why), names=dict(getattr(w, 'names', {})))
    except Exception as x: out = dict(verdict='FAILED', text='', funcs={}, data=[], names={}, why=[f'the decompiler stopped: {type(x).__name__}: {x}'])
    out['seconds'] = time.time() - t0; return key, out


def _left_out(job):
    """(key, a function's result in place of the decompiler's own, which there is not, packed: the file is written without it)"""
    r = _tool['d'].Result(); r.verdict, r.why, r.text, r.score, r.parts = 'INCOMPLETE', [job[1]], '', None, None; return job[0], pickle.dumps(r)


class Stage:
    def __init__(s, path, listing=True, rules=exeobj.RULES):
        import tcc101
        s.path = path; s.cfg = config.load(path); o = s.cfg.raw.get('exe2c', {}); s.opt = dict(budget=N['budget'], switches_budget=N['trial'], faults=60, limit=N['limit'], trial_limit=N['trial_limit'], file_limit=N['file_limit']); s.opt.update(o); s.step = ''; s.late = {}; s.refused = ''
        root = s.cfg.root
        d = os.environ.get('EXHUME_DECOMPILER') or o.get('decompiler')
        if not d: sys.exit('exe2c: no decompiler: [exe2c] decompiler, or EXHUME_DECOMPILER')
        s.decompiler = os.path.normpath(os.path.join(root, os.path.expanduser(d)))
        if not os.path.exists(os.path.join(s.decompiler, 'tools', 'decompile.py')): sys.exit(f'exe2c: no tools/decompile.py in {s.decompiler}')
        s.out = s.where(s.cfg)
        # the decompiler's compiler is built in the same checkout as the decompiler is, borland-reborn's tc101/port, unless the environment says another
        beside = os.path.join(os.path.dirname(s.decompiler), 'port', 'build', 'libtcc101.so')
        if not os.environ.get('TCC101_LIB') and os.path.exists(beside): os.environ['TCC101_LIB'] = beside
        s.lib = str(tcc101.default_library()); s.workers = tcc101.default_workers()
        s.P = exeobj.Program(path, s.out, listing, rules); s.r = s.P.r; s.ready = False; s.cfg.c_opts = s.P.cfg.c_opts
        # the C may have the headers that the program had: where they are, for a compile here and for build.py's
        s.headers = os.path.join(s.out, 'headers'); s.include = s.cfg.home if includes.installed(s.cfg.home) else s.headers
        t = s.P.cfg.raw['toolchain']; t['stage'] = [*t.get('stage', []), os.path.join(s.include, 'INCLUDE')]

    @staticmethod
    def where(cfg): return os.path.normpath(os.path.join(cfg.root, cfg.raw.get('exe2c', {}).get('out', os.path.join(cfg.build, 'exe2c'))))

    def tool_commit(s):
        """what the decompiler's checkout says it is"""
        p = os.path.join(s.decompiler, 'COMMIT')
        if os.path.exists(p): return open(p).read().strip()
        import subprocess
        r = subprocess.run(['git', '-C', s.decompiler, 'rev-parse', 'HEAD'], capture_output=True, text=True)
        return r.stdout.strip() or 'unknown'

    def limit(s, job):
        """the seconds that a job may take: of a whole file, of a function, or of one with the few compiles of a trial"""
        return s.opt['file_limit'] if len(job) == 6 else 0 if len(job) != 5 else s.opt['trial_limit'] if job[4] < s.opt['budget'] else s.opt['limit']

    def same(s, job):
        """what the jobs of one function, or of one file, have in common: one that has not ended under some switches is not tried under others"""
        n = os.path.basename(job[1])[:-4] if len(job) in (5, 6) else None; return None if n is None or os.path.basename(os.path.dirname(job[1])) != 'objects' else job[2] if len(job) == 5 else n

    def pool(s, jobs, run=_run, start=_start, keep=None, wrap=None):
        """{key: result}, in parallel; big functions first so that no long one is left for the end. keep(job, result): called when each is there.
        wrap(run, job): what a worker does in the place of run(job)"""
        if not jobs: return {}
        # no object is a mistake of the caller's, not something the decompiler says of the function
        gone = sorted({j[1] for j in jobs if isinstance(j[1], str) and not os.path.exists(j[1])})
        if gone: raise FileNotFoundError('not written: ' + ' '.join(gone))
        args = s.decompiler, s.lib, s.include; name = lambda j: j[2] if len(j) == 5 else os.path.basename(str(j[1]))[:-4] if len(j) == 6 else str(j[0]); t0 = time.time(); call = functools.partial(wrap, run) if wrap else run
        def say(n, of, now): print(f'  {s.step or "at work"}: {n} of {of} {"files" if len(jobs[0]) == 6 else "functions" if len({j[2] for j in jobs}) == of else "trials"} after {time.time() - t0:.0f} s' + (f'; the longest at work: {name(now[0][0])}, {now[0][1]:.0f} s' if now else ''), flush=True)
        kept = lambda j, r: s.passed(j, r) if isinstance(r, workers.Late) else keep(j, r) if keep else None
        got = workers.work(jobs, call, start, args, min(s.workers, len(jobs)), s.limit, s.same, s.late, kept, say); by = {j[0]: j for j in jobs}
        late = {k: r for k, r in got.items() if isinstance(r, workers.Late)}
        if late: got.update(s.instead(run, {k: (by[k], r) for k, r in late.items()}, start))
        return got

    def passed(s, job, late):
        """a job has just been stopped"""

    def instead(s, run, late, start=_start):
        """{key: the result} of jobs that gave none: {key: (job, workers.Late)}. `late` in it says that it is the clock's, or the machine's, and not the decompiler's"""
        if run is _join: raise RuntimeError('the names of the files: ' + next(iter(late.values()))[1].why)
        say = lambda r: dict(why=[r.why], text='', seconds=r.limit or 0, late=r.limit or 'ended')
        if run is _whole: return {k: dict(say(r), verdict='FAILED', funcs={}, data=[], names={}) for k, (_, r) in late.items()}
        if run is _alone: return workers.work([(k, r.why) for k, (_, r) in late.items()], _left_out, start, (s.decompiler, s.lib, s.include), 1)
        return {k: dict(say(r), verdict='INCOMPLETE', score=None, gotos=0, compiles=0) for k, (_, r) in late.items()}

    # ---------------------------------------------------------------- objects, switches
    def step_objects(s):
        s.P.analyse(); s.P.write(); s.ready = True; includes.root(s.cfg.home, s.headers)
        c = s.P.summary; print(f"objects: {c['functions']} functions ({c['bytes']} bytes) in {c['modules']} modules, {c['fixups']} fixups, {c['variables']} variables, {c['strings']} strings, {c['sure_strings']} of them sure")
        for l in c.get('table', ()): print('objects: ' + l)

    def need(s):
        """the analysis, for a step run by itself: with the switches an earlier run settled"""
        if s.ready: return
        t = os.path.join(s.out, 'trial.json'); s.P.analyse(fresh=False); s.ready = True; includes.root(s.cfg.home, s.headers)
        if os.path.exists(t):
            s.P.trial = {int(a, 16): {tuple(x == '+' for x in c): v for c, v in d.items()} for a, d in json.load(open(t)).items()}
            f = os.path.join(s.out, 'firm.json'); s.P.firm = set(json.load(open(f))) if os.path.exists(f) and 'firm' in s.P.rules else set()
            s.P.modules(s.cfg.c_opts)
        s.settled()
        s.P.write(); s.symbols()

    def base_opts(s):
        """the project's switches without the ones a module decides"""
        return re.sub(r'\s*-(N|k|G|O|Z|1|Y|y|v)-?(?=\s|$)', '', ' ' + s.cfg.c_opts).split()

    def opts(s, sw):
        b = s.base_opts(); return b + [t for x, t in (('1', '-1' if '-2' not in b else ''), ('G', '-G'), ('O', '-O'), ('N', '-N'), ('k', '-k-'), ('Z', '-Z'), ('Y', '-Y'), ('Yo', '-Yo'), ('y', '-y')) if t and sw.get(x)]

    def firm(s):
        """a function exact under other switches than its file's: is that for want of compiles under the file's? With all
        a function may take it is exact there too, and shows nothing, or it is not, and is of another file (P.firm)"""
        P = s.P; P.firm = set(); done = set()
        while True:
            P.modules(s.cfg.c_opts); P.write(); c = lambda f: setting(f.module.sw)
            odd = [f for f in P.fns if 0 in P.trial.get(f.start, {}).values() and P.miss(f, c(f)) >= 1 and (f.start, c(f)) not in done]
            if not odd: break
            jobs = [((f.start, c(f)), os.path.join(s.out, 'objects', f.module.name + '.OBJ'), f.name, s.opts({**switched(c(f)), **P.own_switches(f)}), s.opt['budget']) for f in odd]
            for (a, x), r in s.pool(jobs).items():
                if r['verdict'] == 'EXACT': P.trial[a][x] = 0; P.firm.discard(a)
                else: P.firm.add(a)
            done |= {j[0] for j in jobs}
        json.dump(sorted(P.firm), open(os.path.join(s.out, 'firm.json'), 'w'))
        if done: print(f"switches: {len({a for a, _ in done})} functions exact under others than their file's, {len(P.firm)} of them not under its with every compile")
        return len(done)

    def leaning(s):
        """the compiler gives the same bytes for the same source and switches, so a function that comes back exact shows its file's. How
        far one is that comes back exact under none shows nothing while the trial has not taken all its compiles: that is how
        long the decompiler is on its way. Where nothing else is between two settings of a file, its functions never exact
        are tried under both with every compile a function may take. One found so counts as what it is; what the trial said
        of the others stays"""
        P = s.P; done = set()
        while True:
            P.modules(s.cfg.c_opts); P.write(); fits = lambda f, c: all(f.sw.get(x) in (None, v) for x, v in zip('GO', c)) and (f.joins > 1 if len(c) > 3 else not (c[1] and f.joins == 3))
            want = [(f, c) for m in P.mods for f in m.fns if m.leans and f.start in P.trial and 0 not in P.trial[f.start].values() for c in [setting(m.sw), *m.leans] if fits(f, c) and (f.start, c) not in done]
            if not want: break
            jobs = [((f.start, c), os.path.join(s.out, 'objects', f.module.name + '.OBJ'), f.name, s.opts({**switched(c), **P.own_switches(f)}), s.opt['budget']) for f, c in want]
            for (a, c), r in s.pool(jobs).items():
                if r['verdict'] == 'EXACT': P.trial[a][c] = 0
            done |= {j[0] for j in jobs}
        if done: print(f"switches: {len({a for a, _ in done})} functions exact under none, between two settings of their file, tried with every compile: {sum(0 in P.trial[a].values() for a in {a for a, _ in done})} exact")
        return len(done)

    def lines(s, tried):
        """line numbers are a file's by a function that is found with them and not without. The others were tried without, and one with a jump
        in it can be one that is not found with them: that is against it"""
        P = s.P; n = 0
        while True:
            P.modules(s.cfg.c_opts); P.write(); want = [(f, c) for m in P.mods for c in [setting(m.sw)] if len(c) > 3 for f in m.fns if f.joins and c not in P.trial.get(f.start, {})]
            if not want: return n
            n += tried(want)

    def step_switches(s):
        s.need(); P = s.P; P.trial = {}; n = 0; t0 = time.time(); of = {int(a, 16): v for a, v in s.opt.get('switches_budget_of', {}).items()}
        if of.keys() - P.at.keys(): sys.exit('exe2c: switches_budget_of: no function begins at ' + ' '.join(f'{a:04X}' for a in sorted(of.keys() - P.at.keys())))
        def tried(want):
            jobs = [((f.start, c), os.path.join(s.out, 'objects', f.module.name + '.OBJ'), f.name, s.opts({**switched(c), **P.own_switches(f)}), of.get(f.start, s.opt['switches_budget'])) for f, c in want]
            jobs.sort(key=lambda j: -(P.at[j[0][0]].end - j[0][0]))
            for (a, c), r in s.pool(jobs).items(): P.trial.setdefault(a, {})[c] = 0 if r['verdict'] == 'EXACT' else r['score']
            return len(jobs)
        # -G and -O first; then -Z, under what each file turned out to have
        if 'trials' in P.rules: n += tried([(f, c) for f in P.fns for c in P.unlined(f)])
        # and line numbers, for those not found whose code shows ends that -O would have joined
        lost = lambda f: 0 not in P.trial.get(f.start, {}).values(); n += tried([(f, c) for f in P.fns if lost(f) for c in P.lined(f)])
        # a function exact under none of them may need -Z, and then nothing yet says which -G and -O it has
        if 'zeta' in P.rules: n += tried([(f, c) for f in P.fns if lost(f) for c in [*P.unlined(f, True), *P.lined(f, True)]])
        # what line numbers change does not always leave such ends: one that only comes near, with -O, and has a jump is tried with them where it came nearest
        if 'lines' in P.rules: n += tried([(f, (*c, True)) for f in P.fns if f.joins == 1 and lost(f) for c in [P.nearest(f)] if c and c[1]])
        P.modules(s.cfg.c_opts); P.write()                      # the files just cut have objects of their own
        n += tried([(f, c) for f in P.fns for c in [setting({**f.module.sw, 'Z': True})] if c not in P.trial.get(f.start, {})])
        if 'lines' in P.rules: n += s.lines(tried)
        if 'leaning' in P.rules: n += s.leaning()
        if 'firm' in P.rules: n += s.firm()
        json.dump({f'{a:04X}': {''.join('+' if x else '-' for x in c): v for c, v in t.items()} for a, t in sorted(P.trial.items())}, open(os.path.join(s.out, 'trial.json'), 'w'), indent=0)
        P.modules(s.cfg.c_opts); P.write()
        print(f'switches: {n} trials, {time.time() - t0:.0f} s; {len(P.mods)} modules')
        for m in P.mods: print(f'  {m.name} {m.start:04X}-{m.end - 1:04X} {len(m.fns):4d} functions  {" ".join(s.opts(m.sw)):28} {"not settled by the code: " + " ".join("-" + x for x in m.open) if m.open else ""}')

    # ---------------------------------------------------------------- decompile
    def step_decompile(s):
        s.need(); P = s.P; jobs = []
        for m in P.mods:
            o = s.opts(m.sw)
            for f in m.fns: jobs.append((f.start, os.path.join(s.out, 'objects', m.name + '.OBJ'), f.name, o, s.opt['budget']))
        jobs.sort(key=lambda j: -(P.at[j[0]].end - j[0])); t0 = time.time(); res = s.pool(jobs); s.fns = []
        if 'settle' in P.rules: s.settle(res)
        if 'unused' in P.rules: s.unused(res)
        for d in ('src', 'targets', 'obj'): shutil.rmtree(os.path.join(s.out, d), ignore_errors=True)
        for d in ('src', 'targets', 'obj'): os.makedirs(os.path.join(s.out, d), exist_ok=True)
        for m in P.mods:
            for f in m.fns:
                r = res[f.start]; e = dict(name=f.name, start=f.start, end=f.end, module=m.name, opts=' '.join(s.opts(m.sw)), stem=f'F{f.start:04X}', note=f.note, **{k: r[k] for k in ('verdict', 'score', 'why', 'gotos', 'compiles')}, **({'late': r['late']} if 'late' in r else {}))
                s.fns.append(e)
                if r['verdict'] != 'INCOMPLETE': s.source(e, r['text'])
        s.symbols(); s.save(); n = {v: [f for f in s.fns if f['verdict'] == v] for v in ('EXACT', 'NEAR', 'INCOMPLETE')}
        print(f'decompile: {len(s.fns)} functions in {time.time() - t0:.0f} s: ' + ', '.join(f'{len(x)} {v} ({sum(f["end"] - f["start"] for f in x)} bytes)' for v, x in n.items())); s.say_late([f for f in s.fns if 'late' in f])

    def say_late(s, L):
        """the functions, or files, for which there was not the time: another machine, or another limit, can give something else for these, and for no others"""
        if L: print(f'{s.step or "decompile"}: {len(L)} of them stopped before the decompiler had an answer, so this is the clock\'s result and not the program\'s: ' + ', '.join(f"{f['name']} ({f['why'][0]})" for f in L[:8]) + (' ...' if len(L) > 8 else ''))

    def settle(s, res):
        """a file's switches that its code leaves open: the functions not found are tried under the others that
        fit as well, and the file has those if so more of its functions come back exact, all counted"""
        job = lambda m, f, c: ((f.start, c), os.path.join(s.out, 'objects', m.name + '.OBJ'), f.name, s.opts({**m.sw, **switched(c)}), s.opt['budget'])
        exact = lambda r: r['verdict'] == 'EXACT'; t0 = time.time(); M = [m for m in s.P.mods if m.ties]
        # (with line numbers in place of none, or the other way, only a function with ends that they can change is another)
        alike = lambda m, f, c: c[:3] == setting(m.sw)[:3] and f.joins < 2
        got = s.pool([job(m, f, c) for m in M for f in m.fns if not exact(res[f.start]) for c in m.ties if not alike(m, f, c)]); want = []
        for m in M:
            n, c = max(((sum(exact(got[f.start, c]) for f in m.fns if (f.start, c) in got), c) for c in m.ties), key=lambda x: (x[0], -m.ties.index(x[1])))
            if n: want.append((m, c))
        got.update(s.pool([job(m, f, c) for m, c in want for f in m.fns if exact(res[f.start])])); done = {}
        got.update(s.pool([job(m, f, c) for m, c in want for f in m.fns if (f.start, c) not in got]))
        for m, c in want:
            if sum(exact(got[f.start, c]) for f in m.fns) <= sum(exact(res[f.start]) for f in m.fns): continue
            m.sw.update(switched(c)); done[f'{m.start:04X}'] = ''.join('+' if x else '-' for x in c); res.update({f.start: got[f.start, c] for f in m.fns})
        json.dump(done, open(os.path.join(s.out, 'settled.json'), 'w')); s.P.write()
        print(f'settle: {len(got)} trials, {time.time() - t0:.0f} s; {len(done)} files with other switches' + ''.join(f' {k} {v}' for k, v in done.items()))

    def framed(s, near, run=_run):
        """{function: what run says of it without -k-}, of the functions of the files under -k- with a frame that nothing uses, `near` those that did not
        come back exact. Such a function has a parameter that it does not use (exeobj.signs); the decompiler does not see it, and finds the function
        without -k-"""
        L = [(m, f) for m in s.P.mods if m.sw.get('k') for f in m.fns if f.start in s.P.unused and near(m, f)]
        return s.pool([((m.name, f.name), os.path.join(s.out, 'objects', m.name + '.OBJ'), f.name, s.opts({**m.sw, 'k': False}), s.opt['budget']) for m, f in L], run)

    def unused(s, res):
        """the C of a function with a parameter it does not use gets one. The judge says whether that is it"""
        got = s.framed(lambda m, f: res[f.start]['verdict'] != 'EXACT'); n = 0
        for (_, name), r in got.items():
            text, k = re.subn(rf'^([^\n;]*\b{name.lstrip("_")}\()void(\)\s*\{{)', r'\1int unused\2', r['text'], flags=re.M)
            if r['verdict'] == 'EXACT' and k == 1: res[s.P.fn_named[name]] = {**r, 'text': text}; n += 1
        if got: print(f'unused: {len(got)} functions with a frame for a parameter they do not use, {n} found so')

    def settled(s):
        """what settle() found in an earlier run"""
        t = os.path.join(s.out, 'settled.json'); d = json.load(open(t)) if os.path.exists(t) and 'settle' in s.P.rules else {}
        for m in s.P.mods:
            if f'{m.start:04X}' in d: m.sw.update(switched([x == '+' for x in d[f'{m.start:04X}']]))

    def source(s, e, text, src='src'):
        """one function as a source of its own. The bodies the decompiler stands in for functions of the
        same file become declarations: in near code a call to either is the same bytes, and the
        function's own file has only the function"""
        mine = e['name'].lstrip('_').lower()
        def decl(m): return m.group(0) if m.group(2).lower() == mine else m.group(1).rstrip() + ';'
        # where each file has a code segment, the two calls differ: judged() takes the function out
        if not s.P.far_code: text = re.sub(r'^([^\n{};/#]*?\b(\w+)\s*\([^{};]*\))\s*\{\s*(?:/\*.*?\*/\s*)?(?:return[^;{}]*;\s*)?\}[^\n]*$', decl, text, flags=re.M)
        text = s.numerals(e, s.literals(text, e))
        head = f"/* target: {e['stem']} */\n/* opts: {e['opts']} */\n/* {e['name']}: recovered by tools/exe2c.py */\n"
        p = os.path.join(s.out, src, e['stem'] + '.C'); os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w', encoding='latin1').write(head + text)
        pub = e['name'][1:] if e['name'].startswith('_') else e['name']
        s.r.write_table(e['stem'], s.r.hdr + e['start'], e['end'] - e['start'], e['start'] - s.P.origin(e['start']), [(0, pub)], 'one function, found by tools/exeobj.py')
        return p

    def literals(s, text, e=None):
        """a string the decompiler wrote as a piece of the variable before it (`&g_1234[56]`), or as a
        variable because it does not read as text or is read a letter at a time (exeobj.py's odd), as the
        string it is for exeobj.py: the bytes of the code are the same, those of the data are not"""
        S = s.P.strings; quoted = lambda v: '"' + ''.join(chr(c) if 32 <= c < 127 and c not in b'"\\?' else '\\%03o' % c for c in s.P.ds[v:v + S[v] - 1]) + '"'
        chars = set(re.findall(r'^extern (?:unsigned |signed )?char g_([0-9A-F]{4})\[', text, re.M))
        def one(m):
            v = int(m.group(1), 16) + int(m.group(2), 0)
            if m.group(1) not in chars or v not in S or 'pieces' not in s.P.rules: return m.group(0)
            return quoted(v)
        text = re.sub(r'&g_([0-9A-F]{4})\[(\d+|0x[0-9A-Fa-f]+)\]', one, text)
        # a name of the text's place: odd's own, or where the text stands in the data of the file (`data_1`), or of another
        lo = s.P.at[e['start']].module.data[0] if e else 0
        for x in re.finditer(r'^extern ((?:unsigned |signed )?char) (g_([0-9A-F]{4})|data_([0-9a-f]+))(\[\])?;\n', text, re.M):
            n = x.group(2); v = int(x.group(3), 16) if x.group(3) else lo + int(x.group(4), 16)
            if v not in s.P.odd and not ('places' in s.P.rules and v in S and v not in s.P.vars): continue
            q = quoted(v); q = q if x.group(1) == 'char' else f'(({x.group(1)} *){q})'
            text = re.sub(rf'&?\b{n}\b(?!\[)' if x.group(5) else rf'(?<!&)\b{n}\b', lambda m: q + ('' if x.group(5) else '[0]'), text.replace(x.group(0), ''))
            if x.group(5): text = re.sub(rf'\b{n}\b(?=\[)', lambda m: q, text)
            else: text = re.sub(rf'&{n}\b', lambda m: q, text)
        return text

    def numeral(s, v, n):
        """the C of the n-byte floating number at DS:v. A float as one: the compiler reads 80 bits, and
        keeps as a float only what is one exactly"""
        b = s.P.ds[v:v + n]; f = struct.unpack('<f' if n == 4 else '<d', b)[0]
        q = repr(f) if n == 8 else next(f'{f:.{k}g}' for k in range(1, 18) if struct.pack('<f', float(f'{f:.{k}g}')) == b)
        return (q if '.' in q or 'e' in q else q + '.0') + ('f' if n == 4 else '')

    def numerals(s, e, text):
        """a floating constant the decompiler left as a place of the file's data (`data_82`), as the number"""
        lo = s.P.at[e['start']].module.data[0]
        for x in re.finditer(r'^extern (?:float|double) data_([0-9a-f]+);\n', text, re.M):
            v = lo + int(x.group(1), 16); n = s.P.consts.get(v)
            if n not in (4, 8) or 'numerals' not in s.P.rules: continue
            q = s.numeral(v, n)
            text = re.sub(rf'\bdata_{x.group(1)}\b', lambda m: q if q[0] != '-' else f'({q})', text.replace(x.group(0), ''))
        return text

    def symbols(s):
        """every name of the objects with its address: from exeobj.py, not from the C"""
        P = s.P
        with open(os.path.join(s.out, 'symbols.tsv'), 'w') as o:
            o.write('# name\taddress\tname source\n# generated by tools/exe2c.py from tools/exeobj.py\'s names\n'); done = set()
            def put(n, a, w):
                if n not in done: done.add(n); o.write(f'{n}\t{a}\t{w}\n')
            for n, a in sorted(P.given.items()): put(n, P.reached(a), 'recovered')
        # the floating constants, for verify.py (fconst.py): places that nothing in the program changes
        with open(os.path.join(s.out, 'constants.tsv'), 'w') as o:
            maybe = {d['val']: d['why'] for d in P.doubts if d['kind'] == 'constant or variable' and d['val'] in P.sizes}
            o.write('# address\tbytes\tin doubt because\n# generated by tools/exe2c.py: the places tools/exeobj.py found to be constants\n' + ''.join(f'{P.reached(f"DS:{v:04X}")}\t{n}\n' for v, n in sorted(P.consts.items()) if v not in P.held) + ''.join(f'{P.reached(f"DS:{v:04X}")}\t{P.sizes[v]}\t{w}\n' for v, w in sorted(maybe.items())))

    def save(s): json.dump(s.fns, open(os.path.join(s.out, 'exe2c.json'), 'w'), indent=1)
    def load(s):
        if not hasattr(s, 'fns'): s.fns = json.load(open(os.path.join(s.out, 'exe2c.json')))
        return s.fns

    # ---------------------------------------------------------------- judge
    def judge(s, files, where=None):
        """{path: (match, why)}: each source built by build.py, then match.py and verify.py; the why of a
        match is what verify.py found doubtful. where: a
        directory for the objects other than obj/, which holds the good sources' and nothing else"""
        if not files: return {}
        old = s.r.dcfg_path; objs = os.path.join(where or s.out, 'obj')
        if where:
            os.makedirs(objs, exist_ok=True); s.r.dcfg_path = os.path.join(where, 'exhume.toml')
            was = 'build = ' + json.dumps(os.path.join(s.out, 'obj')); t = open(old).read()
            if t.count(was) != 1: sys.exit(f'exe2c: no {was} in {old}')
            open(s.r.dcfg_path, 'w').write(t.replace(was, 'build = ' + json.dumps(objs)))
        try: return s.judged(files, objs)
        finally: s.r.dcfg_path = old

    def judged(s, files, objs):
        # no object of an earlier build is judged in the place of one that was not built
        obj = lambda p: os.path.join(objs, os.path.splitext(os.path.basename(p))[0])
        for p in files: shutil.rmtree(obj(p), ignore_errors=True)
        b = s.r.tool('build.py', *files, '--batch', '12', check=False)
        if not any(os.path.exists(os.path.join(obj(p), os.path.basename(obj(p)) + '.OBJ')) for p in files): sys.exit('exe2c: build.py built nothing: ' + (b.stdout + b.stderr)[-600:])
        def one(p):
            path = os.path.join(obj(p), os.path.basename(p)[:-2] + '.OBJ')
            if not os.path.exists(path): return p, (False, 'build: no object')
            if s.P.far_code:                                 # the function without the file's stand-ins
                name = re.search(r'^/\* (\w+): recovered by', open(p, encoding='latin1').read(), re.M).group(1); b = open(path, 'rb').read()
                try: b = objwrite.alone(b, name)
                except ValueError as x: return p, (False, f'object: {x}')
                open(path, 'wb').write(b)
            # verify.py takes a name it does not know as a new one: here every name has its address already
            o = fixups.fixups(open(os.path.join(obj(p), os.path.basename(p)[:-2] + '.OBJ'), 'rb').read()); used = {f['target'][1] for f in o['fixups'] if f['target'][0] == 2}
            new = [n for k, n in enumerate(o['ext']) if k in used and n not in s.P.given and n not in fpu.NAMES]
            if new: return p, (False, 'verify: a name without an address: ' + ' '.join(new))
            m = s.r.tool('match.py', p, '--no-build', check=False); last = lambda t, n: ' / '.join(x.strip() for x in [l for l in t.strip().splitlines() if l.strip()][-n:]) or 'no output'
            if 'WHOLE SEGMENT MATCHES' not in m.stdout: return p, (False, 'match: ' + last(m.stdout + m.stderr, 1))
            v = s.r.tool('verify.py', p, check=False)
            if v.returncode or 'fixups and data verified' not in v.stdout: return p, (False, 'verify: ' + last(v.stdout + v.stderr, 3))
            return p, (True, ' / '.join(x for x in v.stdout.splitlines() if x.startswith('DOUBTFUL')))
        with cf.ThreadPoolExecutor(s.workers) as ex: return dict(ex.map(one, files))

    def between(s, a):
        """(address, bytes) of the data between the initial values function a copies and its strings"""
        s.need(); P = s.P; v = {r.val for r in P.refs if r.fn == a and r.space == 'data' and r.val in P.values}
        if not v or 'fill' not in P.rules: return None
        end = max(x + P.values[x] for x in v); inside = {r.val for r in P.dref if any(x <= r.at - P.dg < x + P.values[x] for x in v)}
        S = [r.val for r in P.refs if r.fn == a and r.val in P.strings and r.space == 'data'] + [x for x in inside if x in P.strings]
        return (end, P.ds[end:min(S)]) if S and min(S) > end else None

    def step_judge(s):
        s.need(); fns = s.load(); src = {f['stem']: os.path.join(s.out, 'src', f['stem'] + '.C') for f in fns if f['verdict'] == 'EXACT'}
        res = s.judge(list(src.values()))
        # alone in its file, a function has its locals' initial values right before its strings; in
        # the original the rest of the file's data stands between. verify.py refuses that: judged
        # again with those bytes, from the EXE, in between
        again = {}
        for f in fns:
            p = src.get(f['stem'])
            if p and res[p][1].startswith('verify'):
                b = s.between(f['start'])
                if b:
                    with open(p, 'a', encoding='latin1') as o: o.write(f"\n/* the file's data between this function's: not its own */\nstatic unsigned char data_{b[0]:04X}[] = {{ {', '.join(map(str, b[1]))} }};\n")
                    again[p] = f; f['filled'] = len(b[1])
        res.update(s.judge(list(again)))
        for f in fns: f['match'], f['judge'] = res.get(src.get(f['stem']), (False, f['verdict']))
        # what is not the compiler's is no failure of the C: it is counted apart. One that has right C stays what it is, whatever it does
        mixed = s.P.mixed_paras()
        for f in fns:
            F = s.P.at[f['start']]
            f['hand'] = '' if f['match'] or f['verdict'] == 'EXACT' else (F.fn and compiled.foreign(s.P, F.fn, s.P.at)) or ('its segment has bytes that are no function\'s, and the compiler makes no such file' if s.P.far_code and s.P.para(F.start) in mixed else '')
        # no check of the bytes sees an address the objects lack a fixup for: the C has it as a number,
        # and the bytes are the same. A number made a pointer, where the program has data, gives it away
        for f in fns: f['numbers'] = s.numbers(open(src[f['stem']], encoding='latin1').read(), f['start']) if f['match'] else []
        U = typeflow.unsettled(s.P)
        for f in fns: f['doubtful'] = [[a, v, t, w] for a, v, t, w in U.get(f['start'], ())] + [[None, v, 'number', 'the C makes a pointer of it'] for v in f['numbers']] if f['match'] else []
        # a number the 8087 only reads, but beside something that could change it: a constant of the source or a variable
        for f in fns:
            if f['match'] and f['judge']: f['doubtful'] += [[None, int(x, 16), 'constant', 'a constant, or a variable: what stands beside it could change it'] for x in re.findall(r'; DS:([0-9A-F]+) is', f['judge'])]
            if f['match']: f['doubtful'] += [[r.ip, r.val, 'variable', 'a constant, or a variable: what stands beside it could change it'] for r in sorted((r for r in s.P.refs if r.fn == f['start'] and r.space == 'data' and r.val in s.P.maybe), key=lambda r: r.ip)]
        with open(os.path.join(s.out, 'doubtful.tsv'), 'w') as o:
            o.write('# matching function\twhere\tvalue\ttaken for\twhy it is in doubt\n')
            for f in fns:
                for a, v, t, w in f['doubtful']: o.write(f"{f['name']}\t{'' if a is None else s.P.where(a)}\t{v:04X}\t{t}\t{w}\n")
        s.save(); ok = [f for f in fns if f['match']]; size = lambda L: sum(f['end'] - f['start'] for f in L); bad = [f for f in ok if f['doubtful']]; hand = [f for f in fns if f['hand']]; ours = [f for f in fns if not f['hand']]
        print(f'judge: {len(ok)} of {len(ours)} functions match ({size(ok)} of {size(ours)} bytes, {100 * size(ok) / max(1, size(ours)):.1f}%); {sum(bool(f["gotos"]) for f in ok)} with goto')
        if hand: print(f'judge: {len(hand)} more, {size(hand)} bytes, are hand-written, by what they do, and not counted there: the step `assembler` has them; exe2c.json says what shows each')
        print(f'judge: {len(ok) - len(bad)} of them clean ({size(ok) - size(bad)} bytes), {len(bad)} doubtful ({size(bad)} bytes)')
        for f in ok:
            if f['doubtful']: print(f"  matches, but an address or a number: {f['name']}: {' '.join(sorted({f'{x[1]:04X}' for x in f['doubtful']}))}")
        for f in fns:
            if f['verdict'] == 'EXACT' and not f['match']: print(f"  exact for the decompiler, refused: {f['name']}: {f['judge']}")

    def numbers(s, t, start):
        """the numbers a source makes a near or far pointer into DGROUP of"""
        # (in huge only a near pointer can lack a segment, and its number is counted from the file's own)
        if s.P.huge: f = s.P.at[start]; return sorted(x for x in {s.P.within(f, int(x, 0)) for x in re.findall(r'\bnear\s*\*\)\s*\(?(0x[0-9A-Fa-f]+|[0-9]+)\b', t)} if s.P.c0_data <= x < s.P.bss_end)
        v = {int(x, 0) for x in re.findall(r'\*\)\s*\(?(0x[0-9A-Fa-f]+|[0-9]+)\b', t)}
        return sorted(x for x in v if s.P.c0_data <= x < s.P.bss_end)

    # ---------------------------------------------------------------- files
    def compiler(s):
        """(stem, switches, C) -> the object of a whole file, or None"""
        import tcc101
        C = tcc101.Compiler(s.lib)
        return lambda name, sw, t: C.compile(['-c', '-w-', *includes.flags(t), *s.opts(sw), name + '.C'], files={name + '.C': t.encode('latin1')}, root=s.include).outputs.get(name + '.OBJ')

    def externs(s, path):
        o = fixups.fixups(open(path, 'rb').read()); return {*o['pubs'], *o['ext']}

    def renamed(s):
        """newnames.tsv of the step `files`"""
        return dict(l.split('\t')[:2] for l in open(os.path.join(s.out, 'newnames.tsv')) if l[0] != '#')

    def new_names(s):
        """newnames.tsv: the variables that have another name in the files' C than in the objects and in src/"""
        with open(os.path.join(s.out, 'newnames.tsv'), 'w') as o:
            o.write("# name\tname in the files\taddress\n# the compiler lays a file's _BSS out by its names: with these it has the order of the EXE\n" + ''.join(f'{a}\t{b}\t{s.P.given[a]}\n' for a, b in sorted(s.names.items())))

    def mends(s):
        """what the link learnt of other files is not of these"""
        p = os.path.join(s.out, 'mended.json'); s.P.mends = None
        if os.path.exists(p): os.unlink(p)

    def step_files(s):
        s.need(); s.mends(); P = s.P; fns = {f['start']: f for f in s.load()}; t0 = time.time(); d = os.path.join(s.out, 'files'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        obj = lambda m: os.path.join(s.out, 'objects', m.name + '.OBJ'); size = lambda m: m.end - m.start
        jobs = sorted([((m.name, f.name), obj(m), f.name, s.opts(m.sw), s.opt['budget']) for m in P.mods for f in m.fns], key=lambda j: -(P.at[P.fn_named[j[2]]].end - P.fn_named[j[2]]))
        one = s.pool(jobs, _alone); s.files = []
        if 'unused' in P.rules: one.update({k: b for k, b in s.pool([(k, one[k], b) for k, b in s.framed(lambda m, f: True, _alone).items()], _given).items() if b})
        job = lambda m, names: (m.name, obj(m), s.opts(m.sw), s.opt['budget'], {f.name: one[m.name, f.name] for f in m.fns}, names); M = sorted(P.mods, key=size, reverse=True)
        W = s.pool([job(m, None) for m in M], _whole); comp = s.compiler()
        # the compiler lays _BSS out by its table of names, so a file can need other names for its variables than their
        # addresses; the variables are other files' too, so one map is made of all, and each file it touches is written again
        s.names, wrong = s.pool([('names', {m.name: W[m.name]['names'] for m in M if W[m.name]['names']}, sorted(P.given))], _join)['names'] if any(r['names'] for r in W.values()) else ({}, [])
        W.update(s.pool([job(m, s.names) for m in M if W[m.name]['names'] or s.names.keys() & s.externs(obj(m))], _whole)); P.rename(s.names); s.new_names()
        for w in wrong: print('files: names in doubt, not changed: ' + w)
        for m in P.mods:
            r = W[m.name]; e = dict(name=m.name, functions=len(m.fns), exact=sum(v[0] == 'EXACT' for v in r['funcs'].values()), bytes=size(m), data=m.data[1] - m.data[0], bss=m.bss[1] - m.bss[0], whole=r['verdict'], why=r['why'], **({'late': r['late']} if 'late' in r else {}))
            v = wholefile.Verdict('differs', {f.name: 'no C' for f in m.fns}, '', '', ['no file'])
            if r['text'] and (P.huge or P.far_of):
                t = P.declared(m, r['text'], s.names)
                r['text'] = next((x for x in (P.below(m, t, s.names), t) if comp(m.name, m.sw, x)), r['text'])
            if r['text']:
                open(os.path.join(d, m.name + '.C'), 'w', encoding='latin1').write(r['text'])
                a, b = comp(m.name, m.sw, r['text']), comp(m.name, m.sw, re.sub(r'(?m)^static ', '', r['text']))
                if a and b:
                    open(os.path.join(d, m.name + '.OBJ'), 'wb').write(a); v = wholefile.judge(P, m, a, b)
                    if v.file != 'equal': os.makedirs(os.path.join(d, 'named'), exist_ok=True); open(os.path.join(d, 'named', m.name + '.OBJ'), 'wb').write(b)          # for the step `assembler`
                else: v = v._replace(why=['it does not compile'])
                # (kept only where more functions are right with it)
                t = wholefile.stand_ins(m, r['text']) if P.far_code and v.file != 'equal' else r['text']; good = lambda v: sum(x is None for x in v.functions.values())
                a, b = (comp(m.name, m.sw, x) for x in (t, re.sub(r'(?m)^static ', '', t))) if t != r['text'] else (None, None)
                if a and b:
                    w = wholefile.judge(P, m, a, b)
                    if good(w) > good(v):
                        v = w._replace(functions={n: 'not in the file' if v.functions.get(n) == 'not in the file' else x for n, x in w.functions.items()}); r['text'] = t; os.makedirs(os.path.join(d, 'named'), exist_ok=True)
                        for x, y in (('C', t.encode('latin1')), ('OBJ', a), (os.path.join('named', m.name + '.OBJ'), b)): open(os.path.join(d, x if os.sep in x else m.name + '.' + x), 'wb').write(y)
            e.update(exe=v.file, right=sum(x is None for x in v.functions.values()), wrong={n: x for n, x in v.functions.items() if x}, exe_data=v.data, exe_bss=v.bss, exe_why=v.why); s.files.append(e)
            # the same functions by both ways: the file cannot take a match away, but it can show one to be wrong
            e['against'] = [n for n, x in v.functions.items() if x and fns[P.fn_named[n]].get('match') and r['funcs'].get(n, [''])[0] == 'EXACT']
        json.dump(s.files, open(os.path.join(s.out, 'files.json'), 'w'), indent=1)
        with open(os.path.join(s.out, 'files.tsv'), 'w') as o:
            o.write('# file\tfunctions\tright in the EXE\tcode\t_DATA\t_BSS\tthe decompiler, against the object\tagainst the EXE\t_DATA against the EXE\t_BSS against the EXE\twhy\n')
            for e in s.files: o.write('\t'.join(map(str, (e['name'], e['functions'], e['right'], e['bytes'], e['data'], e['bss'], e['whole'], e['exe'], e['exe_data'] or 'right', e['exe_bss'] or 'right', '; '.join([*e['exe_why'], *(f'{n}: {x}' for n, x in list(e['wrong'].items())[:3]), *e['why'][:3]])))) + '\n')
        n = lambda k, v: sum(e[k] == v for e in s.files)
        print(f'files: {len(s.files)} in {time.time() - t0:.0f} s; the decompiler, against the objects: ' + ', '.join(f"{n('whole', v)} {v}" for v in ('IDENTICAL', 'HOLES', 'FUNCTIONS', 'JOINED', 'PARTIAL', 'ASSEMBLER', 'FAILED') if n('whole', v)))
        print(f'files: {len(s.names)} variables with another name, for the order of _BSS; {len(wrong)} in doubt')
        print(f"files: against the EXE: {n('exe', 'equal')} equal ({sum(e['bytes'] for e in s.files if e['exe'] == 'equal')} bytes of code), {n('exe', 'order')} but for the order of _BSS, {n('exe', 'differs')} differ; {sum(e['right'] for e in s.files)} of {len(fns)} functions right in their file"); s.say_late([e for e in s.files if 'late' in e])

    # ---------------------------------------------------------------- the assembler of what has no right C
    def assemble(s, cfg, where, jobs):
        """{stem: (TASM's log, its object or None)} of sources {stem: text}"""
        return objasm.assemble(cfg, where, jobs)

    def program(s, cfg, files, d, apart=()):
        """objasm.program() of this program, into the directory d. apart: the files that are to have none of their functions from C"""
        P = s.P
        cfg.asm_jobs = s.workers; exact = {P.fn_named[f.name] for m in P.mods for e in files if e['name'] == m.name for f in m.fns if f.name not in e['wrong']}
        obj = lambda *n: open(os.path.join(s.out, 'files', *n), 'rb').read(); part = {}
        for m in P.mods:
            if m.name in apart: continue
            fns = [f for f in m.fns if P.fn_named[f.name] in exact]
            if fns and any(e['name'] == m.name and e['exe'] != 'equal' for e in files) and os.path.exists(os.path.join(s.out, 'files', 'named', m.name + '.OBJ')): part[m.name] = obj(m.name + '.OBJ'), obj('named', m.name + '.OBJ'), fns
        return objasm.program(P, files, d, s.overlaid(files), exact, lambda where, jobs: s.assemble(cfg, where, jobs), part)

    def step_assembler(s):
        s.need(); s.mends(); P = s.P; P.rename(s.renamed()); P.source = None; files = json.load(open(os.path.join(s.out, 'files.json'))); d = os.path.join(s.out, 'asm'); shutil.rmtree(d, ignore_errors=True); t0 = time.time()
        cfg = objasm.assembler(s.r.cfg)
        if not cfg: print('assembler: no TASM.EXE in [toolchain] stage or EXHUME_TASM: what has no right C is copied'); return
        res, errs = s.program(cfg, files, d)
        if res is None: print('assembler: nothing to put it in, the link with copies fails: ' + ' / '.join(errs[:3])); return
        n = lambda k: sum(sum(r[k].values()) for r in res.values() if r['linked'])
        print(f"assembler: {len(P.source.objs)} of {len(res)} sources give what the copies say, {n('instructions')} bytes as instructions and {n('data')} in data directives, with room for {sum(hi - lo for r in res.values() if r['linked'] for _, lo, hi, _ in r['C'])} from the C of {sum(len(r['C']) for r in res.values() if r['linked'])} functions; {sum(r['rounds'] for r in res.values())} assemblies, {time.time() - t0:.0f} s")
        if P.source.laid: print(f'assembler: {len(P.source.laid)} of the objects are laid out again, for the order of the relocations' + (' and what the linker needs to know of overlaid files' if P.flat else ''))
        if s.unseen(): print('assembler: ' + s.unseen())
        for k, r in res.items():
            if not r['linked']: print(f"assembler: {k} is copied: {r['why']}")
        for k, x in srcdir.own(s, P, d).items(): print(f'assembler: {k}: no source for the user: {x}')

    def unseen(s):
        """what the class `unseen` of codemap.py rests on in this program, in words, or ''"""
        p = os.path.join(s.out, 'asm', 'unseen.json'); u = json.load(open(p)) if os.path.exists(p) else {}; c = u.get('control')
        return u and u['stretches'] and f"{u['routines']} of {u['stretches']} stretches that nothing seen reaches read as whole routines, {u['bytes']} bytes, and are written as instructions; the control: asked {c['asked']} times of the program's own data in DGROUP, that was so {c['wrong']} times, wrongly" + ('' if c['asked'] >= 1000 else ', and so few say little') or ''

    def told_apart(s, files, rows, n, library):
        """the bytes of the image by where they come from: {'C', 'library', 'copied', 'instructions': {'shown', 'likely'}, 'data': {why: bytes}, 'alignment': zeros that no
        object has, behind the data of an assembled file},
        and those of the functions whose C is right in a file that is not, so that they are assembler all the same"""
        p = os.path.join(s.out, 'asm', 'assembler.json'); A = json.load(open(p)) if os.path.exists(p) else {}; code = {}; data = {}; P = s.P; part = {n for r in rows if r[1] == 'assembled' for _, _, _, n in A[r[0]]['C']}
        for r in rows:
            if r[1] != 'assembled': continue
            for k, v in A[r[0]]['instructions'].items(): code[k] = code.get(k, 0) + v
            for k, v in A[r[0]]['data'].items(): data[k] = data.get(k, 0) + v
        fn = {f.name: f.end - f.start for f in P.fns}; by = {m.name: m for m in P.mods}; mixed = sum(fn[n] for n in part)
        return dict(C=sum(n['C'][:2]) + mixed, C_in_other_files=mixed, instructions=code, data=dict(sorted(data.items(), key=lambda x: -x[1])), library=library, alignment=sum(n['assembled'][:2]) - sum(code.values()) - sum(data.values()) - mixed, copied=sum(sum(n[k][:2]) for k in ('copied', 'between')),
                    right_in_no_right_file=sum(fn[f.name] for e in files if e['exe'] != 'equal' for f in by[e['name']].fns if f.name not in e['wrong'] and f.name not in part))

    def assembler_controls(s, files, rows, yo, all, equal=True):
        """[[what, object, bytes that differ, whether they are the ones that were changed (None: nothing says where that one is)]]: one instruction and one datum changed in the
        assembler, and one constant in the C of a function that the assembler leaves room for; made again and linked. The linked EXE has to differ from the one without the change in that byte, and in no other. all: the link without the change. Where it is `equal` to the original, the byte is
        where the original has it; where it is not, what lies before can have another length, and the linker's map says where the byte is"""
        P = s.P; cfg = objasm.assembler(s.r.cfg); out = []; done = {}; on = [r[0] for r in sorted(rows, key=lambda r: (-r[2], r[0])) if r[1] == 'assembled']; w = os.path.join(s.out, 'link', 'assembler'); lost = {}; A = json.load(open(os.path.join(s.out, 'asm', 'assembler.json'))) if on else {}; comp = s.compiler(); mods = {m.name: m for m in P.mods}
        def changes(st, was):
            """(what, how the changed object is made)"""
            room = [c[:3] for c in A[st]['C']]; fns = [P.at[P.fn_named[c[3]]] for c in A[st]['C']]
            def assembled(text): b = s.assemble(cfg, w, {st: text})[st][1]; return objasm.fill(b, was, room) if b and room else b
            def compiled(text): a, b = (comp(st, mods[st].sw, x) for x in (text, re.sub(r'(?m)^static ', '', text))); return a and b and objasm.compiled(P, mods[st], was, a, b, fns, False)[0]
            for k, text in objasm.faults(open(os.path.join(s.out, 'asm', st + '.ASM'), encoding='latin1', newline='').read().replace('\r\n', '\n')): yield k, lambda: assembled(text)
            for k, _, text in relink.faults(P, [dict(name=st, exe='equal')]) if fns else ():
                if k == 'constant': yield 'constant of its C', lambda: compiled(text)
        for st in on if cfg else ():
            cfg.asm_jobs = 1; was = P.source.objs[st]; tries = {}
            for k, make in changes(st, was):
                tries[k] = tries.get(k, 0) + 1
                if k in done or tries[k] > 8: continue
                b = make()
                # (one whose records the step laid out as the EXE has them: this one's too, or the frames of its fixups alone would be a difference)
                if b and st in P.source.laid: b = objasm.lay(b, was)
                at = objasm.moved(was, b) if b else None
                if not at or len(at) != 1: continue
                o = objasm.omffix.fixups(was); code, data = objasm.layout(P, st, o); g, x = at[0]; place = code[g][0] + x if g in code else P.dg + data[g] + x if g in data else None
                if not equal: lo = relink.laid(P, all, st, o['segs'][g][:2]); place = None if lo is None else lo + x
                to = os.path.join(s.out, 'link', k.split()[0] + '_asm')
                keep = P.source.objs; P.source.objs = {**keep, st: b}
                with relink.as_it_is(P): c, _, _, errs = relink.link(P, files, to, yo)
                P.source.objs = keep
                if not c: lost[k] = [k, st, None, ' / '.join(errs[:2]) or 'no EXE']; continue
                seen = relink.places(all, to, P); right = seen == [place] if place is not None else None if len(seen) == 1 else False
                done[k] = True; out.append([k, st, len(seen), right])
                print(f"link: control, a changed {k} in the assembler of {st}: ".replace(' of its C in the assembler of ', ' in the C of functions of ') + Stage.sight(len(seen), right))
            if len(done) == 3 or len(done) == 2 and not any(A[x]['C'] for x in on): break
        for k, where in ('instruction', 'the assembler'), ('datum', 'the assembler'), ('constant of its C', 'the C of a function that the assembler leaves room for'):
            if k in lost and k not in done: out.append(lost[k]); print(f'link: control, a changed {k.split()[0]}: not tried: with it the program does not link: {lost[k][3]}')
            elif k == 'constant of its C' and not any(A[x]['C'] for x in on): continue                # (no file has functions of both kinds)
            elif on and cfg and k not in done: out.append([k, '', None, f'{where} has none that can be changed alone']); print(f'link: control, a changed {k.split()[0]}: not tried: {where} has none that can be changed alone')
        shutil.rmtree(w, ignore_errors=True); return out

    @staticmethod
    def sight(n, right):
        """what a control of the assembler saw, in words"""
        return 'NOT SEEN' if not n else f'seen, {n} byte{"s differ" if n > 1 else " differs"}, ' + ('the one changed' if right else 'and nothing says whether it is the one changed' if right is None else 'NOT the one changed' if n == 1 else 'and not only the one changed')

    # ---------------------------------------------------------------- link
    def overlaid(s, files):
        """{overlaid file: its object, compiled from its C once more with -Yo}, for the link. The compiler writes there what the linker
        needs for the stub (omfwrite.c: the comment A1h, the location 5 of a function's offset; objpubs.c: a public for a static
        function whose address is taken), and in code it can keep a frame or a segment as a constant: an object with other bytes, or
        other fixups but for that location, is not the one that was judged, and is not taken"""
        P = s.P; over = {q * 16 for _, q, _, _, _ in P.flat['overlays']} if getattr(P, 'flat', None) and 'overlayopt' in P.rules else (); comp = s.compiler(); out = {}
        for m in P.mods:
            if m.start not in over or not any(e['name'] == m.name and e['exe'] == 'equal' for e in files): continue
            read = lambda x, how, enc=None: open(os.path.join(s.out, 'files', m.name + x), how, encoding=enc).read()
            b = comp(m.name, {**m.sw, 'Yo': True}, read('.C', 'r', 'latin1')); was, now = relink.content(read('.OBJ', 'rb')), relink.content(b) if b else None
            plain = lambda F: [({**f, 'loc': 1 if f['loc'] == 5 else f['loc']}, n) for f, n in F]
            if now and was[:2] == now[:2] and was[2].items() <= now[2].items() and plain(was[3]) == plain(now[3]): out[m.name] = b
            else: print(f'link: {m.name} is overlaid, and its C gives another object with -Yo: the one without it is linked')
        return out

    def step_link(s):
        s.need(); P = s.P; P.rename(s.renamed()); files = json.load(open(os.path.join(s.out, 'files.json'))); d = os.path.join(s.out, 'link'); shutil.rmtree(d, ignore_errors=True)
        P.source = objasm.Assembly.load(P, os.path.join(s.out, 'asm')); yo = s.overlaid(files); c, rows, left, errs = relink.link(P, files, os.path.join(d, 'all'), yo); mended = P.mends.say() if getattr(P, 'mends', None) else []; files = [{**e, 'exe': 'differs'} if mended and e['name'] in P.mends.copies else e for e in files]; n = {k: (sum(r[2] for r in rows if r[1] == k), sum(r[3] for r in rows if r[1] == k), sum(r[1] == k for r in rows)) for k in ('C', 'assembled', 'copied', 'between')}
        own = sum(a + b for a, b, _ in n.values()); asm = sum(n['assembled'][:2]); left_over = own - sum(n['C'][:2]) - asm; res = dict(compare=c, errors=errs, bytes=n, names=left, waiting=[e['name'] for e in files if e['exe'] == 'order'], mended=mended, controls=[])
        src = s.told_apart(files, rows, n, 0); part = src['C_in_other_files']
        print(f"link: {n['C'][2]} files from their C, {n['C'][0] + n['C'][1]} bytes ({n['C'][0]} of code); from the assembler: {n['assembled'][2]} files and pieces, {asm - part} bytes, and {part} from the C of functions in them; copied from the EXE: {n['copied'][2]} files and {n['between'][2]} pieces between, {left_over} bytes; {len(left)} names of the library given as numbers")
        if mended: print(f'link: {len(mended)} things could not be linked as they are, and something else is in their place, so that the rest is linked:'); [print('  ' + x) for x in mended]
        if c is None: print('link: FAILED: ' + ' / '.join(errs[:6]))
        else:
            res['library'] = c['image'] - own; res['sources'] = {**src, 'library': res['library']}; res['mixed'] = P.mixed
            if P.mixed: print(f"link: {len(P.mixed)} copied files have relocations in an order that no one file has, so their limits can be wrong, or they are not the compiler's (the copy takes the EXE's order): {' '.join(P.mixed)}")
            print(f"link: {'EQUAL to' if c['equal'] else 'NOT equal to'} the EXE{', with its header laid out again (' + '; '.join(c['restyled']) + ')' if c.get('restyled') else ''}, with {left_over} of its {c['image']} bytes copied: {sum(c['differ'].values())} bytes of the image differ {c['differ'] or ''}, header fields that differ {c['header']}, relocations {c['relocations']}" + (f"; behind the image the original has {c['behind']} bytes that are not linked again" if c['behind'] else ''))
            # with overlays the link was compared as the whole EXE, block included: that is what EQUAL says there
            if c.get('whole'): print(f"link: the EXE has overlays: the whole file, {c['whole'][0]} bytes with the overlays' block, against the link's {c['whole'][1]}: {c['whole'][2]} bytes differ" + (f"; {c['stamp']}, which is set aside" if c.get('stamp') else ''))
            if getattr(P, 'reordered', None): print(f"link: {len(P.reordered)} overlaid files from their C have their publics in the order of their stub's entries, which the compiler takes from the names and the EXE does not have; {P.unlisted} of their publics have no entry there (a static function's, in the original) and are left out: {' '.join(P.reordered)}")
            for x in P.order_open: print('link: ' + x)
            comp = s.compiler(); by = {m.name: m for m in P.mods}
            what = dict(constant='a changed constant', variables='two exchanged variables', value='a changed initial value'); done = set(); lost = {}; tries = {}
            for k, name, text in relink.faults(P, files):
                if k in done or tries.get(k, 0) == 6: continue
                b = comp(name, {**by[name].sw, 'Yo': name in yo}, text)
                was, now = (relink.content(x) if x else None for x in (open(os.path.join(s.out, 'files', name + '.OBJ'), 'rb').read(), b))
                if now is None or now == was or now[0] != was[0]: continue        # not C, the same program, or one of another length
                tries[k] = tries.get(k, 0) + 1
                with relink.as_it_is(P): x, _, _, bad = relink.link(P, files, os.path.join(d, k), {**yo, name: b})
                # (a change can be one that the linker refuses, as a variable defined twice: that shows nothing of the comparison, and another is tried)
                if not x: lost[k] = [k, name, None, ' / '.join(bad[:2]) or 'no EXE']; continue
                done.add(k); seen = relink.changed(os.path.join(d, 'all'), os.path.join(d, k)); res['controls'].append([k, name, seen, seen > 0])
                print(f'link: control, {what[k]} in {name}: ' + (f'seen, {seen} bytes differ from the EXE linked without it' if seen else 'NOT SEEN'))
            for k in what:
                if k not in done: res['controls'].append(lost.get(k) or [k, '', None, 'no file that is right has one']); print(f'link: control, {what[k]}: not tried: ' + (f'with it the program does not link: {lost[k][3]}' if k in lost else 'no file that is right has one'))
            res['controls'] += s.assembler_controls(files, rows, yo, os.path.join(d, 'all'), c['equal'])
        json.dump(res, open(os.path.join(s.out, 'link.json'), 'w'), indent=1)
        s.planned = c, rows, files, yo
        said = lambda L: ', '.join(f'{s.CONTROLS[x[0]]} in {x[1]}' for x in L); blind = [x for x in res['controls'] if x[2] == 0]; astray = [x for x in res['controls'] if x[2] and x[3] is False]
        if blind or astray: sys.exit('; '.join([*(['what compares the programs did not see a fault that was put there: ' + said(blind)] if blind else []), *(['what compares the programs saw a difference, and not the fault that was put there, or more than that: ' + said(astray)] if astray else [])]))

    CONTROLS = {'constant': 'a changed constant of the C', 'variables': 'two exchanged variables of the C', 'value': 'a changed initial value of the C', 'instruction': 'a changed instruction of the assembler', 'datum': 'a changed datum of the assembler', 'constant of its C': 'a changed constant in the C of a function that the assembler leaves room for'}

    # ---------------------------------------------------------------- the sources, for the user
    def assembled(s, base): p = os.path.join(base, 'asm', 'assembler.json'); return json.load(open(p)) if os.path.exists(p) else {}

    def apart(s, files, names, base):
        """the assembler and the link once more, in the directory base, with the files `names` from the assembler alone: (the comparison, the plan, the overlaid files' objects)"""
        P = s.P; files = [{**e, 'exe': 'differs'} if e['name'] in names else e for e in files]; yo = s.overlaid(files); d = os.path.join(base, 'asm'); shutil.rmtree(base, ignore_errors=True); os.makedirs(base); cfg = objasm.assembler(s.r.cfg); P.source = None
        with relink.as_it_is(P):
            if cfg:
                os.makedirs(d); res, errs = s.program(cfg, files, d, names)
                if res is None: sys.exit('source: the program does not link: ' + ' / '.join(errs[:3]))
                srcdir.own(s, P, d)
            c, rows, _, errs = relink.link(P, files, os.path.join(base, 'link', 'all'), yo)
        if c is None: sys.exit('source: the program does not link: ' + ' / '.join(errs[:3]))
        return c, rows, yo

    def source_dir(s): return os.path.normpath(os.path.join(s.cfg.root, os.path.expanduser(s.opt.get('source', 'source'))))

    def step_source(s):
        s.need(); P = s.P; d = s.source_dir(); show = min(os.path.relpath(d), d, key=len); was = srcdir.written(d)
        if was not in ('none', 'ours'):
            s.refused = f'{show} is yours, and is left as it is ({", ".join(was[:4])}{" ..." if len(was) > 4 else ""}). For the sources as this run has them, move it, or give another directory: --source DIR'; print('source: ' + s.refused); return
        if getattr(s, 'planned', None): c, rows, files, yo = s.planned
        else:
            P.rename(s.renamed()); files = json.load(open(os.path.join(s.out, 'files.json'))); P.source = objasm.Assembly.load(P, os.path.join(s.out, 'asm')); yo = s.overlaid(files); c, rows, _, errs = relink.link(P, files, os.path.join(s.out, 'link', 'all'), yo)
            if c is None: sys.exit('source: the program does not link: ' + ' / '.join(errs[:3]))
        if c is None: sys.exit('source: the program did not link, and so there is nothing to build')
        import subprocess
        keep = P.source; first = c, rows, yo; base = s.out; want = srcdir.linked(P, base); apart = {}; objects = {}; env = {**os.environ, 'EXHUME_TC': os.path.abspath(s.cfg.home)}
        # it is built once as it is, by the command that the user has: only what gives the link's program is given to the user. A piece that does not come to that goes in as assembler
        # alone, and one that does not even so as its object: every round has one or the other of at least one piece more
        while True:
            said = []; no = {}
            try: new, table = srcdir.write(s, c, rows, P, files, d, yo, base, apart, objects)
            except srcdir.Unmet as x: no = x.pieces; said = [str(x)]
            else:
                r = subprocess.run(['sh', os.path.join(new, 'build.sh')], capture_output=True, text=True, env=env); said = (r.stdout + r.stderr).strip().split('\n')
                if r.returncode == 0 and srcdir.gives(P, new, want, first[0]['equal']): break
                # (where nothing says which piece it is, it can be any of those with C and assembler together)
                no = srcdir.culprits(new, base, rows, said) or {x[0]: 'the directory did not build with it, and nothing says which piece it is' for x in table if x[1] == 'C and asm'}
            C = {r[0] for r in rows if r[1] == 'C'} | {k for k, u in s.assembled(base).items() if u['C']}; more = {k: v for k, v in no.items() if k not in apart and k in C}; last = {k: v for k, v in no.items() if k not in more and k not in objects}
            if not more and not last: print('\n'.join('  ' + x for x in said[-12:])); sys.exit(f'source: the directory does not build to what the step `link` gives. It is left in {d}.new, to look at')
            objects.update(last); apart.update(more)
            if more:
                base = os.path.join(s.out, 'apart'); print(f'source: {", ".join(more)}: written once more, in assembler alone')
                try: c, rows, yo = s.apart(files, apart, base)
                except SystemExit: shutil.rmtree(d + '.new', ignore_errors=True); raise
                if srcdir.linked(P, base) != want:
                    # (the assembler alone says what the EXE has. Where the link is not equal to it, that can be another program than the one that was linked: the objects of that one are what there is)
                    if first[0]['equal']: sys.exit(f'source: with {", ".join(apart)} in assembler alone the link does not give the same program')
                    for k in more: objects[k] = apart.pop(k) + ', and in assembler alone the link does not give the same program'
                    if apart: c, rows, yo = s.apart(files, apart, base)
                    else: base = s.out; (c, rows, yo), P.source = first, keep
        P.source = keep; c = first[0]; shutil.rmtree(os.path.join(s.out, 'apart'), ignore_errors=True)
        for k, x in apart.items():
            if k not in objects: print(f'source: {k} is in assembler alone, with its C to read in other/: {x}')
        for k, x in objects.items(): print(f'source: {k} is given as its object, with its source to read in other/: {x}')
        if was == 'ours': shutil.rmtree(d)
        elif os.path.isdir(d): os.rmdir(d)
        os.makedirs(os.path.dirname(d), exist_ok=True); os.rename(new, d); n = {k: sum(x[1] == k for x in table) for k in ('C', 'C and asm', 'asm', 'copy', 'object')}
        print(f"source: {show}: {n['C']} files in C, {n['C and asm']} in C and assembler, {n['asm']} pieces in assembler" + (f", {n['copy']} copied, with no source" if n['copy'] else '') + (f", {n['object']} as an object" if n['object'] else '') + f". It was built once, and is {'the original, byte for byte' if c['equal'] else 'what the step `link` gives, which is NOT the original: ' + srcdir.short_of(c)}"); print(f'source: README.txt there says what is what. Change it, and build it: sh {os.path.join(show, "build.sh")}')
        s.given = [f'The sources: {show} (README.txt there says what is what)', f'To build them, as they are or changed: sh {os.path.join(show, "build.sh")}', f'The program that they give: {os.path.join(show, "build", next(x for x in sorted(os.listdir(os.path.join(d, "build"))) if x.upper().endswith(".EXE")))}']

    # ---------------------------------------------------------------- control
    def step_control(s):
        s.need(); fns = s.load(); d = os.path.join(s.out, 'control'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d); files = {}; none = 0
        for f in fns:
            if not f.get('match'): continue
            t = open(os.path.join(s.out, 'src', f['stem'] + '.C'), encoding='latin1').read(); kinds = {}
            for m in re.finditer(r'^extern ([^;()]*?)(g_[0-9A-F]{4})\b([^;()]*);', t, re.M): kinds.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
            pair = next((v[:2] for v in kinds.values() if len(v) > 1), None)
            if not pair: none += 1; continue
            k = t.index('\n{'); swap = dict(zip(pair, pair[::-1])); p = os.path.join(d, f['stem'] + '.C'); files[p] = f
            open(p, 'w', encoding='latin1').write(t[:k] + re.sub(r'\bg_[0-9A-F]{4}\b', lambda m: swap.get(m.group(0), m.group(0)), t[k:]))
        res = s.judge(list(files), d); ok = [p for p in files if res[p][0]]; by = {k: sum(res[p][1].startswith(k) for p in files) for k in ('match', 'verify')}
        # a floating variable that a function only reads, as the number it begins with: the same bytes
        nums = {}
        for f in fns:
            if not f.get('match'): continue
            t = open(os.path.join(s.out, 'src', f['stem'] + '.C'), encoding='latin1').read()
            for m in re.finditer(r'^extern (float|double) g_([0-9A-F]{4});\n', t, re.M):
                v = int(m.group(2), 16); n = 4 if m.group(1) == 'float' else 8; name = 'g_' + m.group(2); body = t.replace(m.group(0), '')
                if not s.P.user_data(v) or re.search(rf'&\s*{name}\b|(\+\+|--)\s*{name}\b|\b{name}\s*(\+\+|--|[-+*/]?=(?!=))', body): continue
                x = struct.unpack('<f' if n == 4 else '<d', s.P.ds[v:v + n])[0]
                if x != x or abs(x) == float('inf'): continue
                q = s.numeral(v, n); d2 = os.path.join(d, 'number'); os.makedirs(d2, exist_ok=True); p = os.path.join(d2, f['stem'] + '.C'); nums[p] = f
                open(p, 'w', encoding='latin1').write(re.sub(rf'\b{name}\b', lambda _: q if q[0] != '-' else f'({q})', body)); break
        rn = s.judge(list(nums), d); clean = [p for p in nums if rn[p] == (True, '')]; half = sum(rn[p][0] and rn[p][1] != '' for p in nums)
        json.dump(dict(tried=len(files), accepted=len(ok), match=by['match'], verify=by['verify'], none=none, numbers=len(nums), numbers_doubtful=half, numbers_clean=len(clean)), open(os.path.join(s.out, 'control.json'), 'w'))
        if nums: print(f'control: {len(nums)} sources with a number for a floating variable: {len(nums) - half - len(clean)} refused, {half} doubtful, {len(clean)} accepted as clean')
        if clean: sys.exit('control: a number for a variable, accepted as clean: ' + ' '.join(os.path.basename(p) for p in clean))
        print(f'control: {len(files)} sources with two globals exchanged: {by["match"]} refused by match.py, {by["verify"]} by verify.py, {len(ok)} accepted; {none} matching functions have no two globals of one type')
        if ok: sys.exit('control: accepted: ' + ' '.join(os.path.basename(p) for p in ok))
        M = [f for f in fns if f.get('match')]; n = s.opt['faults']; s.faults(M[::max(1, -(-len(M) // n))] if n else M, d)

    def faults(s, fns, d):
        """the planted faults, and which check sees each: the decompiler (it finds no C that gives the
        object back), match.py, verify.py, or none"""
        s.need(); P = s.P; jobs = []; what = {}; byname = {m.name: m for m in P.mods}
        for f in fns:
            F = P.at[f['start']]; o = s.opts(F.module.sw)
            for k in P.FAULTS:
                x = P.fault(F, k)
                if not x: continue
                p = os.path.join(d, f"{f['stem']}-{k}.OBJ"); open(p, 'wb').write(x[0]); P.write_strings(p[:-4], F.module); what[f['stem'], k] = x[1]
                jobs.append(((f['stem'], k), p, F.name, o, s.opt['switches_budget']))
            for x, n in (('G', '-G'), ('O', '-O'), ('N', '-N'), ('k', '-k-'), ('Z', '-Z')):
                jobs.append(((f['stem'], n), os.path.join(s.out, 'objects', F.module.name + '.OBJ'), F.name, s.opts(dict(F.module.sw, **{x: not F.module.sw.get(x)})), s.opt['switches_budget']))
                what[f['stem'], n] = ' '.join(jobs[-1][3])
        res = s.pool(jobs); by = {f['stem']: f for f in fns}; seen = {}; files = {}
        for (st, k), p, name, o, _ in jobs:
            r = res[st, k]
            if 'late' in r: seen[st, k] = 'nobody: no time'; continue
            if r['verdict'] != 'EXACT': seen[st, k] = 'the decompiler'; continue
            # under another switch the C is judged as the file it claims to be
            e = dict(by[st], opts=' '.join(o)); q = s.source(e, r['text'], os.path.join('control', k.strip('-'))); files[q] = (st, k)
        # one directory after another: the objects are named by the source's stem
        for k in sorted({k for _, k in files.values()}):
            L = [q for q, x in files.items() if x[1] == k]
            for q, (ok, why) in s.judge(L, d).items(): seen[files[q]] = why.split(':')[0] + '.py' if not ok else 'the search for numbers' if s.numbers(open(q, encoding='latin1').read(), by[files[q][0]]['start']) and not by[files[q][0]].get('numbers') else 'none'
        n = {}
        for (st, k), x in seen.items(): n.setdefault(k, {}).setdefault(x, []).append(st)
        json.dump({k: {x: sorted(v) for x, v in d.items()} for k, d in n.items()}, open(os.path.join(s.out, 'faults.json'), 'w'), indent=1)
        with open(os.path.join(s.out, 'faults.tsv'), 'w') as o:
            o.write('# function\tfault\twhat was planted\tseen by\n')
            for (st, k), x in sorted(seen.items()): o.write(f'{st}\t{k}\t{what[st, k]}\t{x}\n')
        for k in (*P.FAULTS, '-G', '-O', '-N', '-k-', '-Z'):
            if k in n: print(f'  {"fixup " + k if k[0] != "-" else k + " changed":18} {sum(map(len, n[k].values())):4d} functions: ' + ', '.join(f'{len(v)} {"seen by " + x if x != "none" else "not seen"}' for x, v in sorted(n[k].items())))

    # ---------------------------------------------------------------- report
    def step_report(s):
        fns = s.load(); size = lambda L: sum(f['end'] - f['start'] for f in L); tot = max(1, size(fns)); sm = json.load(open(os.path.join(s.out, 'summary.json')))
        A = [f for f in fns if f.get('match')]; R = [f for f in fns if f['verdict'] == 'EXACT' and not f.get('match')]
        D = [f for f in A if f.get('doubtful')]
        rows = [('match, clean', [f for f in A if not f.get('doubtful')]), ('match, doubtful: an address or a number', D), ('exact for the decompiler, refused by match.py or verify.py', R)] + [(v.lower(), [f for f in fns if f['verdict'] == v and not f.get('hand')]) for v in ('NEAR', 'INCOMPLETE')]; T = [f for f in fns if f.get('late') and not f.get('hand')]; H = [f for f in fns if f.get('hand')]; tot = max(1, tot - size(H))
        L = [f'# The C of {s.cfg.raw["project"]["name"]} from its EXE', '', f'Decompiler: {s.tool_commit()}. Listing: {"used" if sm["listing"] else "none"}.', '', '| result | functions | bytes | share |', '|---|---|---|---|']
        L += [f'| {n} | {len(x)} | {size(x)} | {100 * size(x) / tot:.1f}% |' for n, x in rows] + [f'| all that is not shown to be hand-written | {len(fns) - len(H)} | {size(fns) - size(H)} | 100% |', '']
        if H: L += [f'{len(H)} more functions, {size(H)} bytes, are hand-written and no failure of the C: what shows it is beside each, below.', '']
        if T: L += [f'{len(T)} of the incomplete, {size(T)} bytes, were stopped by the limit of time or by the end of their process: that is a result of this machine and this run, and the others are not.', '']
        L += [f'{sum(bool(f["gotos"]) for f in A)} of the matching functions have a goto.', '', f"Objects: {sm['modules']} modules, {sm['fixups']} fixups, {sm['variables']} variables ({sm['one_witness']} held in one place only, code or data), {sm['strings']} strings, {sm['sure_strings']} of them without a doubt and in the objects' lists."]
        L += [f'- {k}: {n}' for k, n in sm['doubts'].items()] + ['', *([*sm['table'], ''] if 'table' in sm else []), '| module | first | last | functions | switches | not settled by the code |', '|---|---|---|---|---|---|']
        for l in open(os.path.join(s.out, 'switches.tsv')):
            if l[0] != '#': m, a, b, n, o, u = l.rstrip('\n').split('\t'); L.append(f'| {m} | {a} | {b} | {n} | {" ".join(s.base_opts() + o.split())} | {u} |')
        c = os.path.join(s.out, 'link.json'); c = json.load(open(c)) if os.path.exists(c) else {}
        if c.get('sources'):
            b = c['sources']; whole = c['compare']['image']; row = lambda n, v: f'| {n} | {v} | {100 * v / whole:.1f}% |'
            L += ['', f"The program linked again is {'equal to' if c['compare']['equal'] else 'NOT equal to'} the EXE. Where the bytes of its image come from:", '', '| from | bytes | share |', '|---|---|---|', row('C, files that are right as a whole', b['C'] - b['C_in_other_files']), row('C, functions that are right in a file that is not', b['C_in_other_files'])]
            L += [row('assembler, instructions: ' + ('something shows that the processor comes there' if k == 'shown' else objasm.WHY[k]), v) for k, v in b['instructions'].items()] + [row('assembler, data: ' + objasm.WHY.get(k, k), v) for k, v in b['data'].items()] + [row("the compiler's library", b['library']), *([row('the alignment of the segment behind', b['alignment'])] if b['alignment'] else []), row('copied from the EXE', b['copied'])]
            if s.unseen(): L += ['', s.unseen()[0].upper() + s.unseen()[1:] + '.']
            if b['right_in_no_right_file']: L += ['', f"{b['right_in_no_right_file']} bytes of the assembler are functions whose C is right by itself, and not in the place it has in its file."]
        if c.get('controls'):
            L += ['', 'The controls of the link: a fault is put into the sources, the program is linked again, and the comparison has to see it.', '', '| fault | in | result |', '|---|---|---|']
            L += [f"| {s.CONTROLS[x[0]]} | {x[1]} | " + ('not tried: ' + (x[3] if not x[1] else 'with it the program does not link: ' + x[3]) if x[2] is None else '**NOT SEEN**' if not x[2] else f"seen, {x[2]} byte{'s differ' if x[2] > 1 else ' differs'}" + ('' if x[3] else ', and nothing says whether it is the one that was changed' if x[3] is None else ', **not the one that was changed, or not that one alone**')) + ' |' for x in c['controls']]
        c = os.path.join(s.out, 'control.json')
        if os.path.exists(c): c = json.load(open(c)); L += ['', f"Control: {c['tried']} matching sources with two globals exchanged, {c['match']} refused by match.py, {c['verify']} by verify.py, {c['accepted']} accepted."] + ([f"A number written for a floating variable: {c['numbers']} sources, {c['numbers_doubtful']} doubtful, {c['numbers_clean']} accepted as clean, the others refused."] if c.get('numbers') else [])
        if D: L += ['', 'Matching functions with a constant that could be an address or a number. The bytes are the same either way:', '', '| function | where | value | taken for | why it is in doubt |', '|---|---|---|---|---|'] + [f"| {f['name']} | {'' if a is None else f'{a:04X}'} | {v:04X} | {t} | {w} |" for f in D for a, v, t, w in f['doubtful']]
        c = os.path.join(s.out, 'faults.json')
        if os.path.exists(c):
            c = json.load(open(c)); cols = ('the decompiler', 'match.py', 'verify.py', 'the search for numbers', 'none', 'nobody: no time'); L += ['', 'Faults planted in the matching functions, and what sees them:', '', '| fault | functions | the decompiler | match.py | verify.py | the search for numbers | nothing | not tried to the end |', '|---|---|---|---|---|---|---|']
            L += [f"| {'fixup ' + k if k[0] != '-' else k + ' changed'} | {sum(map(len, v.values()))} | " + ' | '.join(str(len(v.get(x, []))) for x in cols) + ' |' for k, v in c.items()]
        L += ['', '| function | module | bytes | result | bytes that differ | why |', '|---|---|---|---|---|---|']
        for f in fns:
            what = ('match, doubtful' if f.get('doubtful') else 'match') if f.get('match') else 'refused' if f['verdict'] == 'EXACT' else 'hand-written' if f.get('hand') else f['verdict'].lower()
            L.append(f"| {f['name']} | {f['module']} | {f['end'] - f['start']} | {what} | {f['score'] or ''} | {f['hand'] if f.get('hand') else '; '.join(f['why']) if f['verdict'] == 'INCOMPLETE' else f.get('judge', '') if what == 'refused' else ''}{' ' + f['note'] if f['note'] else ''} |")
        open(os.path.join(s.out, 'report.md'), 'w').write('\n'.join(L) + '\n'); p = os.path.join(s.out, 'report.md'); print('report: ' + min(os.path.relpath(p), p, key=len))


class Written:
    """written.json: the sources of the output as the steps wrote them. One that somebody has changed since is somebody's work: no step takes it, and none writes over it without a word"""
    OF = dict(decompile='src', judge='src', files='files', assembler='asm')
    def __init__(s, out): s.out = out; s.path = os.path.join(out, 'written.json'); s.was = json.load(open(s.path)) if os.path.exists(s.path) else {}
    def now(s, d): d = os.path.join(s.out, d); return {f: srcdir.sha(open(os.path.join(d, f), 'rb').read()) for f in sorted(os.listdir(d)) if f.upper().endswith(('.C', '.ASM', '.H'))} if os.path.isdir(d) else {}
    def changed(s): return [f'{d}/{f}' for d, was in s.was.items() for f, h in s.now(d).items() if was.get(f) != h]

    def begin(s, step):
        if step == 'objects': s.was = {}
        else: s.was.pop(s.OF.get(step), None)
        if os.path.isdir(s.out): json.dump(s.was, open(s.path, 'w'), indent=1)

    def end(s, step):
        if step in s.OF: s.was[s.OF[step]] = s.now(s.OF[step])
        if os.path.isdir(s.out): json.dump(s.was, open(s.path, 'w'), indent=1)


def main(argv):
    import answers, sieve
    if argv and argv[-1] in ('-h', '--help'): print(__doc__); return
    path, a = config.pop_config(argv); lst = True; steps = []; rules = exeobj.RULES; opt = {}; fresh = discard = False; sys.stdout.reconfigure(line_buffering=True)
    while a:
        x = a.pop(0)
        if x == '--no-listing': lst = False
        elif x == '--without': v = a.pop(0).split(','); rules = tuple(r for r in rules if r not in v)
        elif x in ('--limit', '--trial-limit', '--file-limit'):
            try: opt[x[2:].replace('-', '_')] = float(a.pop(0))
            except (IndexError, ValueError): sys.exit(f'exe2c: {x} SECONDS (0: no limit)')
        elif x == '--fresh': fresh = True
        elif x == '--discard': discard = True
        elif x == '--source': opt['source'] = os.path.abspath(a.pop(0)) if a else sys.exit('exe2c: --source DIR')
        elif x[:1] == '-': sys.exit(f'exe2c: no option {x}\n\n{__doc__}')
        else: steps.append(x)
    bad = [x for x in steps if x not in STEPS]
    if bad: sys.exit(f'exe2c: no step {bad[0]}: they are {" ".join(STEPS)}')
    c = config.find(path); cfg = config.load(path) if os.path.isfile(c) else sys.exit(f'exe2c: there is no {c}: docs/exe2c.md has the smallest one')
    no = unfit(cfg.exe, 'dgroup_para' in cfg.raw.get('binary', {}))
    if no: sys.exit(f'exe2c: {cfg.exe_path}: {no}')
    unsaid(cfg)
    W = Written(Stage.where(cfg)); mine = W.changed()
    if mine and not discard and set(steps or STEPS) - {'report'}:
        sys.exit(f'exe2c: changed by hand since the steps wrote them: {", ".join(mine[:6])}{" ..." if len(mine) > 6 else ""}, in {W.out}\nThat directory is the analysis\'s own: no step reads such a change, and the steps write those files again. Nothing was done.\n'
                 f'To change the program and build it there is another directory, which the step `source` writes: docs/exe2c.md, "Change it and build it".\nCopy your files to a place of yours. Then --discard goes on without them.')
    # the decompiler's answers are kept beside the output, by all that decides them: what is done is not done again
    out = Stage.where(cfg); keep = answers.Cache(out + '.answers', fresh, f'{time.strftime("%Y%m%d-%H%M%S")}-{os.getpid()}')
    S = sieve.Stage(path, lst, rules, cache=keep, kinds=('one', 'whole'), told_late=True); S.opt.update(opt)
    bad = []
    for x in steps or STEPS:
        no = lacks(out, x)
        if no and not bad: sys.exit('exe2c: ' + no)
        if no: print(f'{x}: not done: {no}'); continue
        S.step = x; W.begin(x)
        try:
            getattr(S, 'step_' + x)(); W.end(x)
            if x == 'source' and steps and S.refused: bad.append(x)
        except (Exception, SystemExit) as e:
            # one step's trouble does not take what the others can still give
            bad.append(x); said = isinstance(e, SystemExit)
            if not said: import traceback; traceback.print_exc()
            print(f'{x}: FAILED: ' + (str(e) if said else f'{type(e).__name__}: {e}'))
            if x == 'objects': break
    if getattr(S, 'given', None): print('\n' + '\n'.join(S.given))
    if bad: sys.exit(f'exe2c: {" ".join(bad)} did not end as it should: what comes from {"it" if len(bad) == 1 else "them"} is missing or old, and the rest is in {out}')


if __name__ == '__main__':
    import exe2c                                                # (the workers, and sieve.py, know the stage by that name)
    exe2c.main(sys.argv[1:])

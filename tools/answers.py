"""The answers the stage exe2c.py was given once, kept for every later run: the cache of tools/sieve.py, and what each answer
is kept by.

A question is of one of five kinds: `one` (the decompiler, a function), `whole` (the decompiler, a file), `judge` (build.py,
match.py and verify.py, a function's C), `link` (TLINK) and `flow` (typeflow.settle, a program). Its key is a digest of the
question itself (what the one who answers is given) and of who answers: USES says which of the parts below each kind has.
A change to one of them asks again what depends on it, and nothing else.

    cache       this file: how a key is made and how an answer is kept. It is in every key
    python      Python's version and iced_x86's, which reads the instructions
    decompiler  the decompiler's tools/, and the few lines of the stage that call it
    library     the compiler in the process (TCC101_LIB): the decompiler's
    server      the compiler of build.py: the server beside the library, or TCC101_RUN
    headers     what a compile can read of the toolchain: the headers and TURBOC.CFG
    compiler    TCC.EXE and TASM.EXE, for a source that the server gives back to DOS
    dos         the emulator, and the scripts that run it
    judge       build.py, match.py, verify.py, all they import, the profile, and the lines of the stage that call them
    linker      TLINK.EXE, its configuration, and the lines of rebuild.py that call it. (The libraries are in the question)
    flow        typeflow.py, exeobj.py and all they import

Code counts as what Python reads in it: a comment, a docstring or a line's length is no change. A key does not have the time
of day, a path, or how many processes there are.

An entry has the question too, so that any answer can be asked again by itself (again()): with nothing but the entry, so an
input that the question lacks shows as another answer. Large inputs are kept once each, by their content. Several programs may
write at a time: an entry is written beside its place and moved there. One cut in the middle, or damaged, does not have the
digest it begins with, and is asked again."""
import ast, hashlib, io, json, os, pickle, shutil, sys, tempfile, time, types, zlib
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)

USES = dict(one=('python', 'decompiler', 'library', 'headers'), whole=('python', 'decompiler', 'library', 'headers'),
            judge=('python', 'judge', 'server', 'headers', 'compiler', 'dos'), link=('linker', 'dos'), flow=('python', 'flow'))
READ = {}                                                       # what Cache.code() and part() have read in this process


def digest(*parts):
    h = hashlib.sha256()
    for p in parts:
        b = p if isinstance(p, bytes) else repr(p).encode(); h.update(b'%d:' % len(b)); h.update(b)
    return h.hexdigest()


def content(path):
    """the digest of a file, or None if there is none"""
    try:
        with open(path, 'rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()
    except OSError: return None


def untimed(d):
    """an object with no time in the comments the compiler writes it in (E9; the last one is empty): the same to the linker"""
    if d[:1] != b'\x80': return d
    o = b''; i = 0
    while i + 3 <= len(d):
        n = int.from_bytes(d[i + 1:i + 3], 'little'); r = d[i:i + 3 + n]; i += 3 + n
        if r[0] == 0x88 and r[4:5] == b'\xe9' and n > 7: r = r[:5] + bytes(4) + r[9:-1]; r += bytes([-sum(r) & 0xFF])
        o += r
    return o


# ---------------------------------------------------------------- the cache
class Cache:
    """fresh: a run from nothing. It takes no answer that another run left, and says which of those were others (differ)"""
    def __init__(s, root, fresh=False, run=''): s.root = os.path.abspath(root); s.fresh = fresh; s.run = run; s.hits = s.asked = s.damaged = 0; s.differ = []; s.flows = []; s.settled = 0

    def path(s, k, of='answers'): return os.path.join(s.root, of, k[:2], k)

    def write(s, p, b):
        """all of a file or nothing of it"""
        os.makedirs(os.path.dirname(p), exist_ok=True); fd, t = tempfile.mkstemp(dir=os.path.dirname(p), prefix='.')
        try:
            with os.fdopen(fd, 'wb') as o: o.write(hashlib.sha256(b).digest() + b)
            os.replace(t, p)
        except BaseException: os.path.exists(t) and os.unlink(t); raise

    def read(s, p):
        """what write() was given, or None. Reading says that the file is still of use (clean)"""
        try:
            with open(p, 'rb') as f: h, b = f.read(32), f.read()
            if time.time() - os.path.getmtime(p) > 3600: os.utime(p)
        except OSError: return None
        if hashlib.sha256(b).digest() == h: return b
        s.damaged += 1; return None

    def entry(s, k):
        b = s.read(s.path(k)); return pickle.loads(zlib.decompress(b)) if b is not None else None

    def get(s, k):
        """the entry of a key: {kind, question, answer, seconds, run, told: the digest of what the answer says}, or None"""
        s.asked += 1; e = s.entry(k)
        if e is None or s.fresh and e['run'] != s.run: return None
        s.hits += 1; return e

    def put(s, k, kind, question, answer, seconds):
        """keeps an answer; one that a run from nothing finds other than it was kept is noted"""
        was = s.entry(k) if s.fresh else None
        if was and was['run'] != s.run and not same(kind, was['answer'], answer): s.differ.append((kind, k))
        e = dict(kind=kind, question=question, answer=answer, seconds=seconds, run=s.run, told=told(kind, answer)); s.write(s.path(k), zlib.compress(pickle.dumps(e), 1)); return e

    def blob(s, b):
        """keeps a large input once; the name it has in a question"""
        k = hashlib.sha256(b).hexdigest(); p = s.path(k, 'inputs')
        if s.read(p) is None: s.write(p, zlib.compress(b, 1))
        return k

    def input(s, k):
        b = s.read(s.path(k, 'inputs'))
        if b is None: raise LookupError('an input of the question is no longer kept')
        return zlib.decompress(b)

    def code(s, path):
        """(digest of what Python reads in a file, the names it imports), kept by the file's bytes"""
        b = open(path, 'rb').read(); k = digest('code', sys.version_info[:3], b)
        if k in READ: return READ[k]
        v = s.read(s.path(k, 'code'))
        if v is None:
            t = ast.parse(b); names = sorted({x.split('.')[0] for n in ast.walk(t) for x in ([a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ''] if isinstance(n, ast.ImportFrom) else [])})
            v = pickle.dumps((digest(plain(t, b)), names)); s.write(s.path(k, 'code'), v)
        READ[k] = pickle.loads(v); return READ[k]

    def clean(s, days):
        """removes what no run has asked for in so many days: (files, bytes) removed, (files, bytes) left. A question that
        loses an answer is asked again, and one of a run going on is written again when it is not there"""
        gone, left = [0, 0], [0, 0]; old = time.time() - days * 86400
        for d, _, F in os.walk(s.root):
            for f in F:
                p = os.path.join(d, f)
                try:
                    st = os.stat(p); n = gone if st.st_mtime < old and os.path.relpath(p, s.root).split(os.sep)[0] in ('answers', 'inputs', 'code', 'results') else left
                    if n is gone: os.unlink(p)
                    n[0] += 1; n[1] += st.st_size
                except OSError: pass
        return gone, left


# ---------------------------------------------------------------- who answers
def plain(t, source=b''):
    """a module as Python reads it, without its docstrings (unless it uses them)"""
    if b'__doc__' not in source.replace(b'sys.exit(__doc__)', b''):
        for n in ast.walk(t):
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant) and isinstance(n.body[0].value.value, str): n.body = n.body[1:] or [ast.Pass()]
    return ast.dump(t)


def part(path, *names):
    """a digest of some functions of a file: `name`, or `Class.name`"""
    b = open(path, 'rb').read(); k = digest('part', b, names)
    if k not in READ:
        t = ast.parse(b); out = []
        for n in names:
            at = t
            for x in n.split('.'): at = next(d for d in at.body if getattr(d, 'name', None) == x)
            out.append(plain(ast.Module([at], [])))
        READ[k] = digest(*out)
    return READ[k]


def reached(cache, *paths, leave=()):
    """the files of Python that these import, and those theirs, in the directories the given ones are in, but for the modules of `leave`"""
    dirs = list(dict.fromkeys(os.path.dirname(p) for p in paths)); todo = list(paths); seen = {}
    while todo:
        p = os.path.normpath(todo.pop())
        if p in seen: continue
        seen[p], names = cache.code(p); todo += [q for n in names if n not in leave for d in dirs for q in [os.path.join(d, n + '.py')] if os.path.exists(q)]
    return seen


def code(cache, *paths, leave=()): return digest(sorted((os.path.basename(p), d) for p, d in reached(cache, *paths, leave=leave).items()))


def files(d, want=lambda n: True):
    """[(name below d, digest)] of the files of a directory"""
    return sorted((os.path.relpath(p, d).upper(), content(p)) for a, _, F in os.walk(d) for f in F for p in [os.path.join(a, f)] if want(f.upper())) if d and os.path.isdir(d) else []


class Who:
    """the digest of each part above, for a program's configuration; tools: Exhume's, for a test"""
    def __init__(s, cache, cfg, decompiler, library, include=None, tools=here): s.cache = cache; s.cfg = cfg; s.where = decompiler; s.lib = library; s.include = include; s.tools = tools; s.got = {}

    def __getitem__(s, k):
        if k not in s.got: s.got[k] = getattr(s, '_' + k)()
        return s.got[k]

    def key(s, kind, *question): return digest(kind, s['cache'], *(s[x] for x in USES[kind]), *question)
    def tool(s, n): return os.path.join(s.tools, n)
    def _cache(s): return s.cache.code(os.path.abspath(__file__))[0]
    def _python(s): import importlib.metadata as m; return digest(sys.version_info[:3], m.version('iced-x86'))

    def _decompiler(s):
        d = os.path.join(s.where, 'tools'); F = [os.path.join(a, f) for a, _, L in os.walk(d) for f in L if '__pycache__' not in a]
        return digest(sorted((os.path.relpath(p, d), s.cache.code(p)[0] if p.endswith('.py') else content(p)) for p in F), part(s.tool('exe2c.py'), '_start', '_object', 'steady', '_run', '_alone', '_whole'), part(s.tool('sieve.py'), '_both'), os.environ.get('DECOMPILE_DEBUG', ''))

    def _library(s): return digest(content(s.lib))

    def _server(s):
        """the program that build.py compiles with; none where it compiles in DOS"""
        if not s.cfg.native: return digest('DOS')
        import importlib
        return digest(s.cfg.native, content(importlib.import_module(s.cfg.native).default_program()))

    def _headers(s):
        """the compiler's root as includes.py gives it; before that has made one, the toolchain it makes it from"""
        import includes
        h = lambda n: n.endswith('.H') or n == 'TURBOC.CFG'; home = s.cfg.home; L = {}
        for d in (home, os.path.join(home, 'INCLUDE')): L.update(files(d, h))
        return digest(sorted((n.replace('INCLUDE' + os.sep, ''), c) for n, c in L.items()), includes.installed(home), content(s.tool('includes.py')))

    def _compiler(s): return digest(files(s.cfg.home, lambda n: n in ('TCC.EXE', 'TASM.EXE', 'TASMX.EXE')))

    def _dos(s):
        name = os.environ.get('EXHUME_DOS') or s.cfg.dos or 'auto'; exe = {'emu2': os.environ.get('EXHUME_EMU2') or s.tool('emu2/emu2'), 'dosbox-x': os.environ.get('EXHUME_DOSBOX_X') or shutil.which('dosbox-x'), 'staging': os.environ.get('EXHUME_DOSBOX_STAGING') or shutil.which('dosbox')}
        return digest(name, [content(p) for n, p in exe.items() if p and name in (n, 'auto')], *(content(s.tool(n)) for n in ('dosrun.mjs', 'dosbackend.mjs')))

    def _judge(s):
        # (what build.py and the profile load by name is not among the imports)
        p = s.cfg.profile_dir; more = [s.tool(n) for n in ('build.py', 'match.py', 'verify.py', 'objwrite.py', 'fixups.py', 'fpu.py', 'dosbatch.py', *([s.cfg.native + '.py'] if s.cfg.native else []))]
        return digest(code(s.cache, *more), files(p, lambda n: n == 'PROFILE.TOML'), sorted((f, s.cache.code(os.path.join(p, f))[0]) for f in os.listdir(p) if f.endswith('.py')), part(s.tool('exe2c.py'), 'Stage.judged'), part(s.tool('rebuild.py'), 'Rebuild.tool'))

    def _linker(s): return digest(files(s.cfg.home, lambda n: n in ('TLINK.EXE', 'TLINK.CFG')), part(s.tool('rebuild.py'), 'Rebuild.tlink'))
    def _flow(s): return code(s.cache, s.tool('typeflow.py'), s.tool('exeobj.py'))


# ---------------------------------------------------------------- the questions
def settings(raw):
    """what a configuration says to build.py, match.py and verify.py: without the places of files, the stage's own table, and how many work at once"""
    raw = {k: dict(v) if isinstance(v, dict) else v for k, v in raw.items() if k not in ('project', 'exe2c', 'rebuild', 'port', 'run', 'map')}
    for t, names in (('binary', ('exe', 'listing', 'image')), ('toolchain', ('home', 'stage', 'sessions', 'native_workers', 'native_nice'))):
        for n in names: raw.get(t, {}).pop(n, None)
    return json.dumps(raw, sort_keys=True)


def one(cache, who, obj, name, opts, budget):
    """obj: (the object, its strings, its constants), digests of blobs"""
    q = (*obj, name, tuple(opts), budget); return who.key('one', q), q


def whole(cache, who, obj, opts, budget, funcs, names):
    """funcs: {name: the function's own result, packed, or None}. The key has what each means, and the question has it as it is; both have their
    order, which the decompiler goes by"""
    q = lambda of: (*obj, tuple(opts), budget, tuple((n, b and of(b)) for n, b in funcs.items()), None if names is None else tuple(names.items())); return who.key('whole', q(meaning)), q(cache.blob)


def judged(cache, who, raw, exe, tables, far, stem, text, targets):
    """tables: symbols.tsv and constants.tsv, blobs; targets: ((name, text), ...)"""
    q = (settings(raw), exe, *tables, far, stem, text, tuple(targets)); return who.key('judge', q), q


def link(cache, who, objs, name, libs, opts, overlaid):
    """objs: [(name, blob)], untimed; libs: [(name, digest of the library)]"""
    q = (tuple(objs), name, tuple(libs), opts, tuple(sorted(overlaid))); return who.key('link', q), q


class _Any:
    """an object of the decompiler's, whose classes are not loaded here: what it was made with, and its state"""
    def __new__(cls, *a, **k): s = object.__new__(cls); s.__dict__['made'] = a, k; return s
    def __init__(s, *a, **k): pass
    def __setstate__(s, state): s.__dict__['state'] = state


class _Reader(pickle.Unpickler):
    def find_class(s, module, name): return super().find_class(module, name) if module.split('.')[0] in sys.stdlib_module_names else type(name, (_Any,), {'__module__': module})


def meaning(b):
    """a digest of what a packed result has in it. Its bytes are not that: a set is written in an order that is another in each process"""
    done = {}; on = set()
    def tell(v):
        if isinstance(v, (str, bytes, int, float, complex, type(None))): return repr(v)
        k = id(v)
        if k in on: return '...'                                # an object that leads to itself
        if k not in done:
            on.add(k)
            if isinstance(v, (set, frozenset)): x = sorted(map(tell, v))
            elif isinstance(v, dict): x = [tell(a) + ':' + tell(b) for a, b in v.items()]
            elif isinstance(v, (list, tuple)): x = list(map(tell, v))
            elif isinstance(v, _Any): x = [a + '=' + tell(b) for a, b in sorted(vars(v).items())]
            else: x = [repr(v)]
            on.discard(k); done[k] = f'{type(v).__name__}({",".join(x)})'
        return done[k]
    return digest(tell(_Reader(io.BytesIO(b)).load()))


def shown(kind, a):
    """an answer without what is not of it: how long it took, and in a link with overlays the day it was made"""
    if kind == 'one': return {k: v for k, v in a[0].items() if k != 'seconds'}, a[1] and meaning(a[1])
    if kind == 'whole': return {k: v for k, v in a.items() if k != 'seconds'}
    if kind == 'link':
        import ovlflat
        def dayless(b):
            try: at = ovlflat.stamp(b)[0]
            except Exception: return b
            return b[:at + 12] + bytes(4) + b[at + 16:]
        return a[0], {n: dayless(b) if n.endswith('.EXE') else b for n, b in a[1].items()}
    return a


def told(kind, a): return digest(shown(kind, a))
def same(kind, a, b): return told(kind, a) == told(kind, b)


# ---------------------------------------------------------------- the same question, asked by itself
def again(cache, who, e):
    """the answer to the question of an entry, asked now, from the entry alone. LookupError: an input is no longer kept"""
    q = e['question']; d = tempfile.mkdtemp(prefix='again')
    try: return {'one': _again_one, 'whole': _again_one, 'judge': _again_judge, 'link': _again_link}[e['kind']](cache, who, e['kind'], q, d)
    finally: shutil.rmtree(d, True)


def _again_one(cache, who, kind, q, d):
    import exe2c, sieve
    p = os.path.join(d, 'M.OBJ')
    for x, b in zip(('OBJ', 'strings', 'constants'), q[:3]): open(f'{p[:-3]}{x}', 'wb').write(cache.input(b) if b else b'')
    if not exe2c._tool: exe2c._start(who.where, who.lib, who.include)
    if kind == 'one': name, opts, budget = q[3:]; return sieve._both((0, p, name, list(opts), budget))[1]
    opts, budget, funcs, names = q[3:]; return exe2c._whole((0, p, list(opts), budget, {n: cache.input(b) if b else None for n, b in funcs}, None if names is None else dict(names)))[1]


def _again_judge(cache, who, kind, q, d):
    import exe2c, rebuild
    told, exe, symbols, constants, far, stem, text, targets = q; raw = json.loads(told); src = os.path.join(d, 'src', stem + '.C')
    inc = os.path.join(who.include, 'INCLUDE'); raw['project'] = dict(name='again', root=d, **{k: os.path.join(d, v) for k, v in dict(src='src', targets='targets', symbols='symbols.tsv', matched='matched.txt', map='map', build='obj').items()})
    raw.setdefault('binary', {})['exe'] = os.path.join(d, 'P.EXE'); raw.setdefault('toolchain', {}).update(home=who.cfg.home, stage=[x for x in who.cfg.stage if x != inc] + [inc])
    for x in ('src', 'targets', 'map', 'obj'): os.makedirs(os.path.join(d, x))
    put = lambda n, b: open(os.path.join(d, n), 'wb').write(b); put('P.EXE', cache.input(exe)); put('symbols.tsv', cache.input(symbols)); put('constants.tsv', cache.input(constants)); put('matched.txt', b''); put('exhume.toml', rebuild.toml_dump(raw).encode())
    open(src, 'w', encoding='latin1', newline='').write(text)
    for n, t in targets: put(os.path.join('targets', n), t.encode('latin1'))
    given = {l.split('\t')[0] for l in cache.input(symbols).decode('latin1').splitlines() if l[:1] != '#'}
    r = types.SimpleNamespace(root=d, dcfg_path=os.path.join(d, 'exhume.toml')); r.tool = types.MethodType(rebuild.Rebuild.tool, r)
    s = types.SimpleNamespace(r=r, P=types.SimpleNamespace(far_code=far, given=given), workers=1); return cleared(exe2c.Stage.judged(s, [src], os.path.join(d, 'obj'))[src], d)


def cleared(v, d):
    """the judge's answer without the directory it worked in"""
    return v[0], v[1].replace(d, '')


def _again_link(cache, who, kind, q, d):
    import rebuild
    objs, name, libs, opts, over = q; O = []
    for n, b in objs: p = os.path.join(d, 'in', n); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'wb').write(cache.input(b)); O.append(p)
    out = os.path.join(d, 'out'); r = rebuild.Rebuild.tlink(types.SimpleNamespace(cfg=who.cfg), O, out, name, [n for n, _ in libs], opts, set(over)); return r, linked(out, name)


def linked(out, name): return {x: open(os.path.join(out, x), 'rb').read() for x in (name + '.EXE', name + '.MAP') if os.path.exists(os.path.join(out, x))}

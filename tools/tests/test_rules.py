"""The conditions of the stage's rules on small invented programs (ruleprogs.py): each is compiled in-process by Turbo
C++ 1.01 (the tc101 port's library), linked by TLINK in DOS, and analysed from the EXE alone, with its rule and
without. What is wrong in each analysis is counted against the compiler's own objects:

    addresses  fixups missed, invented or of another kind        limits     files begun where none does, or not begun
    strings    strings and variables taken for each other        constants  the same of floating constants
    variables  a name inside another variable (`a + 1`: the price of an address, and no fault of the rule that finds it)
                                                                 functions  not found, or none of the program's
    joined     a variable that code names inside another     names      the program's own of a library's name without it
    switches   a function said to show a switch its file does not have
    link       the EXE linked again with everything copied is not the EXE (only where the program asks for it)
    unsure     not wrong, but not said: functions where a file could begin, a limit only tried, a part with a range,
               the switches of a file that its code does not show
    bytes      (for the rule exitcode) of the program's code that are in no function; (for paragraph) of _DATA that are not the files'
    parts      where a file's _DATA or _BSS begins is said wrong
    stops      the analysis or the link stops with an error

A program where the rule `acts` has to have less wrong with it, or no more wrong and less unsure. In one that comes `near`, the rule must do no harm.
One of a rule that is no more (`still`) must have no more wrong with it than what it names.
A program with `wrong` shows that the rule's condition is not right: an expected failure, with the reason beside it.

    python3 -m unittest tools.tests.test_rules              the tests
    python3 tools/tests/test_rules.py [--tsv] [NAME ...]    what is wrong with the rule and without, for each program

Needs what test_exeobj.py needs, and TASM (EXHUME_TASM) for the programs with assembler."""
import concurrent.futures as cf, os, re, shutil, subprocess, sys, tempfile, unittest
from collections import Counter
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ruleprogs import EMU, GO, PROGS, PUTS, ROOTDATA, TWINS
from test_exeobj import EXHUME, TC, missing
TASM = os.environ.get('EXHUME_TASM') or os.path.join(EXHUME, 'toolchain', 'borland-tc101', 'TASM')


def make(d, p):
    """compile, assemble and link the program p in d, as test_exeobj.build does"""
    import includes, tcc101
    C = tcc101.Compiler(); M = p.model.upper(); asm = []; root = TC
    if not includes.installed(TC): root = os.path.join(d, 'root'); includes.root(TC, root)
    for n, (sw, src) in p.files.items():
        if sw == 'asm': open(os.path.join(d, n + '.ASM'), 'w', newline='').write(src.replace('\n', '\r\n')); asm.append(n); continue
        for kind, ext in (('-c', '.OBJ'), ('-S', '.ASM')):
            r = C.compile([kind, '-w-', '-IC:\\INCLUDE', '-m' + p.model, *sw.split(), n + '.C'], files={n + '.C': src.encode()}, root=root); b = r.outputs.get(n + ext)
            if not b: raise AssertionError(f'{n} does not compile: {r.console[-300:]}')
            open(os.path.join(d, n + ext), 'wb').write(b)
    # a file compiled as an overlay (-Yo) is linked as one: /o before the first of them, /o- before what follows the last
    ovl = ['-Yo' in sw.split() for sw, _ in p.files.values()]; mark = lambda k: '/o ' if ovl[k] and not (k and ovl[k - 1]) else '/o- ' if k and ovl[k - 1] and not ovl[k] else ''
    names = [mark(k) + n for k, n in enumerate(p.files)]
    if ovl and ovl[-1]: names[-1] += ' /o-'
    L = [f'C0{M}', *p.first, *names, *p.objs]; libs = [x.format(M=M) for x in p.libs] + [f'C{M}.LIB']
    open(os.path.join(d, 'L.RSP'), 'w', newline='').write(p.link + ' ' + '+\r\n'.join(L) + '\r\nP.EXE\r\nP.MAP\r\n' + ' '.join(libs) + '\r\n')
    cmd = ['node', os.path.join(TOOLS, 'dosrun.mjs'), d, '-t', '60', '--stage', TC] + (['--stage', os.path.join(TASM, 'TASM.EXE')] if asm else [])
    for n in p.files: cmd += ['-f', os.path.join(d, n + ('.ASM' if n in asm else '.OBJ'))]
    for n in asm: cmd += ['-c', f'TASM /ml {n}.ASM', '-o', n + '.OBJ']
    r = subprocess.run(cmd + ['-f', os.path.join(d, 'L.RSP'), '-c', 'TLINK @L.RSP', '-o', 'P.EXE', '-O', 'P.MAP'], capture_output=True, text=True)
    if not os.path.exists(os.path.join(d, 'P.EXE')):
        log = os.path.join(d, 'RUN.LOG'); raise AssertionError('no EXE: ' + (open(log, encoding='latin1').read() if os.path.exists(log) else r.stdout + r.stderr)[-300:])
    for n in asm: os.remove(os.path.join(d, n + '.ASM'))       # objtruth.py reads the compiler's
    open(os.path.join(d, 'exhume.toml'), 'w').write(f'[project]\nname="P"\nroot="."\nbuild="build"\n[binary]\nexe="P.EXE"\n[toolchain]\nprofile="borland-tc101"\nhome="{TC}"\nstage=["{TC}"]\nnative="tcc101"\nc_opts="-m{p.model}"\n')


def judged(d, p, out):
    """{what: how many are wrong} in the analysis without the rules `out`"""
    import exeobj, objtruth, omf, relink
    rec = os.path.join(d, 'without' if p.rule in out else 'with'); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), rec, rules=tuple(r for r in exeobj.RULES if r not in out)).analyse(); Q.write()
    # (nor are those of an overlaid file, whose code is not in the image)
    c, T, R = objtruth.compare(rec, d); asm = {n for n, (sw, _) in p.files.items() if sw == 'asm' or '-Yo' in sw.split() and not Q.flat}; w = Counter(); g = lambda *k: sum(c[x] for x in k)
    spans = [(a, b, n) for a, b, n in T['spans']]; mine = lambda a: next((n for x, y, n in spans if x <= a < y), None)
    # the words of an assembler's file are not the compiler's to find
    w['addresses'] = sum(k.startswith(('missed', 'fixups: invented', '(')) and mine(a) not in asm for a, k in R['lost'])
    w['parts'] = sum('begins there, not' in k for a, k in R['lost'])
    starts = {a for a, b, n in spans if n not in asm} ; w['limits'] = len(starts ^ {m.start for m in Q.mods}) if any(f.fn for f in Q.fns) else len(starts)
    w['strings'] = g('strings: taken for variables', 'strings: not seen', 'variables: taken for strings', 'strings: inside another')
    w['constants'] = g('constants: taken for variables', 'variables: taken for constants')
    pools = lambda v: any(a <= v < b for a, b, _ in T.get('pools', ())); w['variables'] = sum(v not in T['vars'] and not pools(v) for v in Q.starts)
    own = {v: n for v, n in T['vars'].items() if v not in Q.strings} if isinstance(T['vars'], dict) else {}; direct = {r.val for r in Q.refs if r.space == 'data' and r.form == 'direct'}
    w['joined'] = sum(v in direct and v not in Q.starts for v in own); w['names'] = sum(n in Q.libpubs and Q.name_of.get(v) != n for v, n in own.items())
    fns = {a for n, a in T['publics'].items() if mine(a) and a < T['dg'] and mine(a) not in asm}; w['functions'] = len(fns ^ set(Q.at))
    if p.rule == 'exitcode': w['bytes'] = sum(b - a for a, b, n in spans if n not in asm) - sum(f.end - f.start for f in Q.fns)
    size = lambda f: next(n for g, k, n in omf.module(open(f, 'rb').read())[1] if g == '_DATA' or p.model == 'h' and k == 'DATA')
    if p.rule == 'paragraph': w['bytes'] = sum(size(os.path.join(rec, 'objects', m.name + '.OBJ')) for m in Q.mods) - sum(size(os.path.join(d, n + '.OBJ')) for n in p.files)
    for f in Q.fns:
        n = mine(f.start)
        if n is None or n in asm or '#pragma option' in p.files[n][1]: continue
        sw = p.files[n][0].split(); w['switches'] += sum(v != (('-' + x if x != 'k' else '-k-') in sw or x == 'Y' and '-Yo' in sw) for x, v in f.sw.items())
    for x in open(os.path.join(rec, 'limits.tsv')).read().splitlines()[1:]:
        l = x.split('\t'); w['unsure'] += sum(int(l[1], 16) <= a <= int(l[2], 16) for a in Q.at) if l[3] == 'unknown' else l[3] != 'shown'
    w['unsure'] += open(os.path.join(rec, 'data.tsv')).read().count(': range ') + sum(len(x.split('\t')[-1].split()) for x in open(os.path.join(rec, 'switches.tsv')).read().splitlines()[1:])
    # the files of an overlay that were not read at all
    w['overlaid'] = sum('-Yo' in sw.split() for sw, _ in p.files.values()) if not Q.flat else 0
    if p.equal:
        r = relink.link(Q, [dict(name=m.name, exe='differs') for m in Q.mods], os.path.join(rec, 'link'))[0]; w['link'] = int(not (r and r['equal']))
    return {k: n for k, n in w.items() if n}


def measure(name):
    """(name, what is wrong with the rule, what without it, None) or (name, None, None, why it was not measured)"""
    p = PROGS[name]; d = tempfile.mkdtemp(prefix='rule')
    def tried(out):
        try: return judged(d, p, out)
        except (Exception, SystemExit): return {'stops': 1}
    try: make(d, p); return name, tried(p.alone), tried((*p.alone, p.rule)), None
    except (Exception, SystemExit) as x: return name, None, None, f'{type(x).__name__}: {x}'[-400:]
    finally: shutil.rmtree(d, True)


def measured(names):
    with cf.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex: return {r[0]: r[1:] for r in ex.map(measure, names)}


def verdict(p, on, off):
    """None when the rule does there what it has to, else what is wrong"""
    total = lambda x: (sum(x.values()) - x.get('unsure', 0) - x.get('variables', 0), x.get('variables', 0), x.get('unsure', 0)); worse = {k: (off.get(k, 0), n) for k, n in on.items() if n > max(off.get(k, 0), p.known.get(k, 0) if p.kind == 'acts' else 0) and k != 'unsure' and not (k == 'variables' and on.get('addresses', 0) < off.get('addresses', 0))}
    if worse: return 'the rule makes wrong: ' + ', '.join(f'{k} {a} -> {b}' for k, (a, b) in worse.items())
    if p.kind == 'still':
        more = {k: (p.known.get(k, 0), n) for k, n in on.items() if k != 'unsure' and n > p.known.get(k, 0)}
        return 'wrong without a rule that was removed: ' + ', '.join(f'{k} {a} -> {b}' for k, (a, b) in more.items()) if more else None
    if on.get('stops'): return 'the stage stops there'
    if p.kind == 'acts' and p.equal and on.get('link'): return 'the link is not equal'
    if p.kind == 'acts' and p.equal and (off.get('link') or off.get('stops')): return None        # the whole EXE is equal, or read at all, with the rule only
    if p.kind == 'acts' and not total(on) < total(off): return f'the rule corrects nothing: {on or "nothing wrong"} with it, {off or "nothing wrong"} without'


@unittest.skipIf(missing(), missing())
class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.got = measured(PROGS)


def test(name):
    def run(s):
        on, off, why = s.got[name]
        if why: s.fail(why)
        v = verdict(PROGS[name], on, off)
        if v: s.fail(v)
    run.__doc__ = PROGS[name].wrong
    return unittest.expectedFailure(run) if PROGS[name].wrong else run


for _n in PROGS: setattr(Rules, 'test_' + _n, test(_n))

def exe(p):
    d = tempfile.mkdtemp(prefix='rule')
    try: make(d, p); return open(os.path.join(d, 'P.EXE'), 'rb').read()
    finally: shutil.rmtree(d, True)


def said(n, m):
    """of the program ROOTDATA[n]: ({file: what is said of where its _DATA begins and ends}, the EXE, [what is called shown and is not so in the linker's map])"""
    import exeobj, objtruth, rebuild
    d = tempfile.mkdtemp(prefix='rule')
    try:
        p = PROGS['interleaved_acts_turn_l']._replace(files=ROOTDATA[n], model=m); make(d, p); o = os.path.join(d, 'o'); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), o).analyse(); Q.write(); T = objtruth.true_program(d, o); out = {}; wrong = []
        rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(o, 'data.tsv'))]; name = {a: f for a, b, f in T['spans'] if a < b}
        at = {os.path.splitext(mod)[0].upper(): (off, off + n) for para, off, n, cls, seg, mod in rebuild.read_map(os.path.join(d, 'P.MAP')) if seg == '_DATA'}
        for r, x in zip([r for r in rows if r[1:2] == ['_DATA'] and r[4] == 'part'], Q.mods):
            how = [w.split()[1] for w in r[6].split('; ')]; out[name[x.start]] = how; part = at.get(name[x.start]); part = part if part and part[0] < part[1] else None; a = int(r[2], 16)
            for w, got, true in zip(how, (a, a + int(r[3])), part or (a, a)):
                if w == 'shown' and got + (got & 1) != true + (true & 1): wrong.append((name[x.start], how, got, true))
        return out, open(os.path.join(d, 'P.EXE'), 'rb').read(), wrong
    finally: shutil.rmtree(d, True)


def one_file(src, **more): return PROGS['cuts_near']._replace(files={'MAIN': (GO, PUTS + src + ' int main(void) { return f(); }\n'), **more}, libs=EMU)


def ends(p):
    """([the bytes of each file's _DATA in our objects], the same in the compiler's, is the EXE linked again from ours the same)"""
    import exeobj, omf, relink
    d = tempfile.mkdtemp(prefix='rule')
    try:
        make(d, p); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write(); size = lambda f: next(n for s, _, n in omf.module(open(f, 'rb').read())[1] if s == '_DATA')
        r = relink.link(Q, [dict(name=m.name, exe='differs') for m in Q.mods], os.path.join(d, 'o', 'link'))[0]
        return [size(os.path.join(d, 'o', 'objects', m.name + '.OBJ')) for m in Q.mods], [size(os.path.join(d, n + '.OBJ')) for n in p.files], bool(r and r['equal'])
    finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Models(unittest.TestCase):
    def test_seen(self):
        """the model is read from the start-up module: told another, or none, the stage gives what it gives told the right one;
        without the rule it follows what it is told. Without the rule huge that model is seen, and said not to be handled"""
        import exeobj
        p = PROGS['frameless_near']; told = {'s': 'l', 'c': 's', 'm': 'l', 'l': 'c', 'h': 'l'}; nohuge = tuple(r for r in exeobj.RULES if r != 'huge')
        def got(d, toml, rules=exeobj.RULES):
            try: Q = exeobj.Program(toml, os.path.join(d, 'o'), rules=rules).analyse(); return Q.model, [(m.start, m.end, m.data) for m in Q.mods], sorted(Q.at)
            except (Exception, SystemExit) as x: return str(x)[:60]
        for m in 'scmlh':
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(os.path.join(d, 'a'), p._replace(model=m)) if not os.makedirs(os.path.join(d, 'a')) else None; t = open(os.path.join(d, 'a', 'exhume.toml')).read(); tomls = {}
                for k, c in (('other', f'c_opts="-m{told.get(m, "l")}"'), ('none', 'c_opts=""')):      # a configuration is read once for its path: a directory for each
                    shutil.copytree(os.path.join(d, 'a'), os.path.join(d, k)); tomls[k] = os.path.join(d, k, 'exhume.toml'); open(tomls[k], 'w').write(re.sub(r'c_opts="[^"]*"', c, t))
                right = got(d, os.path.join(d, 'a', 'exhume.toml'))
                with self.subTest(m):
                    self.assertEqual(exeobj.seen_model(exeobj.Program(tomls['none'], os.path.join(d, 'o')).cfg), m)
                    if m == 'h': self.assertIn('h model is not handled', got(d, tomls['none'], nohuge)); self.assertIn('h model is not handled', got(d, tomls['other'], nohuge))
                    self.assertEqual(right[0], m); self.assertEqual(got(d, tomls['other']), right); self.assertEqual(got(d, tomls['none']), right)
                    shutil.copytree(os.path.join(d, 'other'), os.path.join(d, 'off')); self.assertNotEqual(got(d, os.path.join(d, 'off', 'exhume.toml'), tuple(r for r in exeobj.RULES if r != 'model')), right)
            finally: shutil.rmtree(d, True)

    def test_segments(self):
        """huge: a variable's address in the tables is the one the linker's map has, by its file's segment, also of a file with no function"""
        import exeobj
        for n in ('huge_acts_three', 'huge_acts_header', 'huge_acts_with_common_near_defined_l'):
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, PROGS[n]); M = open(os.path.join(d, 'P.MAP'), encoding='latin1').read(); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write()
                at = {f'{p}:{o}' for p, o in re.findall(r'^ ([0-9A-F]{4}):([0-9A-F]{4})(?: idle|     )  \S+$', M, re.M)}
                own = {v for v in Q.starts if any(r.at in Q.far_of and r.val == v for r in Q.refs)}
                with self.subTest(n): self.assertTrue(own); self.assertEqual({Q.reached(f'DS:{v:04X}') for v in own} - at, set())
            finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Lists(unittest.TestCase):
    def test_letter(self):
        """a string that code reads a letter of is in the list of strings and has no name, in huge as in small; and the decompiler gets the list in huge too,
        but for one that says it takes none of a segment of that name"""
        import exe2c, exeobj
        from unittest import mock
        src = PUTS + 'int k = 2; int find(int c) { puts("a text"); return c == "-"[0]; } int main(void) { puts("another"); return find(k); }\n'
        for m in 'sh':
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, PROGS['cuts_near']._replace(files={'MAIN': (GO, src)}, model=m)); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write()
                v = next(r.val for r in Q.refs if r.space == 'data' and r.form == 'direct' and Q.text(r.val) == 2 and Q.image[Q.dg + r.val] == 45); M = Q.mods[0]
                with self.subTest(m): self.assertNotIn(v, Q.starts); self.assertIn(v - M.data[0], Q.sure_strings(M)); self.assertNotIn(f'_g_{v:04X}', Q.given)
                p = os.path.join(d, 'o', 'objects', M.name + '.OBJ'); asked = []
                def Object(data, opts, strings=None, constants=None):
                    asked.append(strings)
                    if strings is not None and old: raise ValueError('outside _DATA')
                    return strings
                for old in (False, True):
                    with self.subTest((m, old)), mock.patch.dict(exe2c._tool, o=mock.Mock(Object=Object), lists=('strings', 'constants')):
                        if old and m == 's': self.assertRaises(ValueError, exe2c._object, p, ['-ms'], b''); continue
                        self.assertEqual(exe2c._object(p, ['-m' + m], b''), None if old else Q.sure_strings(M))
            finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class NearOfAnother(unittest.TestCase):
    """the judge on what a file in huge reaches through DS and another file has (`extern int near x`): the offset is the one x has in its own
    file's segment. It takes the C that names that variable, and refuses each other"""
    @classmethod
    def setUpClass(cls):
        import exe2c
        cls.d = tempfile.mkdtemp(prefix='rule'); cls.addClassCleanup(shutil.rmtree, cls.d, True)
        more = PUTS + 'extern int near count; extern int near room[8]; int own = 2; int more(int n) { count += n; room[1] = own; return own + count; } int *give(void) { return &count; }\n'
        make(cls.d, PROGS['nearextern_acts_int']._replace(files={**PROGS['nearextern_acts_int'].files, 'MORE': (GO, more)}))
        cls.S = S = exe2c.Stage(os.path.join(cls.d, 'exhume.toml')); S.step_objects(); S.symbols(); cls.P = P = S.P
        M = open(os.path.join(cls.d, 'P.MAP'), encoding='latin1').read(); at = {n: f'{p}:{o}' for p, o, n in re.findall(r'^ ([0-9A-F]{4}):([0-9A-F]{4})(?: idle|     )  (\S+)$', M, re.M)}
        names = {P.reached(v): k[1:] for k, v in P.given.items() if k.startswith('_g_')}; place = lambda n, k: f'{at["_" + n][:5]}{int(at["_" + n][5:], 16) + k:04X}'
        cls.name = {n + (str(k) if k else ''): names[place(n, k * 2)] for n, k in (('count', 0), ('text', 0), ('own', 0), ('pad', 2), ('room', 1))}
        cls.at = at; cls.fns = [f for m in P.mods for f in m.fns][-2:]

    def judged(s, body, k=0, **names):
        """is this C of the function right? `{count}` and the others are the stage's names"""
        f = s.fns[k]; S = s.S; m = next(m for m in s.P.mods if f in m.fns)
        e = dict(name=f.name, start=f.start, end=f.end, module=m.name, opts=' '.join(S.opts({**m.sw, 'O': True, 'G': True})), stem=f'F{f.start:04X}', note='', verdict='EXACT'); n = {**s.name, **names, 'f': f.name[1:]}
        p = S.source(e, re.sub(r'\$(\w+)', lambda x: n[x[1]], body), 'src'); return S.judge([p])[p]

    BODY = 'extern int near $count; extern int near $room1; extern int $own;\nint $f(int n)\n{\n    $count += n; $room1 = $own; return $own + $count;\n}\n'
    def body(s): return s.BODY.replace('extern int $own', 'int $own')

    def test_right(s): ok, why = s.judged(s.body()); s.assertTrue(ok, why)

    def test_address(s):
        ok, why = s.judged('extern int near $count;\nint *$f(void)\n{\n    return &$count;\n}\n', 1); s.assertTrue(ok, why)
        ok, why = s.judged('extern int near $text;\nint *$f(void)\n{\n    return &$text;\n}\n', 1); s.assertFalse(ok, why)

    def test_another_refused(s):
        """a variable of the same other file beside it, or a word into it; this file's own; the library's or another's at any other offset"""
        for n in ('text', 'pad2', 'room1'):
            with s.subTest(n): ok, why = s.judged(s.body(), count=s.name[n], room1=s.name['room1'] if n != 'room1' else s.name['count']); s.assertFalse(ok, why); s.assertIn('verify', why)

    def test_same_place_refused(s):
        """the name of the place that DS and the offset are together, in the middle of whatever is there, is another variable's: the same linear address says nothing"""
        import verify
        here = f'{s.P.dpara[s.P.para(s.fns[0].start)]:04X}'; off = s.at['_count'][5:]; t = os.path.join(s.S.out, 'symbols.tsv'); was = open(t).read()
        linear = int(here, 16) * 16 + int(off, 16)
        try:
            # another way to write it is not it; and with a name of its own at that place of this file's segment, the code reaches that one
            for text in (f'{linear - 16 >> 4:04X}:{(linear & 15) + 16:04X}', f'{here}:{off}'):
                with s.subTest(text): open(t, 'w').write(was + f'_g_other\t{text}\trecovered\n'); s.S.P.given['_g_other'] = f'DS:0000'; ok, why = s.judged(s.body(), count='g_other') if not text.startswith(here) else s.judged(s.body()); s.assertFalse(ok, why); s.assertIn('verify', why)
        finally: open(t, 'w').write(was); s.S.P.given.pop('_g_other', None)


@unittest.skipIf(missing(), missing())
class Overlays(unittest.TestCase):
    def test_says(self):
        """an EXE with overlays: the stubs are read as the linker's map has them, the manager is library and no file; with the overlaid
        files read (rule overlaid) the link gives the whole EXE, and without them none is claimed"""
        import exeobj, relink
        for n in ('overlaid_acts_two_l', 'interleaved_acts_first_l', 'interleaved_acts_turn_m'):
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, PROGS[n]); M = open(os.path.join(d, 'P.MAP'), encoding='latin1').read(); toml = os.path.join(d, 'exhume.toml')
                stubs = [int(x, 16) for x in re.findall(r'^ ([0-9A-F]{4}):0000 [0-9A-F]{4} C=STUBSEG S=(?!_1STUB_)', M, re.M)]; sizes = [int(x, 16) for x in re.findall(r'^ [0-9A-F]{4}:0000 ([0-9A-F]{4}) C=:OVY', M, re.M)]
                at = {(int(p, 16), int(o, 16)) for p, o in re.findall(r'^ ([0-9A-F]{4}):([0-9A-F]{4})       _\w+$', M, re.M)}
                Q = exeobj.Program(toml, os.path.join(d, 'o')); got = Q.overlays(); whole = open(os.path.join(d, 'P.EXE'), 'rb').read()
                with self.subTest(n):
                    self.assertTrue(stubs); self.assertEqual([v[0] for v in got], stubs); self.assertEqual([v[2] for v in got], sizes)
                    self.assertEqual({(v[0], o) for v in got for o in v[4]}, {x for x in at if x[0] in stubs})       # the map has a public of an overlay at its stub's paragraph and its own offset
                    for v in got: self.assertEqual(whole[v[1]:v[1] + 3], b'\x55\x8B\xEC')
                    manager = lambda Q: [a for a, v in Q.libmods.items() if v[1].startswith('OVERLAY.LIB:')]
                    Q.analyse(); Q.write(); self.assertTrue(Q.flat); self.assertTrue(manager(Q)); self.assertFalse(any(m.start <= a < m.end for m in Q.mods for a in manager(Q)))
                    # every overlay is a file, with the code the block has
                    for stub, para, size, off, _ in Q.flat['overlays']:
                        m = next(m for m in Q.mods if m.start == para * 16); self.assertEqual(bytes(Q.image[m.start:m.start + 3]), whole[off:off + 3]); self.assertLessEqual(m.end, m.start + size)
                    r = relink.link(Q, [dict(name=m.name, exe='differs') for m in Q.mods], os.path.join(d, 'l'))[0]; self.assertTrue(r and r['equal']); self.assertEqual(r['whole'], [len(whole), len(whole), 0])
                    R = exeobj.Program(toml, os.path.join(d, 'p'), rules=tuple(r for r in exeobj.RULES if r != 'overlaid')).analyse(); self.assertFalse(R.flat); self.assertTrue(manager(R))
                    r = relink.link(R, [], os.path.join(d, 'k')); self.assertIsNone(r[0]); self.assertIn('not linked', r[3][0])
                    exeobj.Program(toml, os.path.join(d, 'q'), rules=tuple(r for r in exeobj.RULES if r not in ('overlays', 'overlaid'))).analyse()
            finally: shutil.rmtree(d, True)

    def test_two_with_no_code(self):
        """huge: two files with only data beside each other, one of the root and one overlaid. The EXE is the same with either first, and that is
        said, in overlays.tsv and with the link; where an overlay's code or the numbers of files decide, nothing is. In the other models
        what is said is an overlaid file with data and no string: taken where its own variables lie, or nowhere sure. That is no more
        than likely: a root file that has the variable, and lends it, gives the same EXE"""
        import exeobj, relink
        self.assertEqual(exe(PROGS['ownvars_near_lent']), exe(PROGS['ownvars_acts_mute_l']))
        a = PROGS['filerows_acts_twodata']; F = a.files; b = a._replace(files={'MAIN': F['MAIN'], 'DA': ('-O -Yo', F['DA'][1]), 'DB': ('-O -Y', F['DB'][1]), 'OVER': F['OVER']}); self.assertEqual(exe(a), exe(b))
        for p, n in ((a, 1), (PROGS['filerows_acts_onlydata'], 0), (PROGS['filerows_acts_mute'], 0), (PROGS['filerows_acts_other'], 0), (PROGS['ownvars_near_both'], -1), (PROGS['ownvars_acts_mute_l'], 'likely'), (PROGS['interleaved_acts_turn_l'], 0), (PROGS['overlaid_acts_two_l'], 0)):
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, p); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write()
                with self.subTest(p.name if hasattr(p, 'name') else n): t = open(os.path.join(d, 'o', 'overlays.tsv')).read(); self.assertEqual(t.count('which is likely and not sure'), n == 'likely'); n = 0 if n == 'likely' else n; self.assertEqual(len(Q.order_open), abs(n) or t.count('which is likely and not sure')); self.assertEqual((t.count('linked first'), t.count('nothing says where it was linked')), (max(n, 0), max(-n, 0)))
            finally: shutil.rmtree(d, True)

    def test_root_with_no_string(self):
        """a file of the root with no string of its own, beside overlaid files (ROOTDATA): two sources give one EXE, so a limit there is not
        `shown` as the beginning of either; that the file before ends there is shown all the same. Where the number of files that begin
        there leaves one order, or a string at the limit is the file's own, `shown` stays, and it is the right file"""
        with cf.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex: every = dict(zip([(n, m) for m in 'lm' for n in ROOTDATA], ex.map(said, *zip(*[(n, m) for m in 'lm' for n in ROOTDATA]))))
        for m in 'lm':
            got = {n: every[n, m] for n in ROOTDATA}
            for n in ROOTDATA:
                with self.subTest(m, what=n, map=True): self.assertEqual(got[n][2], [])
            with self.subTest(m, what='one EXE'): self.assertEqual(got['own'][1], got['lent'][1]); self.assertEqual(got['nocode'][1], got['without'][1])
            for n in ('own', 'lent'):
                with self.subTest(m, what=n): self.assertEqual((got[n][0]['B'][1], got[n][0]['D'][0]), ('shown', 'likely'))
            for n in ('nocode', 'without'):
                with self.subTest(m, what=n): self.assertEqual(got[n][0]['D'][0], 'likely')
            with self.subTest(m, what='sure'): self.assertEqual((got['sure'][0]['B'][1], got['sure'][0]['D'][0]), ('shown', 'shown'))
            with self.subTest(m, what='two'): self.assertEqual((got['two'][0]['B'][1], got['two'][0]['S'], got['two'][0]['D'][0]), ('shown', ['shown', 'shown'], 'shown'))

    def test_check_under_y(self):
        """with -N and -Y the stack check names __stklen by another location in the object: the judge takes it as the same word"""
        import exe2c
        d = tempfile.mkdtemp(prefix='rule')
        try:
            make(d, PROGS['marked_acts_check_l']); S = exe2c.Stage(os.path.join(d, 'exhume.toml')); S.step_objects(); P = S.P; m = next(m for m in P.mods if len(m.fns) == 2); f = m.fns[0]
            self.assertTrue(f.fn.marked and f.fn.stkchk and m.sw['Y'] and m.sw['N']); k = next(r.val for r in P.refs if r.fn == f.start and r.space == 'data' and P.user_data(r.val))
            t = f'extern int g_{k:04X};\nint near {f.name[1:]}(int n)\n{{\n    int t[4]; t[n & 3] = g_{k:04X}; return t[n & 3] + n;\n}}\n'
            e = dict(name=f.name, start=f.start, end=f.end, module=m.name, opts=' '.join(S.opts({**m.sw, 'O': True})), stem=f'F{f.start:04X}', note='', verdict='EXACT'); p = S.source(e, t, 'src')
            ok, why = S.judge([p])[p]; self.assertTrue(ok, why)
        finally: shutil.rmtree(d, True)

    def test_kinds_under_y(self):
        """with -Y the offset half of a far function's address, and the stack check's variable, have another kind of fixup (location 5): the stage's object
        has the compiler's, and without -Y the plain one"""
        import exeobj, fixups
        nf = 'static int near nf(int n) { int t[4]; t[n & 3] = n; return t[n & 3]; }'
        for m, y in (('m', '-Y'), ('l', '-Y'), ('m', ''), ('l', '')):
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, PROGS['cuts_near']._replace(files={'MAIN': (f'-O -N {y}'.strip(), nf + ' extern int more(int); int (*p)(int); int own(int n) { return n + nf(n); } int main(void) { p = own; if (p(2)) p = more; return p(3); }\n'), 'MORE': ('-O -N', 'int more(int n) { return n * 3; }\n')}, model=m))
                Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write(); M = Q.mods[0]
                def kinds(path):
                    o = fixups.fixups(open(path, 'rb').read()); code = next(k for k, x in enumerate(o['segs']) if x and x[1] == 'CODE')
                    return Counter((f['loc'], f['target'][0]) for f in o['fixups'] if f['seg'] == code and f['loc'] in (1, 5) and f['frame'] != (0, code) and not (f['target'][0] == 0 and f['target'][1] != code))
                a, b = kinds(os.path.join(d, 'MAIN.OBJ')), kinds(os.path.join(d, 'o', 'objects', M.name + '.OBJ'))
                with self.subTest((m, y)): self.assertEqual(bool(M.sw.get('Y')), bool(y)); self.assertEqual({k: n for k, n in a.items() if k[0] == 5}, {k: n for k, n in b.items() if k[0] == 5}); self.assertEqual(any(k[0] == 5 for k in b), bool(y))
            finally: shutil.rmtree(d, True)

    def test_unplaced(self):
        """an overlaid file with neither data nor string that is its own can lie anywhere between its neighbours: a limit of the data there is likely and
        not shown, also when the data are divided again; without such a file it is shown"""
        import exeobj
        F = {'A': ('-O -Yo', PUTS + 'int f1(int n) { puts("first over"); return n; }\n'), 'MAIN': ('-O -Y', PUTS + 'int f1(int), f2(int), f3(int); int shared[3] = { 1, 2, 3 }; int main(void) { puts("root"); return f1(1) + f2(shared[1]) + f3(2); }\n'),
             'B': ('-O -Yo', 'extern int shared[]; int f2(int n) { return shared[n] + n; }\n'), 'C': ('-O -Yo', PUTS + 'extern int shared[]; int late[2] = { 4, 5 }; int f3(int n) { puts("last over"); return n + late[n & 1] + shared[0]; }\n')}
        for files, how in ((F, 'likely'), ({**F, 'B': ('-O -Y', F['B'][1])}, 'shown')):
            d = tempfile.mkdtemp(prefix='rule')
            try:
                make(d, PROGS['interleaved_acts_turn_l']._replace(files=files)); Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse()
                got = lambda: [p.how for p in Q.parts['data'][1:-1]]; a = got(); Q.modules(Q.cfg.c_opts)
                with self.subTest(how): self.assertEqual(got(), a); self.assertEqual('shown' in a, how == 'shown', a); self.assertEqual(any('can lie anywhere' in x for x in Q.order_open), how == 'likely')
            finally: shutil.rmtree(d, True)

    def test_overlays_unpacked(self):
        """the overlays' block says where in the file the linker's table of segments is, and a tool that writes a shorter header leaves the number as it was: the table is
        found from where the image begins. Without one that is a table the EXE is refused in words"""
        import exe2c, exeobj, ovlflat, relink, unpacked
        for n in 'overlaid_acts_two_l', 'overlaid_acts_two_m':
            with tempfile.TemporaryDirectory() as d:
                make(d, PROGS[n]); toml, f = os.path.join(d, 'exhume.toml'), os.path.join(d, 'P.EXE')
                with open(f, 'rb') as g: e = g.read()
                says = lambda Q: (Q.segments, [(x.start, x.end, x.data) for x in Q.mods], sorted(f.start for f in Q.fns), Q.strings, Q.vars); P = exeobj.Program(toml, os.path.join(d, 'o')).analyse()
                for name in 'near', 'banks', 'moved':
                    b = unpacked.rewrite(e, name)
                    with open(f, 'wb') as g: g.write(b)
                    with self.subTest((n, name)):
                        self.assertEqual(b[ovlflat.rows_at(b)[0]:][:8 * ovlflat.rows_at(b)[1]], e[ovlflat.rows_at(e)[0]:][:8 * ovlflat.rows_at(e)[1]])
                        Q = exeobj.Program(toml, os.path.join(d, name)).analyse(); Q.write(); self.assertEqual(says(Q), says(P)); c = relink.link(Q, [dict(name=m.name, exe='differs') for m in Q.mods], os.path.join(d, 'l' + name))[0]
                        self.assertTrue(c); self.assertEqual(c['relocations'], 'the same'); self.assertLessEqual(sum(c['differ'].values()), 4)          # (the day of the link)
                at = e.index(b'FBOV'); lost = e[:at + 8] + (len(e) - 9).to_bytes(4, 'little') + e[at + 12:]; self.assertIsNone(exe2c.unfit(e)); self.assertIn('overlays', exe2c.unfit(lost))

    def test_day(self):
        """the block has the day of the link: an EXE of another day links equal but for it, and that is said"""
        import exeobj, relink, ovlflat, struct
        d = tempfile.mkdtemp(prefix='rule')
        try:
            make(d, PROGS['overlaid_acts_two_l']); f = os.path.join(d, 'P.EXE'); e = open(f, 'rb').read(); a, name, day = ovlflat.stamp(e)
            self.assertEqual(name.upper(), 'P.EXE'); old = e[:a + 12] + struct.pack('<BBH', 3, 2, 1991) + e[a + 16:]; self.assertNotEqual(old, e); open(f, 'wb').write(old)
            Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'o')).analyse(); Q.write()
            r = relink.link(Q, [dict(name=m.name, exe='differs') for m in Q.mods], os.path.join(d, 'l'))[0]
            self.assertTrue(r['equal']); self.assertIn('3.2.1991', r['stamp']); self.assertEqual(r['whole'], [len(e), len(e), 0])
        finally: shutil.rmtree(d, True)


    def test_stub_order(self):
        """an overlaid file compiled again with the stage's names, which are not the EXE's: its publics come in another order than
        the stub's entries for at least one of two sources that differ in the names' order only, and the link is not the EXE;
        with the rule stuborder it is, for both"""
        import exeobj, relink, objtruth, tcc101, includes
        from ruleprogs import STUBS
        for m in 'lm':
            plain = []
            for k, names in enumerate(STUBS):
                d = tempfile.mkdtemp(prefix='rule')
                try:
                    p = PROGS[f'stuborder_near_names{k}_{m}']; make(d, p); toml = os.path.join(d, 'exhume.toml'); got = {}
                    for rules in (exeobj.RULES, tuple(r for r in exeobj.RULES if r != 'stuborder')):
                        Q = exeobj.Program(toml, os.path.join(d, 'o'), rules=rules).analyse(); Q.write(); T = objtruth.true_program(d, os.path.join(d, 'o'))
                        over = next(x for x in Q.mods if Q.entries(x)); mine = {'_' + n: Q.at[T['publics']['_' + n]].name for n in names}; mine['_k'] = next(n for n, a in Q.given.items() if a == 'DS:%04X' % next(v for v, x in T['vars'].items() if x == '_k'))
                        src = p.files['OVER'][1]
                        for n, x in mine.items(): src = re.sub(rf'\b{n[1:]}\b', x[1:], src) if x else src
                        root = TC if includes.installed(TC) else os.path.join(d, 'root'); r = tcc101.Compiler().compile(['-c', '-w-', '-IC:\\INCLUDE', '-m' + m, '-O', '-Yo', over.name + '.C'], files={over.name + '.C': src.encode()}, root=root)
                        os.makedirs(os.path.join(d, 'o', 'files'), exist_ok=True); open(os.path.join(d, 'o', 'files', over.name + '.OBJ'), 'wb').write(r.outputs[over.name + '.OBJ'])
                        c = relink.link(Q, [dict(name=x.name, exe='equal' if x is over else 'differs') for x in Q.mods], os.path.join(d, 'l'))[0]; got[rules is exeobj.RULES] = bool(c and c['equal'])
                    with self.subTest(m=m, names=names): self.assertTrue(got[True])
                    plain.append(got[False])
                finally: shutil.rmtree(d, True)
            with self.subTest(m=m): self.assertIn(False, plain)


    def test_overlay_switch(self):
        """a static function of an overlaid file whose address the file takes: its C compiled without -Yo gives an object by which the
        linker does not go through the stub; compiled with it for the link (rule overlayopt) the whole EXE is equal. The stage writes such a
        function declared first and without `static`; with `static` and no declaration the code has CS where -Yo has a constant (codepass.c),
        and the object is not taken. (That is a file compiled without -Y, as the stage took one for whose code did not show it. It knows now that an overlaid
        one has -Y or -Yo)"""
        import exe2c, exeobj, relink, objtruth, tcc101, includes
        for m in 'lm':
            d = tempfile.mkdtemp(prefix='rule')
            try:
                p = PROGS[f'overlaid_acts_holds_static_{m}']; make(d, p); toml = os.path.join(d, 'exhume.toml'); o = os.path.join(d, 'o'); got = {}
                for on, word in ((True, ''), (False, ''), (True, 'static ')):
                    Q = exeobj.Program(toml, o, rules=tuple(r for r in exeobj.RULES if on or r != 'overlayopt')).analyse(); Q.write(); T = objtruth.true_program(d, o)
                    over = next(x for x in Q.mods if Q.entries(x)); self.assertTrue(over.sw['Y'] and 'Y' not in over.open); over.sw.update(O=True, Y=False); name = lambda v: next(n for n, a in Q.given.items() if a == 'DS:%04X' % v)[1:]
                    src = p.files['OVER'][1]; src = src if word else src.replace('static int own(int n)', 'int own(int); int own(int n)'); at = {n: v for v, n in T['vars'].items()}; own = next(f for f in Q.fns if f.module is over and f.start != T['publics']['_g'])
                    for n, x in (('g', Q.at[T['publics']['_g']].name[1:]), ('own', own.name[1:]), ('p', name(at['_p'])), ('k', name(at['_k']))): src = re.sub(rf'\b{n}\b', x, src)
                    S = object.__new__(exe2c.Stage); S.P = Q; S.r = Q.r; S.cfg = Q.cfg; S.out = o; S.lib = str(tcc101.default_library()); S.include = TC if includes.installed(TC) else os.path.join(d, 'root')
                    os.makedirs(os.path.join(o, 'files'), exist_ok=True); open(os.path.join(o, 'files', over.name + '.C'), 'w', encoding='latin1').write(src)
                    open(os.path.join(o, 'files', over.name + '.OBJ'), 'wb').write(S.compiler()(over.name, over.sw, src)); files = [dict(name=x.name, exe='equal' if x is over else 'differs') for x in Q.mods]
                    yo = S.overlaid(files); self.assertEqual(list(yo), [over.name] if on and not word else []); c = relink.link(Q, files, os.path.join(d, 'l'), yo)[0]; got[on, word] = bool(c and c['equal'])
                with self.subTest(m): self.assertEqual(got, {(True, ''): True, (False, ''): False, (True, 'static '): False})
            finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Twins(unittest.TestCase):
    def test_same_exe(self):
        """what no condition can decide: two sources with two truths, and one EXE"""
        with cf.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex: got = list(ex.map(exe, [p for n in TWINS for p in (PROGS[n], PROGS[n]._replace(files=TWINS[n]))]))
        for k, n in enumerate(TWINS):
            with self.subTest(n): self.assertTrue(PROGS[n].wrong); self.assertEqual(got[2 * k], got[2 * k + 1])


# the last bytes of a file's _DATA, where the library or another file follows: {name: the program}
ENDS = {n: one_file(x) for n, x in {
    'empty': 'int f(void) { return puts(""); }', 'four': 'int f(void) { return puts("four"); }', 'last_empty': 'int f(void) { return puts("four4") + puts(""); }',
    # nothing to take away: an even pool, one that ends in a zero of its own, variables alone
    'even': 'int f(void) { return puts("odd"); }', 'even_empty': 'int f(void) { return puts("four") + puts(""); }',
    'two_chars': 'char c = 5, e = 0; int f(void) { return c + e; }', 'array': 'char t[6] = "four"; int f(void) { return puts(t) + t[5]; }'}.items()}
ENDS['float'] = one_file('double x; int more(void); int f(void) { puts("four"); x = x * 2.7; return more(); }', MORE=('-G -O -N', PUTS + 'int k = 2; int more(void) { return puts("last") + k; }\n'))
ENDS['inner'] = one_file('int more(void); int f(void) { return puts("four") + more(); }', MORE=('-G -O -N', PUTS + 'int k = 2; int more(void) { return puts("last") + k; }\n'))


@unittest.skipIf(missing(), missing())
class Ends(unittest.TestCase):
    """the zero byte with which the linker aligns the next _DATA is not the file's: each file's _DATA is as long as in the compiler's object.
    (The emulator's _DATA begins at a paragraph: the programs of the rule paragraph)"""
    def test_ends(self):
        with cf.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex: got = dict(zip(ENDS, ex.map(ends, ENDS.values())))
        for n, (ours, true, equal) in got.items():
            with self.subTest(n): self.assertEqual(ours, true); self.assertTrue(equal, 'the EXE linked again is another')


if __name__ == '__main__':
    a = sys.argv[1:]; tsv = '--tsv' in a; names = [n for n in PROGS if not [x for x in a if x[0] != '-'] or any(n.startswith(x) for x in a)]
    for n, (on, off, why) in measured(names).items():
        v = why or verdict(PROGS[n], on, off); x = PROGS[n].wrong
        print('\t'.join([n, PROGS[n].model, str(on), str(off), v or 'right', x or '']) if tsv else f"{'ok  ' if bool(v) == bool(x) and not why else 'LOOK'} {n:22} with {on} without {off} | {v or 'right'}")

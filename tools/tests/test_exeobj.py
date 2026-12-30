"""tools/exeobj.py and tools/exe2c.py: a program written for the test, four files under different
switches, compiled in-process by Turbo C++ 1.01 (the tc101 port's library), linked by TLINK in DOS,
and recovered from the EXE alone. The recovered objects are compared with the compiler's
(objtruth.py). The decompiler is no part of Exhume: a stand-in that knows the test's C takes its
place, so that what is tested is what comes before and after it.

Needs TCC101_LIB (or borland-reborn's tc101/port/build beside this checkout), EXHUME_TC (default
<Exhume>/toolchain/borland-tc101/TC), node and a DOS (tools/setup-emu2.sh); skipped without them.

    .venv/bin/python -m unittest tools.tests.test_exeobj
"""
import json, os, re, shutil, subprocess, sys, tempfile, unittest
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXHUME = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
TC = os.environ.get('EXHUME_TC') or os.path.join(EXHUME, 'toolchain', 'borland-tc101', 'TC')

HEAD = 'extern int total; extern char line[]; extern int table[]; extern char *names[];\n'
FILES = {
    'MAIN': ('-G -O', '#include <stdio.h>\n#include <string.h>\n' + HEAD + """int total = 3; char line[40]; static long big;
extern int pick(int n); extern void show(char *s); extern int walk(int (*f)(int), int n);
int main(void) { strcpy(line, "a line"); strcat(line, " of text"); show(line); show("another"); total = walk(pick, 5); big += total; printf("%d %ld\\n", total, big); return 0; }
"""),
    'TABLE': ('-O -N', HEAD + """int table[6] = { 7, 9, 2, 300, 5, 6 }; char *names[3] = { "first", "second", "third" }; static int seen[8];
struct pair { int key; char *text; int more; }; struct pair pairs[3] = { { 1, "one", 5 }, { 2, "two hundred", 6 }, { 3, "three", 7 } };
int pick(int n) { int i; for (i = 0; i < 6; i++) if (table[i] == n) return i; seen[n & 7]++; return -1; }
char *title(int n) { if (n > 2) return "none of them"; return names[n]; }
char *other(int k) { int i; for (i = 0; i < 3; i++) if (pairs[i].key == k) return pairs[i].text; return "no pair"; }
"""),
    'SHOW': ('-G -O -k-', '#include <stdio.h>\n' + HEAD + """extern char *title(int); extern char *other(int); static int shown;
void none(void) { shown = 0; }
void show(char *s) { printf("<%s> %s %s\\n", s, title(shown), other(shown)); shown++; }
"""),
    'WALK': ('', HEAD + """static int depth;
int walk(int (*f)(int), int n) { int s; s = 0; while (n-- > 0) { s += (*f)(n); depth = depth + 2; } return s; }
int last(void) { switch (depth) { case 1: return 4; case 2: return 7; case 3: return 1; case 4: return 12; case 5: return total; } return 0; }
"""),
}
# constants whose use is seen only in another function: a member set in one file and followed in another,
# a result through a parameter, either arm of ?:, a function given to a function, pointers compared and
# subtracted; and numbers equal to places of the data and of the code
BOX = 'struct part { int kind; int *rows; char *title; int (*run)(int); }; struct box { int w; struct part front, back; };\n'
FLOW = {
    'SETS': ('-G -O', '#include <stdlib.h>\n#include <string.h>\n' + BOX + """extern int twice(int); extern int count; extern void fill(struct box *b), give(int **p, char **q);
static int gap[60]; static int one[20] = { 5, 6, 7 }; static int two[20] = { 9, 1 }; static char tag[30] = "a tag"; static char tog[30] = "other"; static struct box boxes; static int *now;
static void leave(void) { count = 9; }
static void sets(struct box *b) { b->front.rows = one; b->back.rows = two; b->front.title = tag; b->back.title = tog; b->front.run = twice; b->back.run = twice; fill(b); }
static int outs(int n) { int *p; char *q; give(&p, &q); return p[n] + q[1]; }
static void arms(int n) { now = n ? one : two; *now = n; strcpy(n > 2 ? tag : tog, "new"); atexit(leave); }
static int below(int n) { int *p; int t = 0; for (p = one; p < one + 20; p++) t += *p; if (now >= two + 4) t += n; return t; }
static int apart(int *p) { *p = 1; return p - two; }
static int plain(int n) { int a = 300; if (n > 260) a += n; if (n * 2 == 400) a = 280; return a * 3 + (n & 270); }
int main(void) { sets(&boxes); arms(outs(2)); return below(1) + apart(two + 3) + plain(4) + gap[2]; }
"""),
    'USES': ('-O -Z', '#include <stdio.h>\n' + BOX + """int count; static int store[25] = { 1, 2, 3 }; static char word[12] = "word";
int twice(int n) { return n * 2; }
static void each(struct box *b, struct part *t) { int i; for (i = 0; i < 3; i++) t->rows[i] += b->w; puts(t->title); b->w = (*t->run)(4); }
void fill(struct box *b) { each(b, &b->front); each(b, &b->back); }
void give(int **p, char **q) { *p = store; *q = word; }
"""),
}
STUB = '''import json, os
class Object:
    def __init__(s, data, opts): s.data, s.opts = data, opts
class Result:
    def __init__(s, v, t): s.verdict, s.text, s.score, s.why, s.gotos, s.compiles = v, t, 0 if v == "EXACT" else None, [], 0, 0
def decompile(ob, name, opts, budget):
    t = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "answers.json"))).get(name)
    return Result("EXACT", t) if t else Result("INCOMPLETE", "")
'''


def missing():
    if not os.path.isdir(os.path.join(TC, 'LIB')) and not os.path.isdir(TC): return f'no Turbo C++ 1.01 in {TC} (EXHUME_TC)'
    if not shutil.which('node'): return 'no node'
    import tcc101
    try: tcc101.default_library()
    except SystemExit: return 'no tc101 port library (TCC101_LIB)'


def build(d, model, files=FILES, libs=(), c_opts='-O'):
    """compile and link `files` in d: the objects, their assembly, P.EXE, P.MAP and an exhume.toml"""
    import tcc101
    C = tcc101.Compiler(); M = model.upper()
    for n, (opts, src) in files.items():
        for kind, ext in (('-c', '.OBJ'), ('-S', '.ASM')):
            r = C.compile([kind, '-w-', '-m' + model, *opts.split(), n + '.C'], files={n + '.C': src.encode()}, root=TC)
            b = r.outputs.get(n + ext)
            if not b: raise AssertionError(f'{n}: {r.console}')
            open(os.path.join(d, n + ext), 'wb').write(b)
    open(os.path.join(d, 'L.RSP'), 'w', newline='').write(f'/c /m /s C0{M} {" ".join(files)}\r\nP.EXE\r\nP.MAP\r\n{" ".join([*libs, f"C{M}.LIB"])}\r\n')
    cmd = ['node', os.path.join(TOOLS, 'dosrun.mjs'), d, '-t', '120', '--stage', TC]
    for n in files: cmd += ['-f', os.path.join(d, n + '.OBJ')]
    r = subprocess.run(cmd + ['-f', os.path.join(d, 'L.RSP'), '-c', 'TLINK @L.RSP', '-o', 'P.EXE', '-O', 'P.MAP'], capture_output=True, text=True)
    if not os.path.exists(os.path.join(d, 'P.EXE')): raise unittest.SkipTest('no DOS to link in: ' + (r.stdout + r.stderr)[-200:])
    open(os.path.join(d, 'exhume.toml'), 'w').write(f'''[project]
name = "P"
root = "."
build = "build"
[binary]
exe = "P.EXE"
[toolchain]
profile = "borland-tc101"
home = "{TC}"
stage = ["{TC}"]
native = "tcc101"
c_opts = "-m{model} {c_opts}"
[exe2c]
decompiler = "stub"
''')


@unittest.skipIf(missing(), missing())
class Recovered(unittest.TestCase):
    model = 's'

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix='exeobj'); cls.addClassCleanup(shutil.rmtree, cls.d, True); build(cls.d, cls.model)
        import exeobj, objtruth
        cls.P = exeobj.Program(os.path.join(cls.d, 'exhume.toml'), os.path.join(cls.d, 'rec')).analyse(); cls.P.write()
        cls.counts, cls.T, cls.R = objtruth.compare(os.path.join(cls.d, 'rec'), cls.d)

    def test_functions(self):
        want = sorted(a for n, a in self.T['publics'].items() if n in ('_main', '_pick', '_title', '_other', '_none', '_show', '_walk', '_last'))
        self.assertEqual([f.start for f in self.P.fns], want)

    def test_fixups(self):
        self.assertEqual((self.counts['fixups: missed'], self.counts['fixups: invented'], self.counts['fixups: of another kind'], self.counts['calls: missed']), (0, 0, 0, 0))
        self.assertGreater(self.counts['fixups: found'], 35)

    def test_strings(self):
        """the pool of each file, the strings only its data points to among them"""
        self.assertEqual((self.counts['strings: not seen'], self.counts['strings: taken for variables'], self.counts['variables: taken for strings']), (0, 0, 0))

    def test_string_lists(self):
        """the file next to each object: offsets in its _DATA, each the beginning of a true string, and
        each string without a doubt in one"""
        import fixups; got = set(); dg = self.T['dg']
        for m in self.P.mods:
            v = [int(x) for x in open(os.path.join(self.d, 'rec', 'objects', m.name + '.strings'))]; o = fixups.fixups(open(os.path.join(self.d, 'rec', 'objects', m.name + '.OBJ'), 'rb').read())
            size = next(g[2] for g in o['segs'] if g and g[0] == '_DATA'); self.assertEqual(v, sorted(set(v))); self.assertTrue(all(0 <= x < size for x in v)); got |= {m.data[0] + x for x in v}
        self.assertLessEqual(got, self.T['strings']); doubt = {d['val'] for d in self.P.doubts if d['kind'] == 'string or variable'}
        self.assertEqual(got, self.R['strings'] - doubt); self.assertGreater(len(got), 4)

    def test_modules(self):
        self.assertEqual((self.counts['modules: limits missed'], self.counts['modules: limits invented']), (0, 0))

    def test_switches(self):
        """what the code alone shows: never the wrong setting"""
        for m, (n, (opts, _)) in zip(self.P.mods, FILES.items()):
            for x, s in (('G', '-G'), ('N', '-N'), ('k', '-k-')):
                v = {f.sw[x] for f in m.fns if x in f.sw}
                self.assertLessEqual(v, {s in opts.split()}, f'{n} {s}')

    def test_library_names(self):
        """a helper of the compiler has its own name, and so have the library's functions"""
        got = {self.P.lib.get(r.val) for r in self.P.refs if r.space == 'code' and r.form == 'call'}
        self.assertLessEqual({'_printf', '_strcpy'}, got)

    def test_names(self):
        """the form: an underscore before sub_ and g_, no name that begins with sub_ or @"""
        import fixups
        for m in self.P.mods:
            o = fixups.fixups(open(os.path.join(self.d, 'rec', 'objects', m.name + '.OBJ'), 'rb').read())
            for n in [*o['pubs'], *filter(None, o['ext'])]: self.assertNotRegex(n, r'^(sub_|g_|@)')

    def test_faults(self):
        """each planted fault is in the object: the comparison counts it"""
        import fixups
        f = next(f for f in self.P.fns if f.start == self.T['publics']['_last']); base = {1: f.module.start}
        read = lambda b: {x['off']: x['target'] for x in fixups.fixups(b)['fixups'] if x['seg'] == 1}
        good = read(open(os.path.join(self.d, 'rec', 'objects', f.module.name + '.OBJ'), 'rb').read())
        for kind, more in (('missing', -1), ('elsewhere', 0)):
            b, what = self.P.fault(f, kind); self.assertEqual(len(read(b)) - len(good), more, kind)
        g = next(f for f in self.P.fns if f.start == self.T['publics']['_main']); b, what = self.P.fault(g, 'invented') or (None, None)
        if b: self.assertTrue(what)


class RecoveredCompact(Recovered):
    model = 'c'


class RecoveredLarge(Recovered):
    model = 'l'


@unittest.skipIf(missing(), missing())
class Flow(unittest.TestCase):
    """typeflow.py: constants whose use is seen only somewhere else, all found and none invented"""

    def try_model(self, model, more=4):
        import exeobj, objtruth
        d = tempfile.mkdtemp(prefix='flow'); self.addCleanup(shutil.rmtree, d, True); build(d, model, FLOW); missed = {}
        for name, rules in (('with', exeobj.RULES), ('without', tuple(r for r in exeobj.RULES if r != 'flow'))):
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, name), rules=rules).analyse(); P.write()
            c, T, R = objtruth.compare(os.path.join(d, name), d); missed[name] = c['fixups: missed']; self.assertEqual(c['fixups: invented'], 0, name)
        self.assertEqual(missed['with'], 0, R['lost']); self.assertGreaterEqual(missed['without'], more)

    def test_small(self): self.try_model('s')
    def test_compact(self): self.try_model('c')
    def test_large(self): self.try_model('l', 0)

    def test_own_stack(self):
        """a program that says its stack's size itself: the variable of the stack check has the name the check wants;
        and floating point in the cases of a `switch`, which only the table leads to"""
        import exeobj, objtruth
        F = {'MAIN': ('-N', """extern unsigned _stklen = 8192; extern double conv(int k, double x); extern float some(int k); int count; static double last = 2.5;
int main(int argc, char **argv) { last = conv(argc, last); count += some(argc) > 1.0; return count; }
"""), 'CONV': ('-G -O -N', """static double rates[4] = { 0.11, 0.22, 0.33, 0.44 }; static double total;
double conv(int k, double x) { double r = x; switch (k) { case 0: r = x * 1.8 + 32.0; break; case 1: r = x / 1.5; break; case 2: r += rates[k]; break; case 3: total -= x; break; case 4: r = x * x; } return r; }
float some(int k) { switch (k) { case 'a': return 1.5; case 'k': total *= 2.0; return 7.25; case 900: return total; case 1200: return rates[1]; case 5000: return total / 3.0; } return 0.0; }
""")}
        for m in 'scl':
            d = tempfile.mkdtemp(prefix='own'); self.addCleanup(shutil.rmtree, d, True); build(d, m, F, ('EMU.LIB', f'MATH{m.upper()}.LIB')); r = {}
            for k, out in (('with', ()), ('cases', ('cases',)), ('stack', ('stack', 'called'))):
                P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, k), rules=tuple(x for x in exeobj.RULES if x not in out)).analyse(); P.write()
                r[k] = objtruth.compare(os.path.join(d, k), d)[0]; r[k + ' P'] = P; r[k + ' names'] = {l.split('\t')[1] for l in open(os.path.join(d, k, 'names.tsv'))}
            self.assertEqual((r['with']['fixups: missed'], r['with']['fixups: invented']), (0, 0), m); self.assertGreater(r['cases']['fixups: missed'], 4, m)
            given = list(r['with P'].given.values()); self.assertEqual(len(given), len(set(given)), 'two names for one place')
            if m != 's': self.assertIn('__stklen', r['with names']); self.assertNotIn('__stklen', r['stack names'])

    def test_growth(self):
        """types that would be copied without end are followed less far; what is found is still right"""
        import exeobj, objtruth, typeflow
        from unittest import mock
        d = tempfile.mkdtemp(prefix='flow'); self.addCleanup(shutil.rmtree, d, True); build(d, 's', FLOW)
        with mock.patch.object(typeflow, 'MANY', 20): P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'few')).analyse(); P.write()
        self.assertLess(P.deep, typeflow.DEEP); self.assertEqual(objtruth.compare(os.path.join(d, 'few'), d)[0]['fixups: invented'], 0)

    def test_arrays(self):
        """an array reached by an index has pointers in every element; a counter beside it stays a number"""
        import exeobj, objtruth, typeflow
        from unittest import mock
        F = {'ARR': ('-G -O', """static int gap[200]; static char one[300], two[300], three[300]; static char *tab[3]; static int count;
void fill(void) { tab[0] = one; tab[1] = two; tab[2] = three; count = 600; }
int look(int n) { return tab[n][3] + (count > 3 ? count * 2 : 0); }
int main(void) { fill(); return look(1) + gap[3]; }
""")}
        d = tempfile.mkdtemp(prefix='flow'); self.addCleanup(shutil.rmtree, d, True); build(d, 's', F); r = {}
        for k in ('with', 'without'):
            with mock.patch.object(typeflow.Flow, 'arrays', typeflow.Flow.arrays if k == 'with' else lambda s: None):
                exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, k)).analyse().write()
            r[k] = objtruth.compare(os.path.join(d, k), d)[0]
        self.assertEqual((r['with']['fixups: missed'], r['with']['fixups: invented']), (0, 0)); self.assertGreater(r['without']['fixups: missed'], 0)

    def test_odd_strings(self):
        """a string that does not read as text, and one that is only read a letter at a time, among others
        of their file; the file's data is not cut inside its last string"""
        import exeobj, objtruth
        F = {'FIRST': ('-O', """#include <string.h>
static int seen; char *s; extern void second(char *);
void first(char *b) { if (!strcmp(b, "none")) seen = 3; if (!memcmp(b, "\\037\\213", 2)) seen = 1; s = strchr(b, "-"[0]); if (!memcmp(b, "\\001\\237", 2)) seen = 2; if (strcmp(b, "gz")) s = "xz"; }
int main(void) { first("some text"); second("other text"); return seen; }
"""), 'NEXT': ('-G', """static int here = 7; extern char *s;
void second(char *b) { s = here ? b : "none"; here += 2; }
""")}
        for m in 'sc':
            d = tempfile.mkdtemp(prefix='odd'); self.addCleanup(shutil.rmtree, d, True); build(d, m, F)
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); n, T, R = objtruth.compare(os.path.join(d, 'rec'), d)
            self.assertEqual((n['strings: taken for variables'], n['variables: taken for strings'], n['fixups: missed'], n['fixups: invented']), (0, 0, 0, 0))
            for M in P.mods: self.assertFalse(any(v < M.data[1] < v + k for v, k in P.strings.items()), M.name)

    def test_pointers_in_data(self):
        """an empty string in an array of strings has its pointer; two letters of a text that are equal to
        a function's address are none"""
        import exeobj, objtruth
        F = {'TEXTS': ('-O', """#include <stdio.h>
static char gap[6] = { 9, 8, 7, 6, 5, 4 }; static char *help[] = { "usage: it [names]", "", "  -a  all of them", "", "  -b  both", "done", 0 };
static int hits; int many(int n) { hits += n; return hits; } int rare(int n) { return n - hits; }
int main(int argc, char **argv) { char **p; for (p = help; *p; p++) puts(*p); return many(argc) + gap[argc]; }
""")}
        d = tempfile.mkdtemp(prefix='ptr'); self.addCleanup(shutil.rmtree, d, True); build(d, 's', F)
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); n, T, R = objtruth.compare(os.path.join(d, 'rec'), d)
        self.assertEqual((n['fixups: missed'], n['fixups: invented'], n['strings: not seen']), (0, 0, 0), R['lost'])
        # the same program, its functions said to begin where the letters `it` and `al` would point
        for v in (0x7469, 0x6C61):
            Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')); Q.load(); Q.find(); Q.pending = []; Q.decided = []; Q.refs_of_code(); f = Q.fns[0]; Q.at[v] = f; Q.refs_of_data(); del Q.at[v]
            self.assertFalse([r for r in Q.dref if r.val == v and r.space == 'code'], f'{v:04X}')

    def test_function_or_text(self):
        """a pointer in an array of strings that is equal to a function's start points to the text, when the
        text begins where the one before ends and ends where the next begins"""
        import exeobj
        F = {'TEXTS': ('-O', """extern int put(char *);
static int gap[200] = { 1 }; static char *list[] = { "first of them", "second of them", "third of them", 0 };
int main(int argc, char **argv) { char **p; for (p = list; *p; p++) argc += put(*p); return argc + gap[argc]; }
int put(char *s) { return *s; }
""")}
        d = tempfile.mkdtemp(prefix='text'); self.addCleanup(shutil.rmtree, d, True); build(d, 's', F); r = {}
        for out in ((), ('between',)):
            Q = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=tuple(x for x in exeobj.RULES if x not in out)); Q.load(); Q.find(); Q.pending = []; Q.decided = []
            v = Q.ds.index(b'second of them'); self.assertGreaterEqual(v, 0x100); Q.at[v] = Q.fns[0]; Q.refs_of_code(); Q.refs_of_data(); del Q.at[v]
            r[out] = {x.space for x in Q.dref if x.val == v}
        self.assertEqual(r[()], {'data'}); self.assertNotEqual(r[('between',)], {'data'})

    def test_check_after_parameters(self):
        """-N's check comes after the parameters kept in registers are loaded, in CX, DX or BX as in SI and DI"""
        import exeobj
        src = """int n1(int p, char *q) { while (p--) q[p] = p; return p; }
int n2(register int a, register int b, register int c, int *d) { a += b; b += c; c += a; d[0] = a * b; d[1] = c + a; d[2] = b + c; return a + b + c; }
int n3(register char a, register char b, register char c) { while (a < b) { a++; if (b > c) b--; c += a; } return a + b + c; }
int main(void) { char t[9]; int d[3]; return n1(9, t) + n2(1, 2, 3, d) + n3('a', 'b', 'c'); }
"""
        for model in 'scl':
            for o in ('', '-N', '-N -G -O'):
                with self.subTest(model=model, opts=o), tempfile.TemporaryDirectory(prefix='check') as d:
                    build(d, model, {'ONE': (o, src)}, (), ''); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse()
                    self.assertEqual([f.sw.get('N') for f in P.fns], ['-N' in o] * 4)

    def test_bare_frame(self):
        """a frame that nothing uses means no -k-, with registers saved or not, where a caller gives no arguments. Where one does, or
        nobody calls the function by name (main), it can be a parameter's"""
        import exeobj
        src = """extern int g(int); int n; int first(int q) { return q + n; } int save(void) { register int i; for (i = 0; i < 3; i++) n += i; return n; }
int none(int unused) { return n * 3; } int plain(void) { return n + 1; } int main(void) { return save() + none(2) + plain() + first(4); }
"""
        for model in 'scl':
            for o in ('-O', '-O -k-'):
                with self.subTest(model=model, opts=o), tempfile.TemporaryDirectory(prefix='bare') as d:
                    build(d, model, {'ONE': (o, src)}, (), ''); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); k = '-k-' in o
                    self.assertEqual([f.sw.get('k') for f in P.fns], [None, k, None, k, k or None]); self.assertEqual({f.start for f in P.fns if f.start in P.unused}, {P.fns[n].start for n in ((2,) if k else (1, 2, 3, 4))}); self.assertEqual(P.fns[4].hint.get('k'), None if k else False)

    def test_pointer_in_dx_bx(self):
        """a far pointer that an index is added to is loaded into DX:BX: one variable and not two"""
        import exeobj, objtruth
        F = {'ONE': ('-O', """int *base; int wide, n; extern void take(int *, int *);
int main(void) { int *p, *q; p = base + n * wide; q = p + wide; take(p, q); return n; }
void take(int *p, int *q) { *p = *q; }
""")}
        r = {}
        for out in ((), ('dxbx',)):
            d = tempfile.mkdtemp(prefix='dxbx'); self.addCleanup(shutil.rmtree, d, True); build(d, 'c', F)
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=tuple(x for x in exeobj.RULES if x not in out)).analyse(); r[out] = P.halves; T = objtruth.true_program(d)
            r['at'] = T['publics']['_base'] - T['dg'] + 2
        self.assertEqual((r[()], r[('dxbx',)]), ({r['at']}, set()))

    def test_strings_of_a_list(self):
        """an empty string at the end of an array of strings has its pointer; and a floating constant behind strings
        that only data points to is one of the same pool"""
        import exeobj, objtruth
        F = {'LIST': ('-O', """extern double d; extern int put(char *); static char *list[] = { "one", "three", "seven", "" };
int main(void) { char **p; for (p = list; **p; p++) put(*p); d = d * 2.7 + 0.3; return 0; }
double d; int put(char *s) { d += *s; return *s; }
""")}
        for m in 'sc':
            r = {}
            for out in ((), ('tail',), ('listed', 'held')):
                d = tempfile.mkdtemp(prefix='list'); self.addCleanup(shutil.rmtree, d, True); build(d, m, F, ('EMU.LIB', f'MATH{m.upper()}.LIB'))
                P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=tuple(x for x in exeobj.RULES if x not in out)).analyse(); P.write(); r[out] = objtruth.compare(os.path.join(d, 'rec'), d)[0]
            self.assertEqual((r[()]['fixups: missed'], r[()]['constants: found'], r[()]['constants: taken for variables']), (0, 2, 0), m)
            self.assertEqual(r[('listed', 'held')]['constants: found'], 0, m)
            if m == 's': self.assertEqual(r[('tail',)]['fixups: missed'], 1)

    def test_unsettled(self):
        """constants of which nothing shows what they are: an address nobody uses, and a number equal to
        a variable's place, are both reported, and a number compared with sign is not"""
        import exeobj, objtruth, typeflow
        F = {'OPEN': ('-G -O', """static int gap[200]; static int seen[40]; int *spare; int flag;
int *nobody(int n) { return n ? seen : gap; }
void number(void) { flag = 300; }
int signed_(int n) { return n > 260 ? 4 : n; }
int main(void) { nobody(1); number(); return signed_(3) + gap[3]; }
""")}
        d = tempfile.mkdtemp(prefix='flow'); self.addCleanup(shutil.rmtree, d, True); build(d, 's', F)
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); T = objtruth.true_program(d)['publics']; U = typeflow.unsettled(P)
        self.assertIn(T['_nobody'], U); self.assertIn(T['_number'], U); self.assertNotIn(T['_signed_'], U); self.assertNotIn(T['_main'], U)


@unittest.skipIf(missing(), missing())
class Limits(unittest.TestCase):
    """filecuts.py: files with the same switches, told apart by their data alone; what is said of each
    limit holds, and what nothing shows is said to be unknown"""
    FILES = {
        'ONE': ('-O', 'extern int put(char *), two(int), three(int), four(int); int main(void) { put("first"); put("of one"); return two(1) + three(2) + four(3); }\n'),
        'TWO': ('-O', 'extern int put(char *); int two(int n) { return n + put("second"); }\nint too(int n) { return n - put("again"); }\n'),
        'THREE': ('-O', 'extern int put(char *); static int kept = 4; int three(int n) { kept += n; return put("third"); }\nint mild(int n) { return kept * n; }\n'),
        'FOUR': ('-O', 'extern int four(int); int none(int n) { return n * 5; }\nint four(int n) { return none(n) + 2; }\n'),
        'FIVE': ('-O', '#include <string.h>\n#include <io.h>\nstatic long at; int put(char *s) { at = tell(1); return strlen(s); }\n')}

    def tried(self, model, files, *without):
        import exeobj, objtruth
        d = tempfile.mkdtemp(prefix='limits'); self.addCleanup(shutil.rmtree, d, True); build(d, model, files)
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=tuple(x for x in exeobj.RULES if x not in without)).analyse(); P.write()
        c, T, R = objtruth.compare(os.path.join(d, 'rec'), d); rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(d, 'rec', 'limits.tsv')) if l[0] != '#']
        return P, c, T['publics'], rows

    def test_data(self):
        for m in 'sc':
            P, c, at, rows = self.tried(m, self.FILES); told = [r for r in rows if r[3] != 'unknown']
            self.assertEqual([(int(r[1], 16), int(r[2], 16), r[3]) for r in told], [(at['_two'], at['_two'], 'shown'), (at['_three'], at['_three'], 'shown')], m)
            self.assertEqual((c['limits: shown, its range holds none'], c['limits: true ones that nothing shows'], c['limits: true ones where the stage says that none can be']), (0, 2, 0))
            # `second` ends at an odd place, where no file begins: two and too are of one. FOUR and FIVE have no string and no value: another file can begin with any function after three
            self.assertEqual([(int(r[1], 16), int(r[2], 16)) for r in rows if r[3] == 'unknown'], [(at['_mild'], at['_put'])], m)
            P, c, at, rows = self.tried(m, self.FILES, 'pads'); self.assertEqual(c['limits: true ones that nothing shows'], 3, m)

    def test_large(self):
        P, c, at, rows = self.tried('l', self.FILES); self.assertEqual((c['modules: limits missed'], c['modules: limits invented'], {r[3] for r in rows}), (0, 0, {'shown'}))

    def test_joined(self):
        """strings that meet at an odd address are of one file, whatever the switches seem to say; and -a, which puts
        a byte before a number at an odd place, shows no limit"""
        F = {'ONE': ('-O -a', 'extern int put(char *), more(int); extern double d; int main(void) { put("ab"); put("cd"); d = d * 2.7; put("ef"); return more(1); }\nint more(int n) { d = d + 3.3; return put("gh") + n; }\n'),
             'TWO': ('-O -a', '#include <string.h>\ndouble d; int put(char *s) { return strlen(s); }\n')}
        for a in ('', '-a'):
            P, c, at, rows = self.tried('s', {n: ('-O ' + a, s) for n, (_, s) in F.items()})
            self.assertEqual((c['limits: shown, its range holds none'], c['limits: likely, its range holds none'], c['limits: true ones where the stage says that none can be'], len(P.mods)), (0, 0, 0, 1), a)

    def test_file_data(self):
        """each file's part of _DATA begins behind the strings of the one before, whatever nothing refers to in
        between; what is said to be sure of a part's place is so, and a range has the true one"""
        F = {'ONE': ('-O', 'extern int put(char *), two(int), both; static int mine = 3; int main(void) { put("first one"); put("more"); mine++; return two(mine) + both; }\n'),
             'TWO': ('-O', 'extern int put(char *); static char mark[] = "nobody reads this"; int both = 7; static int own = 2; static int room[9]; int two(int n) { own += both; room[n] = own; put("second one"); return put("the last"); }\n'),
             'THREE': ('-O', '#include <string.h>\nextern int both; static int first = 1; int count; int put(char *s) { both += first; count++; return strlen(s); }\n')}
        for m in 'scl':
            P, c, at, _ = self.tried(m, F); rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(P.out, 'data.tsv')) if l[0] != '#']
            self.assertFalse([k for k, n in c.items() if k.startswith('data: ') and ('wrong' in k or 'static' in k) and n], m)
            self.assertEqual(c['data: a part begins there: shown, right'], 3, (m, c))
            both = next(r for r in rows if r[5] == f"_g_{at['_both'] - P.dg:04X}"); self.assertEqual((both[0], both[1], both[6][:6]), (P.mods[1].name, '_DATA', 'public'))
            gap = next(r for r in rows if r[4] == 'nothing refers to it' and r[1] == '_DATA'); self.assertEqual((gap[0], gap[3]), (P.mods[1].name, '18'), m)

    def test_library_routine(self):
        """a function of the library that mapsmall.py leaves unnamed, between two that it finds, is no file"""
        import exeobj
        P, c, at, rows = self.tried('s', self.FILES); tell = next(a for a, n in P.lib.items() if n == '_tell')
        for rules, more in ((exeobj.RULES, []), (tuple(r for r in exeobj.RULES if r != 'after'), [tell])):
            Q = exeobj.Program(os.path.join(os.path.dirname(P.out), 'exhume.toml'), os.path.join(P.out, 'again'), rules=rules); Q.load(); Q.libspans = [x for x in Q.libspans if x[0] != tell]; Q.find()
            self.assertEqual([f.start for f in Q.fns], [f.start for f in P.fns] + more)


@unittest.skipIf(missing(), missing())
class Stage(unittest.TestCase):
    """exe2c.py with the stand-in: two right answers, one that names the wrong variable, one that has
    an address as a number"""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix='exe2c'); cls.addClassCleanup(shutil.rmtree, cls.d, True); build(cls.d, 's')
        import exe2c, objtruth
        from unittest import mock
        e = mock.patch.dict(os.environ); e.start(); cls.addClassCleanup(e.stop); os.environ.pop('EXHUME_DECOMPILER', None)
        t = os.path.join(cls.d, 'stub', 'tools'); os.makedirs(t)
        open(os.path.join(t, 'decompile.py'), 'w').write(STUB); open(os.path.join(t, 'objview.py'), 'w').write('from decompile import Object\n')
        T = objtruth.true_program(cls.d)['publics']; dg = objtruth.true_program(cls.d)['dg']
        cls.fn = staticmethod(lambda n: f'_sub_{0x10000 + T[n]:X}'); g = lambda n: f'g_{T[n] - dg:04X}'
        S = exe2c.Stage(os.path.join(cls.d, 'exhume.toml')); S.step_objects(); cls.S = S
        shown = next(r.val for r in S.P.refs if r.fn == T['_none'] and r.space == 'data'); depth = next(r.val for r in S.P.refs if r.fn == T['_last'] and r.space == 'data')
        n = {k: cls.fn(k)[1:] for k in T}
        last = 'extern int {0};\nextern int {1};\nint ' + n['_last'] + '(void)\n{{\n    switch ({0}) {{ case 1: return 4; case 2: return 7; case 3: return 1; case 4: return 12; case 5: return {1}; }} return 0;\n}}\n'
        A = {cls.fn('_none'): f'extern int g_{shown:04X};\nvoid {n["_none"]}(void)\n{{\n    g_{shown:04X} = 0;\n}}\n',
             cls.fn('_last'): last.format(f'g_{depth:04X}', g('_table')),
             cls.fn('_title'): f'extern char *{g("_names")}[];\nchar *{n["_title"]}(int n)\n{{\n    if (n > 2) return "none of them"; return {g("_names")}[n];\n}}\n',
             cls.fn('_pick'): f'extern int {g("_table")}[];\nint {n["_pick"]}(int n) {{ int i; for (i = 0; i < 6; i++) if ({g("_table")}[i] == n) return i; ((int *){next(r.val for r in S.P.refs if r.fn == T["_pick"] and r.form == "indexed" and r.space == "data" and r.val != T["_table"] - dg)})[n & 7]++; return -1; }}\n'}
        json.dump(A, open(os.path.join(t, 'answers.json'), 'w'))
        S.step_switches(); S.step_decompile(); S.step_judge(); cls.by = {f['name']: f for f in S.fns}; cls.last, cls.table, cls.total = last.format(f'g_{depth:04X}', g('_total')), g('_table'), g('_total')

    def test_match(self):
        for n in ('_none', '_title'): self.assertTrue(self.by[self.fn(n)]['match'], self.by[self.fn(n)]['judge'])

    def test_wrong_name_refused(self):
        self.assertFalse(self.by[self.fn('_last')]['match']); self.assertRegex(self.by[self.fn('_last')]['judge'], '^verify')

    def test_number_reported(self):
        f = self.by[self.fn('_pick')]; self.assertTrue(f['match'], f['judge']); self.assertEqual(len(f['numbers']), 1); self.assertTrue(f['doubtful'])
        self.assertIn(f['name'], open(os.path.join(self.S.out, 'doubtful.tsv')).read())
        for n in ('_none', '_title'): self.assertEqual(self.by[self.fn(n)]['doubtful'], [])

    def test_no_answer(self): self.assertEqual(self.by['_main']['verdict'], 'INCOMPLETE')

    def test_trial_limit(self):
        """a trial has the project's few compiles, and one function its own number of them where the configuration says so"""
        from unittest import mock
        S = self.S; f, g = S.P.fns[:2]; seen = {}; was = S.P.trial; opt = dict(S.opt); t = os.path.join(S.out, 'trial.json'); kept = open(t).read()
        def pool(jobs, run=None): seen.update({j[0][0]: j[4] for j in jobs}); return {j[0]: dict(verdict='NEAR', score=1) for j in jobs}
        try:
            with mock.patch.object(S, 'pool', pool), mock.patch.object(S.P, 'modules'), mock.patch.object(S.P, 'write'):
                S.opt['switches_budget_of'] = {f'{f.start:04X}': 40}; S.step_switches(); self.assertEqual((seen[f.start], seen[g.start]), (40, 20))
                S.opt['switches_budget_of'] = {f'{f.start + 1:04X}': 40}; self.assertRaisesRegex(SystemExit, 'no function begins', S.step_switches)
        finally: S.P.trial = was; S.opt.clear(); S.opt.update(opt); open(t, 'w').write(kept)

    def test_string_by_its_place(self):
        """a name of the place where a string stands becomes the string; one of a variable does not"""
        P = self.S.P; v, n = next((v, n) for v, n in sorted(P.strings.items()) if n > 4); m = next(m for m in P.mods if m.data[0] <= v < m.data[1]); e = dict(start=m.fns[0].start)
        want = P.ds[v:v + n - 1].decode(); var = min(P.vars)
        for name in (f'data_{v - m.data[0]:x}', f'g_{v:04X}'):
            self.assertEqual(self.S.literals(f'extern char {name}[];\nvoid f(void) {{ show({name}); }}\n', e), f'void f(void) {{ show("{want}"); }}\n')
        keep = f'extern char g_{var:04X}[];\nvoid f(void) {{ show(g_{var:04X}); }}\n'; self.assertEqual(self.S.literals(keep, e), keep)

    def test_leaning(self):
        """how near a function comes that is exact under no setting chooses its file's only after every compile was tried; where another function
        is exact under one setting alone, nothing is tried"""
        from unittest import mock
        S = self.S; P = S.P; m = max(P.mods, key=lambda m: len(m.fns)); a, b = [f.start for f in m.fns][:2]; was = P.trial, P.firm, {f.start: dict(f.sw) for f in P.fns}
        fast, small = (True, True, False), (False, True, False); both = {(g, o, False): 0 if o else 9 for g in (True, False) for o in (True, False)}; near = {fast: 700, small: 23, (True, False, False): 750, (False, False, False): 55}
        def run(full, **other):
            asked = []; P.trial = {f.start: dict(both) for f in P.fns}; P.trial[a] = dict(near); P.trial.update({b: dict(other['b'])} if other else {})
            def pool(jobs, run=None): asked.extend((j[0], j[4]) for j in jobs); return {j[0]: dict(verdict='NEAR' if full[j[0][1]] else 'EXACT', score=full[j[0][1]]) for j in jobs}
            with mock.patch.object(S, 'pool', pool), mock.patch.object(P, 'write'): S.leaning()
            return tuple(P.at[a].module.sw[x] for x in 'GOZ'), asked
        try:
            for f in P.fns: f.sw.pop('G', None); f.sw.pop('O', None)
            P.firm = set(); P.trial = {f.start: dict(both) for f in P.fns}; P.trial[a] = dict(near); P.modules(''); self.assertEqual(P.at[a].module.sw['G'], False)     # as the score of the trial says
            got, asked = run({fast: 0, small: 6}); self.assertEqual(got, fast); self.assertEqual({x for x, _ in asked}, {(a, fast), (a, small)}); self.assertEqual({n for _, n in asked}, {S.opt['budget']})
            self.assertEqual(run({fast: 6, small: 0})[0], small); self.assertEqual(run({fast: 4, small: 6})[0], small)     # exact under neither: as the trial says
            self.assertEqual(run({fast: 0, small: 6}, b={**both, fast: 9}), (small, []))
        finally:
            P.trial, P.firm = was[:2]
            for f in P.fns: f.sw.clear(); f.sw.update(was[2][f.start])
            P.modules(S.cfg.c_opts)

    def test_settle(self):
        """a file takes other switches that fit as well only when more of its functions are exact under them"""
        from unittest import mock
        S = self.S; m = max(S.P.mods, key=lambda m: len(m.fns)); a, b, *rest = [f.start for f in m.fns]; was = dict(m.sw), m.ties
        one, two = (True, True, True), (False, False, True); R = lambda x: dict(verdict='EXACT' if x else 'NEAR')
        def pool(good): return lambda jobs: {j[0]: R(j[0] in good) for j in jobs}
        try:
            for ties in S.P.mods: ties.ties = []
            m.ties = [one, two]; res = {f.start: R(False) for f in m.fns}; res[a] = R(True)
            with mock.patch.object(S, 'pool', pool({(b, one)})), mock.patch.object(S.P, 'write'): S.settle(res)
            self.assertEqual(m.sw, was[0])                      # one gained and one lost
            with mock.patch.object(S, 'pool', pool({(b, two), (a, two)})), mock.patch.object(S.P, 'write'): S.settle(res)
            self.assertEqual(tuple(m.sw[x] for x in 'GOZ'), two); self.assertEqual(res[b]['verdict'], 'EXACT')
            m.sw = dict(was[0]); S.settled(); self.assertEqual(tuple(m.sw[x] for x in 'GOZ'), two)
        finally: m.sw, m.ties = was; os.remove(os.path.join(S.out, 'settled.json'))

    def test_parameter_not_used(self):
        """a function with a frame only for a parameter gets one in its C, where the file has -k-"""
        import exe2c
        from unittest import mock
        S = self.S; m = next(m for m in S.P.mods if m.sw.get('k')); f = m.fns[0]; pub = f.name.lstrip('_'); body = '\n{\n    g();\n}\n'
        with mock.patch.object(S.P, 'unused', {f.start}), mock.patch.object(S, 'pool', lambda jobs, run: {j[0]: dict(verdict='EXACT', text=f'extern int g(void);\nint {pub}(void){body}') for j in jobs if '-k-' not in j[3]} if run is exe2c._run else 1 / 0):
            res = {x.start: dict(verdict='NEAR', text='') for q in S.P.mods for x in q.fns}; S.unused(res)
        self.assertEqual(res[f.start]['text'], f'extern int g(void);\nint {pub}(int unused){body}'); self.assertEqual(sum(r['verdict'] == 'EXACT' for r in res.values()), 1)

    def test_strings_given(self):
        """a decompiler whose Object takes strings= gets the module's list; one that does not is called as ever"""
        t = os.path.join(self.d, 'stub2', 'tools'); os.makedirs(t)
        open(os.path.join(t, 'objview.py'), 'w').write('class Object:\n    def __init__(s, data, opts, strings=None): s.strings = strings\n')
        open(os.path.join(t, 'decompile.py'), 'w').write(STUB.split('class Object')[0] + 'class Result' + STUB.split('class Result')[1].split('def decompile')[0] + 'def decompile(ob, name, opts, budget): return Result("EXACT", json.dumps(ob.strings))\n')
        S = self.S; jobs = [(m.name, os.path.join(S.out, 'objects', m.name + '.OBJ'), m.fns[0].name, [], 1) for m in S.P.mods]; old = S.decompiler
        try: S.decompiler = os.path.dirname(t); got = S.pool(jobs)
        finally: S.decompiler = old
        want = {m.name: S.P.sure_strings(m) for m in S.P.mods}; self.assertTrue(any(want.values())); self.assertEqual({k: json.loads(r['text']) for k, r in got.items()}, want)
        self.assertEqual({r['verdict'] for r in S.pool(jobs).values()} - {'EXACT', 'INCOMPLETE'}, set())

    def test_name_without_address(self):
        """verify.py takes an unknown name as a new one; the judge does not"""
        e = dict(self.by[self.fn('_none')]); t = open(os.path.join(self.S.out, 'src', e['stem'] + '.C'), encoding='latin1').read()
        p = self.S.source(e, re.sub(r'\bg_[0-9A-F]{4}\b', 'g_FFF0', t.split('*/\n', 3)[3]), 'other'); ok, why = self.S.judge([p])[p]
        self.assertFalse(ok); self.assertIn('without an address', why)

    def test_object_not_written(self):
        """an object that is not there is an error, never an answer about the function"""
        with self.assertRaises(FileNotFoundError): self.S.pool([('x', os.path.join(self.S.out, 'objects', 'NONE.OBJ'), '_f', [], 1)])

    def test_nothing_built(self):
        """an object of an earlier build is not judged for a source that does not compile"""
        e = dict(self.by[self.fn('_none')]); p = self.S.source(e, 'void broken(void) { this is no C }\n', 'other')
        q = self.S.source(self.by[self.fn('_title')], open(os.path.join(self.S.out, 'src', self.by[self.fn('_title')]['stem'] + '.C'), encoding='latin1').read(), 'other')
        r = self.S.judge([p, q]); self.assertFalse(r[p][0]); self.assertTrue(r[q][0], r[q][1])

    def test_control_leaves_results(self):
        """the control builds its spoiled sources elsewhere: what the judge left is the same after it"""
        import hashlib
        def all_of(*d):
            return {p: hashlib.sha1(open(p, 'rb').read()).hexdigest() for x in d for r, _, fs in os.walk(os.path.join(self.S.out, x)) for p in (os.path.join(r, f) for f in fs)}
        for f in self.S.fns:                             # the other tests judge sources of their own
            if f['match']: self.assertTrue(self.S.judge([os.path.join(self.S.out, 'src', f['stem'] + '.C')]))
        old = all_of('src', 'targets', 'obj', 'objects'); names = open(os.path.join(self.S.out, 'symbols.tsv')).read(); self.S.step_control()
        self.assertGreater(len(all_of('control/obj')), 0); self.assertEqual(all_of('src', 'targets', 'obj', 'objects'), old); self.assertEqual(open(os.path.join(self.S.out, 'symbols.tsv')).read(), names)

    def test_declarations(self):
        """the bodies the decompiler stands in for the file's other functions become declarations"""
        p = self.S.source(dict(self.by[self.fn('_none')], stem='FXXXX'), 'int other(int a) { return 0; }\nvoid ' + self.fn('_none')[1:] + '(void)\n{\n    other(1);\n}\n', 'other')
        t = open(p).read(); self.assertIn('int other(int a);', t); self.assertIn('    other(1);', t)


if __name__ == '__main__':
    unittest.main()

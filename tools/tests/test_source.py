"""The directory of sources that is the user's (tools/srcdir.py) and what builds it (tools/srcbuild.py): small programs built by Turbo C++ 1.01, TASM and TLINK
are read from their EXE alone, and written as such a directory. It has to give the EXE again, byte for byte, with nothing of the analysis there; with a change, the
changed program, which is run; and an error has to come with its file and line, with no EXE. As test_objasm.py, it needs the toolchain.

    .venv/bin/python -m unittest tools.tests.test_source
"""
import concurrent.futures as cf, json, os, pty, re, resource, select, shutil, subprocess, sys, tempfile, time, types, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
from test_exeobj import missing
import test_link, test_objasm

EMU = os.path.join(TOOLS, 'emu2', 'emu2')
PRE = '/* FILE T FUNCTIONS 3 of 4 functions */\n/* DATA _DATA 20 SAME */\n#include <stdio.h>\n'
# a file whose second function is not right in C, and one that calls all of it and says what comes back
MAIN = 'extern int first(int), second(int), third(int), kept; int seen[2] = { 1, 9 }; int main(void) { printf("%d %d %d %d\\n", first(seen[0]), second(2), third(4), kept); puts("the end"); return 0; }\n'


def stage(P, d, model, src={}):
    """what srcdir.py asks of exe2c.Stage"""
    import tcc101
    s = types.SimpleNamespace(P=P, out=P.out, cfg=P.r.cfg, r=P.r); fns = [dict(name=f.name, stem=f'F{f.start:04X}', start=f.start, end=f.end, score=None, verdict='NEAR') for f in P.fns]
    s.opts = lambda sw: ['-m' + model, '-G', '-O'] + (['-Yo'] if sw.get('Yo') else []); s.base_opts = lambda: ['-m' + model]; s.load = lambda: fns; s.renamed = lambda: {}
    s.compiler = lambda: lambda name, sw, t: tcc101.Compiler().compile(['-c', '-w-', *s.opts(sw), name + '.C'], files={name + '.C': t.encode('latin1')}, root=test_link.TC).outputs.get(name + '.OBJ')
    os.makedirs(os.path.join(P.out, 'src'), exist_ok=True)
    for n, t in src.items(): open(os.path.join(P.out, 'src', n), 'w').write(t)
    return s


def directory(d, P, s, files, cfg):
    """the directory of the program that objasm.program has left in P.source"""
    import relink, srcdir
    a = os.path.join(d, 'asm'); own = os.path.join(P.out, 'asm'); shutil.rmtree(own, True); shutil.copytree(a, own); os.makedirs(os.path.join(P.out, 'files'), exist_ok=True); bad = srcdir.own(s, P, own)
    if bad: raise AssertionError(bad)
    c, rows, _, errs = relink.link(P, files, os.path.join(P.out, 'link', 'all'))
    if c is None: raise AssertionError(errs)
    os.environ['EXHUME_TASM'] = os.path.dirname(test_link.TASM); new, _ = srcdir.write(s, c, rows, P, files, os.path.join(d, 'source'), {}); shutil.rmtree(P.out); return new


def build(new, *a):
    r = subprocess.run(['sh', os.path.join(new, 'build.sh'), *a], capture_output=True, text=True); return r.returncode, r.stdout + r.stderr


def ran(new, *a):
    e = next(f for f in os.listdir(os.path.join(new, 'build')) if f.upper().endswith('.EXE')); r = subprocess.run([EMU, os.path.join(new, 'build', e), *a], capture_output=True, text=True, timeout=600, cwd=os.path.join(new, 'build')); return r.stdout.replace('\r', '')


def edit(p, *pairs):
    with open(p, encoding='latin1', newline='') as f: t = f.read()
    for a, b in pairs:
        n = re.sub(a, b, t, count=1, flags=re.M)
        if n == t: raise AssertionError(f'{p} has no {a}')
        t = n
    with open(p, 'w', encoding='latin1', newline='') as f: f.write(t)


def split(d, model):
    """(directory, functions by their names in the C, the file of them, the main one) of a program with a file of which three functions of four come from C"""
    N = test_objasm.NAMES; p = dict(files={'MAIN': ('-G -O', '#include <stdio.h>\n' + MAIN), 'MORE': ('-G -O', (test_objasm.SPLIT % test_objasm.SECOND).format(*[N[k] for k in '012'], **N))})
    P, res, _, cfg, files = test_objasm.written(d, model, p, C=lambda P: test_objasm.split(P, model)); m = next(m for m in P.mods if len(m.fns) == 4); own, first, second, third = (f.name[1:] for f in sorted(m.fns, key=lambda f: f.start))
    keep = {}
    def text(t): keep['t'] = t; return t
    test_objasm.split(P, model, text); t = keep['t']; os.makedirs(os.path.join(P.out, 'files'), exist_ok=True); L = t.split('\n'); k = next(k for k, l in enumerate(L) if 'static int' in l and '{' in l); at = next(k for k, l in enumerate(L) if l.startswith(f'int {third}(') and '{' in l)
    mark = lambda n: f'/* FUNCTION _{n} 9 EXACT */'; body = ['void puts();'] * 0 + L[:k] + [f'int {second}(int);', mark(own), L[k], mark(first), L[k + 1], mark(second), '#if 0', '#endif', mark(third), *L[at:]]
    open(os.path.join(P.out, 'files', m.name + '.C'), 'w').write(PRE + '\n'.join(body)); v = sorted({int(a[3:], 16): n for n, a in P.given.items() if a[:3] == 'DS:' and m.data[0] <= int(a[3:], 16) < m.data[1]}.items())
    # and the C of the second alone, which is not the same: the string is another
    far = P.far_code; near = f'extern int {v[0][1][1:]}, {v[1][1][1:]}[];\n' + f'int {second}(int n)\n{{\n    puts("one more string"); return {v[0][1][1:]} += n * 1234 + *{v[1][1][1:]};\n}}\n'
    F = next(f for f in m.fns if f.name == '_' + second); s = stage(P, d, model, {f'F{F.start:04X}.C': '/* target: x */\n' + near}); return directory(d, P, s, files, cfg), dict(own=own, first=first, second=second, third=third, kept=v[0][1][1:], three=v[1][1][1:]), m.name, next(x.name for x in P.mods if x is not m), F'{F.start:04X}'


def one(job):
    """a program of test_link.py, all of it in assembler: does its directory give it again; and with room before the first datum of each part and before each
    function of the first, so that every address is another, does it say the same when it runs"""
    name, model = job; d = tempfile.mkdtemp(prefix='source')
    try:
        P, res, _, cfg, files = test_objasm.written(d, model, test_link.PROGRAMS[name][1]); new = directory(d, P, stage(P, d, model), files, cfg); rc, t = build(new); same = rc, 'byte for byte' in t; was = said(new); n = 0
        if rc: return job, (same, None, None), t
        for f in sorted(os.listdir(new)):
            if not f.endswith('.ASM'): continue
            with open(os.path.join(new, f), encoding='latin1', newline='') as h: a = h.read()
            b = re.sub(r"(?m)^(_DATA    segment word public 'DATA'\r\n)(?!_DATA    ends)", r"\1        db      33 dup (1)\r\n", a); b = re.sub(r'(?m)^(_\w+ proc (?:near|far)\r\n)', r'\1        db      37 dup (90h)\r\n', b); n += a != b
            with open(os.path.join(new, f), 'w', encoding='latin1', newline='') as h: h.write(b)
        rc, t = build(new); now = rc or said(new)
        if name == 'text_in_large' and not rc: was, now = was[1], now[1]       # (it exits with the segment of a function of its own)
        return job, (same, n > 0, now == was), t + repr(was)
    except unittest.SkipTest as x: return job, 'skip', str(x)
    except (Exception, SystemExit) as x: return job, None, repr(x)
    finally: shutil.rmtree(d, True)


def said(new, emu=EMU):
    """what the program prints, and its exit code. It has a terminal of its own, where a key is pressed again and again: one that asks for the keyboard goes on. How long it takes says nothing,
    since that is the machine's: one that never ends is stopped by the time of processor that it has had, and its exit code says so"""
    e = next(f for f in os.listdir(os.path.join(new, 'build')) if f.upper().endswith('.EXE')); keys, tty = pty.openpty(); name = os.ttyname(tty)
    def own(): os.close(os.open(name, os.O_RDWR)); resource.setrlimit(resource.RLIMIT_CPU, (60, 60))              # (the first terminal that a new session opens is its own)
    with tempfile.TemporaryFile() as out:
        try:
            r = subprocess.Popen([emu, os.path.join(new, 'build', e)], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, cwd=os.path.join(new, 'build'), start_new_session=True, preexec_fn=own)
            while r.poll() is None:
                if select.select([], [keys], [], 0)[1]: os.write(keys, b' ')
                time.sleep(.02)
        finally: os.close(keys); os.close(tty)
        out.seek(0); return r.returncode, out.read()


@unittest.skipIf(missing(), missing())
class Source(unittest.TestCase):
    def temp(self): d = tempfile.mkdtemp(prefix='source'); self.addCleanup(shutil.rmtree, d, True); return d

    def both(self, model):
        plain = lambda t: [l.replace('quite another, and longer than it was', 'another').replace('one more string', 'one string') for l in t.split('\n') if 'new' not in l]; d = self.temp(); new, n, more, main, at = split(d, model); rc, t = build(new); self.assertEqual((rc, 'is the original P.EXE, byte for byte' in t), (0, True), t); was = ran(new); self.assertIn('the end', was); c = open(os.path.join(new, more + '.C')).read(); a = os.path.join(new, more + '.ASM')
        # the C has the functions and declares the variables; the strings are only there
        self.assertRegex(c, rf'extern int (near )?{n["kept"]};'); self.assertNotIn('= 4', c); self.assertNotIn('static', c); self.assertIn('another', c); self.assertNotIn('another', open(a, encoding='latin1').read())
        # a function that grows, a string that grows, a new function, a new variable of each kind, and one more string
        edit(os.path.join(new, more + '.C'), (r'\bputs\("another"\)', 'puts("quite another, and longer than it was")'), (rf'^(/\*.*\*/\n)?(int {n["first"]}\(int n\)\s*\{{)', r'int calls; int step = 3; char *who = "new";' + '\n' + r'int added(int k) { calls += k; return calls * step; }' + '\n' + r'\2 printf("%s %d %d\\n", who, added(2), added(5)); '))
        rc, t = build(new); self.assertEqual(rc, 0, t); self.assertIn('not the original', t); self.assertIn(more + '.C', t); got = ran(new); self.assertIn('new 21 15\n', got); self.assertIn('quite another, and longer than it was\n', got); self.assertEqual(plain(got), plain(was))
        # the other function from its C, in place of the assembler's; then an array in the assembler that grows, and code there
        edit(os.path.join(new, 'parts.toml'), (rf'^c = \["{more}.C"\]', f'c = ["{more}.C", "other/F{at}.C"]')); rc, t = build(new); self.assertEqual(rc, 0, t); got = ran(new); self.assertIn('one more string\n', got); self.assertEqual(plain(got), plain(was))
        edit(a, (rf'^_{n["three"]} label byte', 'gap     db 33 dup (1)\n_' + n['three'] + ' label byte')); rc, t = build(new); self.assertEqual(rc, 0, t); got = ran(new); self.assertIn('one more string\n', got); self.assertEqual(plain(got), plain(was))

    def test_small(self): self.both('s')
    def test_medium(self): self.both('m')
    def test_compact(self): self.both('c')
    def test_large(self): self.both('l')
    def test_huge(self): self.both('h')

    def test_programs(self):
        """the programs of test_link.py, which have what a linker lays besides the files"""
        with cf.ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as ex: got = list(ex.map(one, [(n, m) for n, (models, _) in test_link.PROGRAMS.items() for m in models if n != 'debugger']))
        for job, c, why in got:
            with self.subTest(job):
                if c == 'skip': self.skipTest(why)
                self.assertEqual(c, ((0, True), True, True), why)

    def test_slow_machine(self):
        """a program that takes long does not hang"""
        d = self.temp(); test_link.make(d, 's', test_link.PROGRAMS['few_bytes'][1]); os.makedirs(os.path.join(d, 'build')); shutil.copy(os.path.join(d, 'P.EXE'), os.path.join(d, 'build')); slow = os.path.join(d, 'slow')
        with open(slow, 'w') as f: f.write(f'#!/bin/sh\nsleep 9\nexec {EMU} "$@"\n')
        os.chmod(slow, 0o755); was = globals()['EMU']; self.addCleanup(globals().__setitem__, 'EMU', was); globals()['EMU'] = slow; self.assertEqual(said(d, *([slow] if said.__defaults__ else [])), (5, b''))


# every form of a definition that the decompiler writes (whole.py, cgen.py), and some that only a person does: what stands before the first function, and what between
TOP = '''struct s1 { int a; struct s1 *next; char pad_4[2]; };
struct s2 { char *name; int n[2]; struct s1 in; };
union u1 { int i; char c[2]; };
enum e1 { ONE, TWO };
typedef int (*handler)(int);
extern int first(int); extern int far other(int); extern int outside, far away; extern char far_off[];
extern int ahead_of;
static int hidden(int);
struct s1 one = { 1, 0, { 0 } };
struct s1 *a = (struct s1 *)&one;
unsigned char c[2] = {0};
char *text = "a } and a ; and a \\" { in it", brace = '{', quote = '\\'', semi = ';';
struct s2 two = { "x;y}", { 3, 4 }, { 5, (struct s1 *)&one, { 0 } } };      /* a note; with { signs */
static struct s2 list[2] = { { "1", { 1 } }, { "2" } };
int (*call)(int) = first, (*table[2])(int) = { first, (int (*)(int))other };
int near_one = sizeof(struct s1), *p = (int *)c, grid[2][3] = { { 1, 2, 3 }, { 4, 5, 6 } }, last;
char far *far sky = (char far *)0x00400017L; int huge *big; static long count = -2L;
handler h1 = (handler)first, hs[2];
union u1 both; enum e1 which = TWO;
double pi = 3.25, *at_pi = &pi;
int (*(*deep)(int))[3];
int (*pick(int n))(int);
int ahead_of = 7;      /* type unknown */
'''
BETWEEN = '''struct s1 *b = (struct s1 *)c;
unsigned char d[2] = {0};
static struct s1 *more[2] = { (struct s1 *)c };
'''
FUNCTIONS = {'first': 'int first(int n)\n{\n    static_call();\n    return hidden(n) + d[1] + c[0] + (b != a) + (int)more[0];\n}\n', 'old': 'long old(x, f)\n    int x;\n    int (*f)(int);\n{\n    struct { int k; } s;\n    s.k = x; { return f(s.k); }\n}\n',
             'hidden': 'static int hidden(int n)\n{\n    return n + list[0].n[1] + (int)count;\n}\n', 'pick': 'int (*pick(int n))(int)\n{\n    puts("}{;"); /* } */\n    return n ? first : table[1];\n}\n', 'other': 'int far other(int n)\n{\n    return near_one + *p + grid[1][2] + hs[0](n) + big[2] + (*sky) + brace + last;\n}\n'}
VARS = 'one a c text brace quote semi two list call table near_one p grid last sky big count h1 hs both which pi at_pi deep ahead_of b d more'.split()


def whole(order=FUNCTIONS):
    return '/* FILE T PARTIAL 5 of 5 functions */\n/* DATA _DATA 9 SAME */\nint static_call(void); int puts(char *);\nextern struct s1 *b; extern unsigned char d[]; static struct s1 *more[2]; long old(int, int (*)(int));\n'.replace('extern struct s1 *b;', 'struct s1; extern struct s1 *b;') + TOP + ''.join((BETWEEN if k == 1 else '') + f'/* FUNCTION _{n} 9 EXACT */\n{FUNCTIONS[n]}\n' for k, n in enumerate(order))


class Reading(unittest.TestCase):
    """the C of a file with functions from both: each definition is a declaration there, whatever it looks like"""
    def test_two_definitions(self):
        """the second was taken for the body of the first, and defined in the C and in the assembler"""
        import srcdir
        for far in False, True:
            t = 'struct s;\nstruct s *a = (struct s *)0;\nunsigned char c[2] = {0};\n/* FUNCTION _f 9 EXACT */\nint f(void)\n{\n    return c[0];\n}\n'; got = srcdir.reduced(types.SimpleNamespace(huge=False, far_code=far), types.SimpleNamespace(name='M'), t, ['_f'], {}); self.assertRegex(got, r'(?m)^extern struct s \*a;'); self.assertRegex(got, r'(?m)^extern unsigned char c\[2\];'); self.assertNotIn('{0}', got)

    def test_pascal(self):
        """a pascal function's symbol has no underscore in front, and is in capitals"""
        import srcdir
        t = 'int k = 3;\n/* FUNCTION SUB_12 9 EXACT */\nstatic int pascal sub_12(int n)\n{\n    return n;\n}\n/* FUNCTION SUB_34 9 EXACT */\nint pascal SUB_34(int n)\n{\n    return k;\n}\n'; got = srcdir.reduced(types.SimpleNamespace(huge=False, far_code=True), types.SimpleNamespace(name='M'), t, ['SUB_12'], {})
        self.assertRegex(got, r'(?m)^int pascal sub_12\(int n\)\n\{'); self.assertRegex(got, r'(?m)^int pascal SUB_34\(int n\) \{ \}      /\*')

    def test_all_of_it_is_there(self):
        import ctext
        t = whole(); L = ctext.items(t); self.assertEqual(''.join(i.text for i in L), t); f, v = ctext.defined(L); self.assertEqual(f, list(FUNCTIONS)); self.assertEqual([x for x in v if x != 'more'], [x for x in VARS if x != 'more'])
        for bad in 'int x( {', 'int a = 3 } ;', '#if 0\nint a;\n', 'int f(void) { return 1;', 'int = 3;':
            with self.subTest(bad): self.assertRaises(ctext.Unread, ctext.items, bad)

    @unittest.skipIf(missing(), missing())
    def test_against_the_compiler(self):
        """the compiler says what each of them defines: with one function taken, and with several, the object has these and the empty ones that stand for the others"""
        import fixups, srcdir, tcc101
        for model in 'smclh':
            comp = lambda t: tcc101.Compiler().compile(['-c', '-w-', '-m' + model, 'T.C'], files={'T.C': t.encode()}, root=test_link.TC); r = comp(whole()); b = r.outputs.get('T.OBJ'); self.assertTrue(b, r.console); have = set(fixups.fixups(b)['pubs']); self.assertEqual(have, {'_' + x for x in [*VARS, *FUNCTIONS] if x not in ('list', 'count', 'more', 'hidden')})
            for take in [[n] for n in FUNCTIONS] + [['first', 'pick'], list(FUNCTIONS)]:
                with self.subTest((model, take)):
                    P = types.SimpleNamespace(huge=model == 'h', far_code=model in 'mlh'); take = ['_' + n for n in take]; t = srcdir.reduced(P, types.SimpleNamespace(name='T'), whole(), take, {}); r = comp(t); b = r.outputs.get('T.OBJ'); self.assertTrue(b, r.console + t); self.assertEqual(srcdir.strange(b, t, take), ''); self.assertEqual({n for n in fixups.fixups(b)['pubs']}, {'_' + n for n in FUNCTIONS} if P.far_code else set(take))

    @unittest.skipIf(missing(), missing())
    def test_strange(self):
        """what a wrong reading would let through is seen in the object"""
        import srcdir, tcc101
        b = tcc101.Compiler().compile(['-c', '-w-', '-ms', 'T.C'], files={'T.C': b'int c = 3; int f(void) { return c; }'}, root=test_link.TC).outputs['T.OBJ']; self.assertIn('defines c', srcdir.strange(b, '', ['_f'])); self.assertIn('does not give g', srcdir.strange(b, '', ['_f', '_c', '_g']))
        b = tcc101.Compiler().compile(['-c', '-w-', '-ms', 'T.C'], files={'T.C': b'static int c; int f(void) { return c; }'}, root=test_link.TC).outputs['T.OBJ']; self.assertIn('2 bytes of variables', srcdir.strange(b, '', ['_f']))


VISIT = {'A': '''#include <stdio.h>
int count = 7, other = 3; int table[4] = { 3, 5, 7, 11 }; extern int sum(int *, int); extern void say(char *, int); extern long total;
int twice(int n) { other = n; return n * 2 + count; }
int main(int argc, char **argv) { int k; for (k = 0; k < argc; k++) say("argument", twice(k)); total = sum(table, 4); say("sum", (int)total); return 0; }
''', 'B': '''#include <stdio.h>
long total; int calls = 1;
int sum(int *p, int n) { int k, t = 0; for (k = 0; k < n; k++) t += p[k]; calls++; return t; }
void say(char *s, int n) { if (n > 100) printf("%s: many\\n", s); else printf("%s: %d (%d)\\n", s, n, calls); calls++; }
'''}


@unittest.skipIf(missing(), missing())
class Visit(unittest.TestCase):
    """the whole way of somebody with a program: exe2c.py from its first step, and then what they may do with what it writes"""
    @classmethod
    def setUpClass(cls):
        cls.first = tempfile.mkdtemp(prefix='visit'); test_link.make(cls.first, 's', dict(files={n: ('-O -G', t) for n, t in VISIT.items()}))
        with open(os.path.join(cls.first, 'exhume.toml'), 'w') as f: f.write(f'[project]\nname = "visit"\n[binary]\nexe = "P.EXE"\n[toolchain]\nprofile = "borland-tc101"\nhome = "{test_link.TC}"\n')
        cls.done = cls.exe2c(cls.first)
    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.first, True)

    @staticmethod
    def exe2c(d, *a, before=''):
        # `before`: something done to the stage first, to put a fault there
        env = {**os.environ, 'TCC101_WORKERS': '2', 'EXHUME_TASM': os.path.dirname(test_link.TASM)}; cmd = [sys.executable, '-c', f'import sys; sys.path.insert(0, {TOOLS!r}); import exe2c, relink\n{before}\nexe2c.main(sys.argv[1:])'] if before else [sys.executable, os.path.join(TOOLS, 'exe2c.py')]
        r = subprocess.run([*cmd, *a], cwd=d, capture_output=True, text=True, env=env); return r.returncode, r.stdout + r.stderr

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='visit'); self.addCleanup(shutil.rmtree, self.d, True); shutil.copytree(self.first, self.d, dirs_exist_ok=True); self.out = os.path.join(self.d, 'build', 'exe2c')
    def read(self, *p):
        with open(os.path.join(self.d, *p), encoding='latin1') as f: return f.read()

    def test_first_run(self):
        rc, t = self.done; self.assertEqual(rc, 0, t); self.assertIn('link: EQUAL', t); self.assertIn('source/build.sh', t); self.assertNotIn('NOT SEEN', t); r = self.read('build', 'exe2c', 'report.md'); self.assertIn('| a changed constant of the C |', r); self.assertFalse(os.path.exists(os.path.join(self.out, 'mended.json')))
        rc, t = build(os.path.join(self.d, 'source')); self.assertEqual(rc, 0, t); self.assertIn('is the original P.EXE, byte for byte', t)

    def test_library_beside_the_decompiler(self):
        """borland-reborn has both, and nobody has to name the second"""
        if not os.path.exists(os.path.join(os.environ.get('EXHUME_DECOMPILER', ''), '..', 'port', 'build', 'libtcc101.so')): self.skipTest('the library is not where borland-reborn builds it')
        was = os.environ.pop('TCC101_LIB', None); self.addCleanup(lambda: was and os.environ.__setitem__('TCC101_LIB', was)); rc, t = self.exe2c(self.d, 'report'); self.assertEqual(rc, 0, t)

    def test_edit_of_the_output(self):
        """`link` takes the objects that `files` compiled: an edit there was linked without a word as it had been, and EQUAL"""
        f = next(n for n in os.listdir(os.path.join(self.out, 'files')) if n.endswith('.C') and 'main(' in self.read('build', 'exe2c', 'files', n)); p = os.path.join(self.out, 'files', f); edit(p, (r'\+ g_', '- g_')); mine = open(p).read()
        rc, t = self.exe2c(self.d, 'link'); self.assertNotEqual(rc, 0, t); self.assertIn('files/' + f, t); self.assertNotIn('EQUAL', t); self.assertEqual(open(p).read(), mine)
        rc, t = self.exe2c(self.d, '--discard', 'files', 'link'); self.assertEqual(rc, 0, t); self.assertIn('link: EQUAL', t); self.assertNotEqual(open(p).read(), mine)

    def test_edit_of_the_sources(self):
        """the directory for changes is the user's: a new run leaves it, and says so"""
        src = os.path.join(self.d, 'source'); f = next(n for n in os.listdir(src) if n.endswith('.C') and 'main(' in self.read('source', n)); p = os.path.join(src, f); edit(p, (r'"sum"', '"the sum of all"')); mine = open(p).read()
        rc, t = self.exe2c(self.d, 'link', 'source'); self.assertNotEqual(rc, 0, t); self.assertIn(f, t); self.assertEqual(open(p).read(), mine)
        rc, t = self.exe2c(self.d, '--source', 'another', 'source'); self.assertEqual(rc, 0, t); self.assertEqual(open(p).read(), mine); self.assertIn('"sum"', self.read('another', f))
        rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('not the original', t); self.assertIn('the sum of all: 26', ran(src))

    def test_errors(self):
        """the compiler's, and the linker's: with the file, and the line if there is one; and no EXE that could be taken for the new one"""
        src = os.path.join(self.d, 'source'); f = next(n for n in os.listdir(src) if n.endswith('.C') and 'main(' in self.read('source', n)); p = os.path.join(src, f); was = open(p).read(); build(src); k = was[:was.index('return 0;')].count('\n') + 1
        for bad, said in ('return 0', rf'{f}:{k + 1}: error: '), ('nowhere(); return 0;', rf'_?nowhere.*{f}|{f}.*_?nowhere'):
            with open(p, 'w') as h: h.write(was.replace('return 0;', bad))
            rc, t = build(src); self.assertNotEqual(rc, 0, t); self.assertRegex(t, said); self.assertEqual([x for x in os.listdir(os.path.join(src, 'build')) if x.upper().endswith('.EXE')], [])
        with open(p, 'w') as h: h.write(was + '\nchar big[65000u];\n')
        rc, t = build(src); self.assertNotEqual(rc, 0, t); self.assertEqual(t.count('Group DGROUP exceeds 64K'), 1); self.assertIn('One segment can have 64 KB', t)
        with open(p, 'w') as h: h.write(was)
        rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t)

    def exes(self, src): return [os.path.join(w, f) for w, _, L in os.walk(os.path.join(src, 'build')) for f in L if f.upper().endswith('.EXE')]

    def test_no_old_program(self):
        """whatever stops the build, the program of the one before is not there to be taken for a new one"""
        src = os.path.join(self.d, 'source'); toml = os.path.join(src, 'parts.toml'); facts = os.path.join(src, 'original', 'facts.json'); f = next(n for n in os.listdir(src) if n.endswith('.C')); env = {}
        def over(p, new):
            def do():
                with open(p, 'w', encoding='latin1') as h: h.write(new)
            return do
        T, J, C = (self.read(*x) for x in (('source', 'parts.toml'), ('source', 'original', 'facts.json'), ('source', f))); away = lambda p: lambda: os.rename(p, p + '.x'); first = T.replace('exe = "P.EXE"', 'exe = "ONE.EXE"')
        for what, spoil, more, a in (('a line that is not TOML', over(toml, T + '\n[[part\n'), {}, ()), ('letters of another code', over(toml, T + '\n# \xe9\n'), {}, ()), ('no parts.toml', away(toml), {}, ()), ('a key that nobody knows', over(toml, T + '\nzz = 1\n'), {}, ()),
                                           ('a wrong kind of value', over(toml, T.replace('c = "', 'c = 3 # "', 1)), {}, ()), ('no name for an EXE', over(toml, T.replace('"P.EXE"', '"../P.EXE"')), {}, ()), ('a source that is gone', away(os.path.join(src, f)), {}, ()), ('facts that can not be read', over(facts, J[:99]), {}, ()),
                                           ('another name, and an error', over(toml, T.replace('"P.EXE"', '"TWO.EXE"') + '\nzz = 1\n'), {}, ()), ('Exhume is not there', lambda: None, {'EXHUME': '/nowhere'}, ()), ('no compiler', over(os.path.join(src, f), C + '\n'), {'EXHUME_TC': '/nowhere'}, ()), ('an option that there is not', lambda: None, {}, ('--agian',))):
            with self.subTest(what):
                for start in T, first:
                    shutil.rmtree(src); shutil.copytree(os.path.join(self.first, 'source'), src); over(toml, start)(); rc, t = build(src); self.assertEqual(rc, 0, t); self.assertTrue(self.exes(src)); spoil(); r = subprocess.run(['sh', os.path.join(src, 'build.sh'), *a], capture_output=True, text=True, env={**os.environ, **more}); self.assertNotEqual(r.returncode, 0, r.stdout); self.assertEqual(self.exes(src), []); self.assertIn('FAILED: there is no EXE', r.stdout); self.assertNotIn('Traceback', r.stdout + r.stderr)

    # a fault in what the step writes: `spoil(new, name, is it the first time)`, for the file with `main`
    SPOIL = """import srcdir, os
was = srcdir.write; n = [0]
def write(s, c, rows, P, files, d, yo, *a, **k):
    got = was(s, c, rows, P, files, d, yo, *a, **k); n[0] += 1; new = got[0] if isinstance(got, tuple) else got; m = P.mods[%d].name; c, a = (os.path.join(new, m + x) for x in ('.C', '.ASM'))
    %s
    return got
srcdir.write = write
"""
    def faulty(self, k, fault):
        """the step `source` with a fault put into what it writes for the file k: (exit code, what it says, the file's name)"""
        shutil.rmtree(os.path.join(self.d, 'source')); names = sorted(n[:-2] for n in os.listdir(os.path.join(self.out, 'files')) if n.endswith('.C')); return (*self.exe2c(self.d, 'source', before=self.SPOIL % (k, fault)), names[k])

    def test_one_file_does_not_build(self):
        """it is given in assembler, with its C to read, and the others as they were"""
        for fault, why in ('os.path.exists(c) and open(c, "a").write("int x( {\\n")', 'error'), ('os.path.exists(c) and open(c, "a").write("int nobody(void); int (*g_x)(void) = nobody;\\n")', 'its object is not the one'), ('os.path.exists(c) and (t := open(c).read()) and open(c, "w").write(t.replace(", 4)", ", 3)"))', 'its object is not the one'):
            with self.subTest(why):
                rc, t, m = self.faulty(0, fault); src = os.path.join(self.d, 'source'); self.assertEqual(rc, 0, t); self.assertRegex(t, rf'(?m)^source: {m} is in assembler alone, with its C to read in other/: .*{why}'); self.assertFalse(os.path.exists(os.path.join(src, m + '.C'))); self.assertTrue(os.path.exists(os.path.join(src, m + '.ASM')))
                self.assertRegex(self.read('source', 'README.txt'), rf'{m} +asm .*Not with its C'); self.assertTrue([f for f in os.listdir(os.path.join(src, 'other')) if m + ':' in self.read('source', 'other', f).split('\n')[0]]); self.assertTrue([f for f in os.listdir(src) if f.endswith('.C')]); self.assertFalse(os.path.exists(os.path.join(self.out, 'apart')))
                rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t); shutil.rmtree(src); shutil.copytree(os.path.join(self.first, 'source'), src)

    def test_nor_its_assembler(self):
        """then its object is given, and the source to read"""
        rc, t, m = self.faulty(0, 'os.path.exists(c) and open(c, "a").write("int x( {\\n"); os.path.exists(a) and open(a, "r+").write("  mov [ax],\\n")'); self.assertEqual(rc, 0, t); self.assertRegex(t, rf'(?m)^source: {m} is given as its object, with its source to read in other/: {m}\.ASM'); self.assertTrue(os.path.exists(os.path.join(self.d, 'source', 'other', m + '.ASM'))); rc, t = build(os.path.join(self.d, 'source')); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t)

    def test_nothing_helps(self):
        """a directory that does not give the program is not given"""
        rc, t, m = self.faulty(0, 'p = os.path.join(new, "parts.toml"); t = open(p).read(); open(p, "w").write(t.replace("CS.LIB", "CX.LIB"))'); self.assertNotEqual(rc, 0, t); self.assertIn('does not build to what the step `link` gives', t); self.assertFalse(os.path.exists(os.path.join(self.d, 'source')))

    def test_one_file_of_both(self):
        """a file with C and assembler, whose C defines a variable of the assembler's: with the check of its object, and, without it, by the build"""
        p = os.path.join(self.out, 'files.json'); L = json.loads(self.read('build', 'exe2c', 'files.json')); e = L[1]; m = e['name']; e.update(exe='differs', wrong={next(iter(sorted(re.findall(r'/\* FUNCTION (\S+)', self.read('build', 'exe2c', 'files', m + '.C'))))): 'said by the test'})
        with open(p, 'w') as h: json.dump(L, h)
        d = os.path.join(self.out, 'files', 'named'); os.makedirs(d, exist_ok=True); shutil.copy(os.path.join(self.out, 'files', m + '.OBJ'), d); src = os.path.join(self.d, 'source')
        shutil.rmtree(src); rc, t = self.exe2c(self.d, 'assembler', 'link', 'source'); self.assertEqual(rc, 0, t); self.assertIn('1 in C and assembler', t); self.assertTrue(os.path.exists(os.path.join(src, m + '.C')) and os.path.exists(os.path.join(src, m + '.ASM')))
        for more in '', 'srcdir.strange = lambda *a: ""\n':
            with self.subTest(more):
                shutil.rmtree(src); rc, t = self.exe2c(self.d, 'assembler', 'link', 'source', before='import srcdir\nwas = srcdir.reduced\nsrcdir.reduced = lambda *a: was(*a).replace("extern long g_", "long g_", 1).replace("extern int g_", "int g_", 1)\n' + more); self.assertEqual(rc, 0, t); self.assertRegex(t, rf'(?m)^source: {m} is in assembler alone, .*g_'); self.assertFalse(os.path.exists(os.path.join(src, m + '.C'))); rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t)

    def test_control_that_does_not_link(self):
        """a change that the linker refuses shows nothing: it is not mended, nothing of it is left for the next link, and it is not `NOT SEEN`"""
        twice = 'was = relink.faults\ndef faults(P, files):\n    n = [e["name"] for e in files]; t = [open(P.out + "/files/" + x + ".C").read() for x in n]; import re; v = re.search(r"^int (g_\\w+) = 1;", t[1], re.M)[1]\n    yield "value", n[0], t[0].replace(re.search(r"^int (g_\\w+) = 3;", t[0], re.M)[1], v)\n    yield from was(P, files) if again else ()\nrelink.faults = faults\n'
        for again in False, True:
            rc, t = self.exe2c(self.d, 'link', before=f'again = {again}\n' + twice); self.assertEqual(rc, 0, t); self.assertNotIn('NOT SEEN', t); self.assertFalse(os.path.exists(os.path.join(self.out, 'mended.json'))); L = [l for l in t.split('\n') if 'control, a changed initial value' in l]; self.assertIn('seen, ' if again else 'not tried: with it the program does not link', L[0])
        rc, t = self.exe2c(self.d, 'link'); self.assertEqual(rc, 0, t); self.assertIn('with 0 of its', t)

    def test_control_not_seen(self):
        """a comparison that sees nothing proves nothing: the command fails"""
        rc, t = self.exe2c(self.d, 'link', 'report', before='relink.changed = lambda *a: 0'); self.assertNotEqual(rc, 0, t); self.assertIn('NOT SEEN', t)

    # a wrong limit: the second file, which is not all C, begins one byte too early, and so the link is one byte longer there than the EXE
    LIMIT = """import exeobj
modules = exeobj.Program.modules
def wrong(P, *a, **k): r = modules(P, *a, **k); P.mods[1].start -= 1; return r
exeobj.Program.modules = wrong
"""
    def of_both(self):
        """the finished run with a file that has C and assembler: its name"""
        p = os.path.join(self.out, 'files.json'); L = json.loads(self.read('build', 'exe2c', 'files.json')); m = L[1]['name']; L[1].update(exe='differs', wrong={min(re.findall(r'/\* FUNCTION (\S+)', self.read('build', 'exe2c', 'files', m + '.C'))): 'said by the test'})
        with open(p, 'w') as h: json.dump(L, h)
        d = os.path.join(self.out, 'files', 'named'); os.makedirs(d, exist_ok=True); shutil.copy(os.path.join(self.out, 'files', m + '.OBJ'), d); shutil.rmtree(os.path.join(self.d, 'source')); return m

    def linker(self, opts):
        with open(os.path.join(self.d, 'exhume.toml'), 'a') as f: f.write(f'[rebuild]\nlink_opts = "{opts}"\n')

    def test_link_not_equal(self):
        """what lies before the changed byte has another length: it is looked for where this link has it. The directory is given, and says what it is not"""
        self.of_both(); rc, t = self.exe2c(self.d, 'assembler', 'link', 'source', 'report', before=self.LIMIT); self.assertEqual(rc, 0, t); self.assertIn('link: NOT equal', t); L = [l for l in t.split('\n') if 'control, ' in l and ' of M' in l]; self.assertTrue(L, t)
        for l in L: self.assertRegex(l, 'seen, 1 byte differs, the one changed$')
        self.assertRegex(t, r'(?m)^source: .* what the step `link` gives, which is NOT the original: \d+ bytes of its image differ'); self.assertIn('NOT equal to', self.read('build', 'exe2c', 'report.md')); self.assertNotIn('**not', self.read('build', 'exe2c', 'report.md')); self.assertIn('is not the original', self.read('source', 'README.txt'))
        rc, t = build(os.path.join(self.d, 'source')); self.assertEqual(rc, 0, t); self.assertIn('never gave the original', t); self.assertNotIn('byte for byte', t)

    def test_control_seen_elsewhere(self):
        """not seen, and seen in another place, are two things, and both make the step fail, in a link that is equal and in one that is not"""
        self.of_both()
        for limit in '', self.LIMIT:
            rc, t = self.exe2c(self.d, 'assembler', before=limit); self.assertEqual(rc, 0, t)
            for fault, yes, no in ('relink.places = lambda *a: []', 'did not see a fault that was put there: ', 'saw a difference'), ('was = relink.places\nrelink.places = lambda *a: [x + 1 for x in was(*a)]', 'saw a difference, and not the fault that was put there', 'did not see'):
                with self.subTest((bool(limit), yes)): rc, t = self.exe2c(self.d, 'link', before=limit + fault); self.assertNotEqual(rc, 0, t); self.assertIn('link: NOT equal' if limit else 'link: EQUAL', t); self.assertIn(yes, t); self.assertNotIn(no, t)

    def test_map_that_does_not_say(self):
        """without the detailed map nothing says where the byte is in a link that is not equal: that is said, and is no fault"""
        self.of_both(); self.linker('/c /m'); rc, t = self.exe2c(self.d, 'assembler', 'link', 'report', before=self.LIMIT); self.assertEqual(rc, 0, t); self.assertIn('link: NOT equal', t); self.assertIn('seen, 1 byte differs, and nothing says whether it is the one changed', t); self.assertIn('nothing says whether', self.read('build', 'exe2c', 'report.md'))

    def test_no_map(self):
        self.linker('/c /x'); rc, t = self.exe2c(self.d, 'link'); self.assertEqual(rc, 0, t); self.assertIn('link: EQUAL', t)

    def test_assembler_alone_is_another_program(self):
        """in a link that is not equal, an object that no source gives: in assembler alone the piece is as the EXE has it, and that is not what was linked. Its object is given, and not no directory"""
        m = self.of_both(); rc, t = self.exe2c(self.d, 'assembler'); self.assertEqual(rc, 0, t); rc, t = self.exe2c(self.d, 'link', 'source', before="""import objasm
load = objasm.Assembly.load.__func__
def longer(cls, P, d):
    A = load(cls, P, d); k, b = next(iter(A.objs.items())); o = objasm.omffix.fixups(b); segs, body, fx = objasm.parts(o, b); al, n, c, _ = segs[0]; segs[0] = al, n, c, bytes(body[1]) + b'\\x90'; A.objs[k] = objasm.write(o, b, segs, fx, o['ext'][1:], objasm.order(o)); return A
objasm.Assembly.load = classmethod(longer)
"""); self.assertEqual(rc, 0, t); self.assertIn('link: NOT equal', t); self.assertRegex(t, rf'(?m)^source: {m} is given as its object, .* in assembler alone the link does not give the same program'); rc, t = build(os.path.join(self.d, 'source')); self.assertEqual(rc, 0, t); self.assertIn('never gave the original', t)

    def test_what_is_not_the_original(self):
        """in words, whatever it is that differs: `0 bytes of its image differ` says nothing"""
        import srcdir
        c = lambda **k: dict(dict(equal=False, image=9, linked=9, behind=0, differ={}, header=[], relocations='the same'), **k); say = lambda **k: srcdir.short_of(c(**k)); self.assertEqual(say(equal=True), ''); self.assertEqual(say(differ={'M': 1}), '1 byte of its image differs'); self.assertEqual(say(header=[5]), 'its header is another'); self.assertEqual(say(behind=7), 'it has 7 bytes behind the program that are not linked again')
        self.assertEqual(say(differ={'M': 1, 'N': 2}, linked=12, relocations='another order'), '3 bytes of its image differ, its image has 12 bytes and not 9, and its relocations have another order'); self.assertTrue(say())

    def test_exchanged_variables(self):
        """two variables that the file itself defines, one of them behind a function: exchanged in the definitions too they would only have other names"""
        import relink
        t = 'int g_0010 = 1;\n\nint f(void)\n{\n    return g_0010 - g_0012;\n}\n\nint g_0012;\n'; out = os.path.join(self.d, 'x'); os.makedirs(out + '/files')
        with open(out + '/files/M.C', 'w') as f: f.write(t)
        got = [x for k, _, x in relink.faults(types.SimpleNamespace(out=out), [dict(name='M', exe='equal')]) if k == 'variables']; self.assertEqual(got, [])
        t = t.replace('int g_0010 = 1;', 'extern int g_0010;')
        with open(out + '/files/M.C', 'w') as f: f.write(t)
        got = [x for k, _, x in relink.faults(types.SimpleNamespace(out=out), [dict(name='M', exe='equal')]) if k == 'variables']; self.assertEqual(got, [t.replace('g_0010 - g_0012', 'g_0012 - g_0010')])


@unittest.skipIf(missing(), missing())
class Overlays(unittest.TestCase):
    """the same with files in overlays: their code is behind the image, and every call of them goes through a stub"""
    @staticmethod
    def grown(src, d, m, *more):
        """the file m of the directory src with a function that is longer, calls a new one of its file and another overlay, and has a longer text; what the program says then"""
        edit(os.path.join(src, m + '.C'), (r'"first overlay"', '"the first overlay, which has a longer text than it had"'), (r'^((?:/\*.*\*/\n)?int (?:far )?(sub_\w+)\(int \w+\)\s*\{)(?=[^}]*the first overlay)', r'int times; char *added = "added";\nint far fresh(int k) { static int s = 5; times++; printf("%s %d %d\\n", added, k, times); return k * s; }\n\1\n    if (fresh(2) != 10) return 0;'), *more)

    def in_model(self, m):
        import ruleprogs, test_rules
        d = tempfile.mkdtemp(prefix='visit'); self.addCleanup(shutil.rmtree, d, True); p = ruleprogs.PROGS['overlaid_acts_two_' + m]; F = {**p.files, 'MAIN': (p.files['MAIN'][0], p.files['MAIN'][1].replace('return more(k) + last(k) + other(1);', 'printf("%d\\n", more(k) + last(k) + other(1)); return 0;').replace('int k = 2;', 'extern int printf(char *, ...); int k = 2;'))}
        test_rules.make(d, p._replace(files=F)); src = os.path.join(d, 'source'); files = os.path.join(d, 'build', 'exe2c', 'files'); read = lambda p: open(p, encoding='latin1').read()
        with open(os.path.join(d, 'exhume.toml'), 'w') as f: f.write(f'[project]\nname = "visit"\n[binary]\nexe = "P.EXE"\n[toolchain]\nprofile = "borland-tc101"\nhome = "{test_link.TC}"\n')
        rc, t = Visit.exe2c(d, 'objects', 'switches', 'decompile', 'judge', 'files', 'assembler', 'link', 'source'); self.assertEqual(rc, 0, t); self.assertIn('link: EQUAL', t); self.assertIn('overlay = true', read(os.path.join(src, 'parts.toml')))
        rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t); was = ran(src); times = was.count('first overlay\n'); self.assertTrue(times and 'second overlay\n' in was, was); m = next(f[:-2] for f in os.listdir(files) if f.endswith('.C') and 'first overlay' in read(os.path.join(files, f)))
        def changed():
            self.grown(src, d, m); rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('not the original', t); got = ran(src); self.assertEqual(got.count('the first overlay, which has a longer text than it had\n'), times); self.assertIn(f'added 2 {times}\n', got); self.assertEqual([l.replace('the first overlay, which has a longer text than it had', 'first overlay') for l in got.split('\n') if 'added' not in l], was.split('\n'))
        self.assertFalse(os.path.exists(os.path.join(src, m + '.ASM'))); changed()
        # the same file with one of its functions from the assembler, and with all of them
        import tcc101
        q = os.path.join(d, 'build', 'exe2c', 'files.json'); L = json.loads(read(q)); e = next(e for e in L if e['name'] == m); C = read(os.path.join(files, m + '.C')); F = re.findall(r'/\* FUNCTION (\S+)', C); first = [x for x in F if 'first overlay' in C.split(f'/* FUNCTION {x} ')[1].split('/* FUNCTION')[0]]; self.assertEqual((len(F), len(first)), (3, 1))
        sw = re.search(rf'name = "{m}"\nc = .*\nswitches = "(.*)"', read(os.path.join(src, 'parts.toml')))[1].replace('-Yo', '-Y').split(); r = tcc101.Compiler().compile(['-c', '-w-', *sw, m + '.C'], files={m + '.C': C.replace('\nstatic ', '\n').encode('latin1')}, root=test_link.TC); self.assertTrue(r.outputs.get(m + '.OBJ'), r.console); os.makedirs(os.path.join(files, 'named'), exist_ok=True)
        with open(os.path.join(files, 'named', m + '.OBJ'), 'wb') as f: f.write(r.outputs[m + '.OBJ'])
        for mine in [x for x in F if x not in first], first, F[:1], F[-1:]:
            with self.subTest(mine):
                e.update(exe='differs', wrong={x: 'said by the test' for x in mine})
                with open(q, 'w') as f: json.dump(L, f)
                shutil.rmtree(src); rc, t = Visit.exe2c(d, 'assembler', 'link', 'source'); self.assertEqual(rc, 0, t); self.assertIn('1 in C and assembler', t); self.assertIn('byte for byte', t); self.assertEqual(ran(src), was)
                if first[0] not in mine: changed()
        shutil.rmtree(src); rc, t = Visit.exe2c(d, 'source', before='import srcdir\nwas = srcdir.write; n = []\ndef write(*a, **k):\n    n.append(1)\n    if len(n) == 1: raise srcdir.Unmet("", {%r: "a fault of the test"})\n    return was(*a, **k)\nsrcdir.write = write\n' % m); self.assertEqual(rc, 0, t); self.assertIn(f'{m} is in assembler alone', t); self.assertIn('byte for byte', t); self.assertFalse(os.path.exists(os.path.join(src, m + '.C'))); self.assertEqual(ran(src), was)
        # the byte that a control changed is asked for by its place in the overlay, also in a link that is not equal: here the file `last`, with its data one word too early
        z = next(f[:-2] for f in os.listdir(files) if f.endswith('.C') and 'second overlay' in read(os.path.join(files, f))); e.update(exe='equal', wrong={}); next(x for x in L if x['name'] == z).update(exe='differs', wrong={x: 'said by the test' for x in re.findall(r'/\* FUNCTION (\S+)', read(os.path.join(files, z + '.C')))})
        with open(q, 'w') as f: json.dump(L, f)
        limit = f'import exeobj\nmodules = exeobj.Program.modules\ndef wrong(P, *a, **k): r = modules(P, *a, **k); x = next(x for x in P.mods if x.name == "{z}"); x.data = x.data[0] - 2, x.data[1]; return r\nexeobj.Program.modules = wrong\n'
        for before, link in ('', 'EQUAL'), (limit, 'NOT equal'):
            rc, t = Visit.exe2c(d, 'assembler', 'link', before=before); self.assertEqual(rc, 0, t); self.assertIn('link: ' + link, t); self.assertRegex(t, rf'in the assembler of {z}: seen, 1 bytes? differs?, the one changed')
            rc, t = Visit.exe2c(d, 'link', before=before + 'was = relink.places\nrelink.places = lambda *a: [x + 1 for x in was(*a)]'); self.assertNotEqual(rc, 0, t); self.assertIn('NOT the one changed', t)

    def test_large(self): self.in_model('l')
    def test_medium(self): self.in_model('m')


class FarPointers(unittest.TestCase):
    """which relocated words of a segment that is reached as data are the second of a far pointer (linkparts.far_pointers)"""
    def got(self, img, rel, **k):
        import linkparts
        P = types.SimpleNamespace(image=bytes(0x100) + img, rel={0x100 + a: v for a, v in rel.items()}, far_vars={0x10}, huge=False, far_code=True, at={0x2004: 1}, lib={}, r=types.SimpleNamespace(dgroup=0x300), mine=lambda w: 0x90 <= w < 0xC000, var=lambda w: (f'_g_{w:04X}', 0), func=lambda v: f'_sub_{v:X}'); P.__dict__.update(k)
        return linkparts.far_pointers(P, 0x10, 0x100, 0x100 + len(img))

    def test_variables(self): self.assertEqual(self.got(bytes([0xAC, 0, 0, 3, 4, 0, 0, 2]), {2: 0x300, 6: 0x200}), {0x102: ('_g_00AC', 0), 0x106: ('_sub_2004', 0)})

    def test_huge(self):
        """each file has its data in a segment of its own there, and the pointer's second word is that segment"""
        k = dict(huge=True, far_vars={0x10}, data_paras={0x300, 0x320}, virtual=lambda p, w: (p - 0x300) * 16 + w, mine=lambda w: 0x90 <= w < 0xC000); self.assertEqual(self.got(bytes([0xAC, 0, 0, 3, 4, 0, 0x20, 3, 4, 0, 0, 2]), {2: 0x300, 6: 0x320, 10: 0x200}, **k), {0x102: ('_g_00AC', 0), 0x106: ('_g_0204', 0), 0x10A: ('_sub_2004', 0)}); self.assertEqual(self.got(bytes([4, 0, 0x40, 3]), {2: 0x340}, **k), {})

    @unittest.skipIf(missing(), missing())
    def test_huge_program(self):
        """far variables that point to strings, to variables and to functions, when the data and the code before these grow"""
        d = tempfile.mkdtemp(prefix='visit'); self.addCleanup(shutil.rmtree, d, True); src = os.path.join(d, 'source')
        test_link.make(d, 'h', dict(files={'MAIN': ('-G -O', '#include <stdio.h>\nextern char far *far names[]; extern int far *far at[]; extern int (far *far calls[])(int); extern int more(int); int here = 5; int twice(int n) { return n * 2 + here; } int main(void) { int k; for (k = 0; k < 2; k++) printf("%Fs %d %d\\n", names[k], *at[k], calls[k](k + 1)); return more(0); }\n'),
                                           'MORE': ('-G -O', '#include <stdio.h>\nextern int here; int twice(int); int more(int n) { puts("more"); return n; } int first = 3; int second[3] = { 7, 8, 9 }; char far *far names[2] = { "one", "two" }; int far *far at[3] = { &here, &second[1], &first }; int (far *far calls[2])(int) = { twice, more };\n')}))
        with open(os.path.join(d, 'exhume.toml'), 'w') as f: f.write(f'[project]\nname = "visit"\n[binary]\nexe = "P.EXE"\n[toolchain]\nprofile = "borland-tc101"\nhome = "{test_link.TC}"\n')
        rc, t = Visit.exe2c(d, 'objects', 'switches', 'decompile', 'judge', 'files', 'assembler', 'link', 'source'); self.assertEqual(rc, 0, t); self.assertIn('link: EQUAL', t); rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('byte for byte', t); was = ran(src); self.assertIn('one 5 7\n', was); self.assertIn('two 8 2\n', was); C = [f for f in os.listdir(src) if f.endswith('.C')]; self.assertEqual(len(C), 2)
        for f in C: edit(os.path.join(src, f), (r'^(#include <stdio.h>\n)', r'\1int room_' + f[1:5] + r'[20] = { 1 }; int new_' + f[1:5] + r'(int n) { return n * 3 + room_' + f[1:5] + r'[n]; }\n'))
        rc, t = build(src); self.assertEqual(rc, 0, t); self.assertIn('not the original', t); self.assertEqual(ran(src), was)

    def test_code_is_not(self):
        """`mov ax,DGROUP`: the word before is an instruction's, whatever address it could be"""
        self.assertEqual(self.got(bytes([0xAC, 0, 0, 3, 0x1E, 0xB8, 0, 3, 0x8E, 0xD8]), {2: 0x300, 6: 0x300}), {}); self.assertEqual(self.got(bytes([0xAC, 0, 0, 3, 5, 0, 0, 3]), {2: 0x300, 6: 0x300}), {})


class Laid(unittest.TestCase):
    def test_control_of_a_source_laid_out_again(self):
        """the assembler gives a fixup another frame than the EXE's object has; the step puts that right, and the control has to do it too, or it finds nothing that can be changed alone"""
        import contextlib, exe2c, objasm, objwrite, relink
        def made(n, frame): return objwrite.write('G', [(1, '_TEXT', 'CODE', bytes([0xB8, n, 0, 0xA1, 0, 0, 0xC3])), (2, '_DATA', 'DATA', b'')], [('DGROUP', [2])], ['_g'], [], {1: {4: (1, True, frame, (2, 1))}, 2: {}})
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, 'asm'))
            with open(os.path.join(d, 'asm', 'G0010.ASM'), 'w') as f: f.write('        mov     ax,5\n        mov     ax,_g\n        ret\n')
            with open(os.path.join(d, 'asm', 'assembler.json'), 'w') as f: json.dump({'G0010': {'C': []}}, f)
            P = types.SimpleNamespace(mods=[], bare={}, dg=0x100, flat=None, para=lambda x: 0, source=types.SimpleNamespace(objs={'G0010': made(5, (1, 1))}, laid={'G0010'}), mends=None, out=d)
            s = types.SimpleNamespace(P=P, out=d, r=types.SimpleNamespace(cfg=None), compiler=lambda: None, assemble=lambda cfg, w, src: {k: ('', made(int(re.search(r'ax,(\d)', v)[1]), (5, None))) for k, v in src.items()})
            for m, n, f in (objasm, 'assembler', lambda c: types.SimpleNamespace()), (relink, 'link', lambda *a: ({'equal': True}, [], [], [])), (relink, 'places', lambda *a: [0x11]): self.addCleanup(setattr, m, n, getattr(m, n)); setattr(m, n, f)
            with contextlib.redirect_stdout(None): got = exe2c.Stage.assembler_controls(s, [], [('G0010', 'assembled', 7, 0)], {}, d)
        self.assertIn(['instruction', 'G0010', 1, True], got)


class Planted(unittest.TestCase):
    def test_huge(self):
        """a fault that match.py and verify.py do not see, in a huge program: the numbers in its C are counted from the data of the function's file"""
        import contextlib, exe2c
        with tempfile.TemporaryDirectory() as d:
            f = dict(stem='F0010', start=0x10); F = types.SimpleNamespace(name='_f', module=types.SimpleNamespace(name='M0010', sw={}))
            P = types.SimpleNamespace(mods=[], FAULTS=('seg',), at={0x10: F}, fault=lambda F, k: (b'', 'one'), write_strings=lambda *a: None, huge=True, within=lambda F, x: x + 0x100, c0_data=0x90, bss_end=0x900)
            def source(e, t, where):
                p = os.path.join(d, e['stem'] + where.replace('/', '') + '.C')
                with open(p, 'w') as h: h.write(t)
                return p
            s = types.SimpleNamespace(P=P, out=d, opt=dict(switches_budget=1), need=lambda: None, opts=lambda sw: [], source=source, judge=lambda L, d: {q: (True, '') for q in L}); s.numbers = lambda *a: exe2c.Stage.numbers(s, *a)
            for text, seen in ('int f(void) { return *(int near *)0x20; }', 'the search for numbers'), ('int f(void) { return 1; }', 'none'):
                s.pool = lambda jobs: {j[0]: dict(verdict='EXACT', text=text) for j in jobs}
                with contextlib.redirect_stdout(None): exe2c.Stage.faults(s, [f], d)
                with open(os.path.join(d, 'faults.json')) as h: self.assertEqual(json.load(h)['seg'], {seen: ['F0010']})


class Easier(unittest.TestCase):
    """what the user's C has instead of a number, where the object is the same with it"""
    def test_letters(self):
        import srcdir
        sw = lambda *v: 'void f(int c)\n{\n    switch (c) {\n' + ''.join(f'    case {x}:\n        g(97);\n' for x in v) + '    default:\n        break;\n    }\n}\n'; got = srcdir.letters(sw(97, 98, 99, 63, 10, 0)); self.assertEqual(re.findall(r'case (.*):', got), ["'a'", "'b'", "'c'", "'?'", "'\\n'", "'\\0'"]); self.assertIn('g(97)', got)
        # numbers, the arrows of the keyboard, and one label that is no character
        for v in (1, 2, 3), (48, 49, 50), (72, 75, 77, 80, 13), (97, 98, 300), (97, 1, 2, 3): self.assertEqual(srcdir.letters(sw(*v)), sw(*v))

    def test_streams(self):
        import srcdir
        self.assertEqual(srcdir.streams('fprintf((char *)&(*((struct t1 *)_streams)) + 40, "x");', True), 'fprintf(stderr, "x");'); self.assertEqual(srcdir.streams('fputs(s, (char *)&(*((struct t1 *)_streams)) + 32);', False), 'fputs(s, stderr);'); t = 'f((char *)&(*((struct t1 *)_streams)) + 40, 1);'; self.assertEqual(srcdir.streams(t, False), t)
        self.assertEqual(srcdir.streams('setmode(((struct t1 *)_streams)->c_14, 1); setmode(_streams[0].fd, 1);', False), 'setmode(fileno(stdout), 1); setmode(fileno(stdin), 1);'); self.assertEqual(srcdir.included('extern char _streams[];\nvoid f(void) { fprintf(&_streams[32], "x"); }\n', False), '#include <stdio.h>\nvoid f(void) { fprintf(stderr, "x"); }\n')

    def test_only_if_it_is_the_same(self):
        import srcdir, relink
        t = 'switch (c) {\ncase 97:\ncase 98:\n}\n'; was = relink.content; relink.content = lambda b: b; self.addCleanup(setattr, relink, 'content', was)
        self.assertIn("'a'", srcdir.readable(t, False, lambda x: b'one')); self.assertEqual(srcdir.readable(t, False, lambda x: x.encode()), t); self.assertEqual(srcdir.readable(t, False, lambda x: None), t)


if __name__ == '__main__': unittest.main()

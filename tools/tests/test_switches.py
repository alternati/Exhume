"""What the code of a file shows of its switches (exeobj.signs, shown_by_code), on small programs compiled and linked for the
test: which signs prove a switch, which have another explanation, and that the stage says no more than the code does. The
decompiler is not needed: switchtruth.py measures the whole stage.

    python3 -m unittest tools.tests.test_switches

Needs what test_exeobj.py needs."""
import os, shutil, sys, tempfile, unittest
from unittest import mock
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ruleprogs import PROGS
from test_exeobj import missing
from test_rules import make

CALLBACKS = '''int sel; void tick(void);
void none(int a, int b) { }
void idle(int a, int b) { tick(); }
void reset(void) { sel = 0; }
void step(void) { sel++; }
int back(int n) { reset(); step(); return n; }
void (*tab[2])(int, int) = { none, idle };
'''
MAIN = 'int back(int); extern void (*tab[2])(int, int); int n; void tick(void) { n++; }\nint main(void) { int i; for (i = 0; i < 2; i++) (*tab[i])(i, back(i)); tick(); return n; }\n'


def analysed(model, files, opts=None):
    """the analysis of a program of files {name: (switches, C)}"""
    import exeobj
    d = tempfile.mkdtemp(prefix='switch')
    try:
        make(d, next(iter(PROGS.values()))._replace(model=model, files=files, libs=(), link='/c/m/s/l', first=(), objs=()))
        t = os.path.join(d, 'exhume.toml')
        if opts: s = open(t).read(); open(t, 'w').write(s.replace(f'"-m{model}"', f'"-m{model} {opts}"'))
        return exeobj.Program(t, os.path.join(d, 'rec')).analyse()
    finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Signs(unittest.TestCase):
    def of(s, P, n, x):
        """what file n is given of switch x, and whether it is said to be shown"""
        m = P.mods[n]; return m.sw[x], x not in m.open

    def test_callbacks(self):
        """empty functions with parameters they do not use have a frame under -k- too: what has no frame proves it"""
        for model in 'smclh':
            with self.subTest(model=model):
                P = analysed(model, {'MAIN': ('-O', MAIN), 'BACK': ('-O -k-', CALLBACKS)}); m = P.mods[-1]; f = next(f for f in P.fns if f.end - f.start and f.start in P.unused and f.module is m)
                self.assertEqual(self.of(P, -1, 'k'), (True, True)); self.assertEqual((f.sw.get('k'), f.hint['k']), (None, False)); self.assertEqual(sum(g.start in P.unused for g in m.fns), 2)
                self.assertFalse(P.own_switches(f)['k'])

    def test_joined_calls(self):
        """-O joins the ends of two calls: that the words are dropped behind a jump is no sign that none were given"""
        src = 'int k; void one(int a) { k = 1; } void two(int a) { k = 2; } void three(int a) { k = 3; }\nvoid pick(int n) { if (n > 2) one(n); else if (n) two(n); else three(n); }\nvoid zero(void) { k = 0; }\nint main(void) { int i = 3; pick(i); zero(); return k; }\n'
        for model in 'sl':
            with self.subTest(model=model):
                P = analysed(model, {'MAIN': ('-O -k-', src)}); self.assertEqual([f.sw.get('k') for f in P.fns], [None, None, None, None, True, True]); self.assertEqual(self.of(P, 0, 'k'), (True, True))

    def test_check_without_frame(self):
        """-N writes its check in a function with no frame too, and none in an interrupt function"""
        src = 'int k; void set(void) { k = 1; } void more(void) { k++; }\nvoid interrupt tick(void) { k = 5; }\nint main(void) { set(); more(); return k; }\n'
        for model in 'sclh':
            with self.subTest(model=model):
                P = analysed(model, {'MAIN': ('-O -N -k-', src)}); self.assertEqual([f.sw.get('N') for f in P.fns], [True, True, None, True]); self.assertEqual(self.of(P, 0, 'N'), (True, True))

    def test_processor(self):
        """-1 is a file's, whatever the configuration names; and in small two files that differ in it are two"""
        src = 'int more(int n) { int t[2]; t[0] = n << 5; t[1] = n; return t[0] + t[1]; }\n'; main = 'int more(int); int last(int); int main(void) { int t[2]; t[0] = more(3); t[1] = last(4); return t[0] + t[1]; }\n'
        for model in 'sl':
            for opts in (None, '-1'):
                with self.subTest(model=model, opts=opts):
                    P = analysed(model, {'MAIN': ('-O', main), 'MORE': ('-O -1', src), 'LAST': ('-O', src.replace('more', 'last'))}, opts)
                    self.assertEqual([self.of(P, n, '1') for n in range(len(P.mods))], [(False, True), (True, True), (False, True)])

    def test_number_pushed(self):
        """without -1 a number is pushed from a register: two files of small whose functions show no more than that are two"""
        for model in 'sc':
            with self.subTest(model=model):
                P = analysed(model, {'MAIN': ('-O -1', 'int k, last(int, int); int main(void) { return last(3, 0); }\n'), 'LAST': ('-O', 'extern int k; int more(int n) { k = n; return n; } int none(void) { return more(5); } int last(int a, int b) { more(0); return a + b; }\n')})
                self.assertEqual([f.sw.get('1') for f in P.fns], [True, None, False, False]); self.assertEqual([self.of(P, n, '1') for n in range(len(P.mods))], [(True, True), (False, True)])

    def test_overlay_frames(self):
        """-Y gives every far function a frame, so that one which nothing uses proves neither. The file's own code by CS, and with
        -1 a frame without ENTER, tell"""
        bare = 'int k; void set(void) { k = 1; }\nint main(void) { set(); return k; }\n'; own = bare + 'void (*at)(void); void take(void) { at = set; }\n'; room = 'int k; int main(int n) { int t[2]; t[n] = n * 40; return t[0] << 5; }\n'
        for src, sw, x, want in ((bare, '-O -Y -k-', 'k', (False, False)), (bare, '-O -Y -k-', 'Y', (False, False)), (bare, '-O', 'k', (False, False)), (own, '-O -Y', 'Y', (False, False)), (own, '-O', 'Y', (False, True)), (own, '-O', 'k', (False, True)),
                                 (room, '-O -1 -Y', 'Y', (True, True)), (room, '-O -1', 'Y', (False, True))):
            with self.subTest(sw=sw, x=x, src=src[:60]):
                P = analysed('l', {'MAIN': (sw, src)})
                if src is room: P.trial = {P.fns[0].start: {(g, o, z): 0 if o and not z and not g else 9 for g in (True, False) for o in (True, False) for z in (True, False)}}; P.modules()
                self.assertEqual(self.of(P, 0, x), want)

    def test_search(self):
        """a `switch` of ints that searches a table was compiled without -G, one of longs shows nothing"""
        arms = 'switch (n) { case 13: return 1; case 270: return 2; case 970: return 3; case 2000: return 4; case 3190: return 5; } return 0; }\nint main(void) { return 2; }\n'
        for t, o, want in (('int', '-O', False), ('long', '-O', None), ('long', '-O -G', None), ('int', '-O -G', None)):
            with self.subTest(type=t, opts=o): self.assertEqual(analysed('s', {'MAIN': (o, f'int more({t} n) {{ {arms}')}).fns[0].sw.get('G'), want)

    def test_late_jump(self):
        """what -O takes out behind its last look at the jumps can leave one to the next instruction, or behind a conditional one to the same place"""
        import exeobj
        P = analysed('s', {'MAIN': ('-O', 'int k, n; int *p, *s; int main(void) { p = s + k; *p = n; do { p--; *p = p[-1]; } while (*p); return n; }\n')}); f = P.fns[0]
        at = lambda code, a=0x300: [(i, None) for i in exeobj.Decoder(16, code, ip=a)]
        for code, want in ((b'\x40\xEB\x00\x4B\x75\xFD\xC3', None), (b'\x40\x74\x03\xEB\x01\x4B\x48\xC3', None), (b'\x40\x74\x05\x48\xEB\x02\x4B\x4B\x48\xC3', False)):
            with self.subTest(code=code.hex()), mock.patch.object(f, 'code', at(code)), mock.patch.object(P, 'fns', [f]), mock.patch.object(P, 'near', lambda i: i.near_branch16):
                P.signs(); self.assertEqual(f.sw.get('O'), want)

    def test_seeds(self):
        """in programs whose files have switches of their own, what is said to be shown is so"""
        import exeobj, switchtruth
        for seed in range(201, 206):
            with tempfile.TemporaryDirectory(prefix='seed') as d:
                switchtruth.build(d, seed); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); T = switchtruth.truth(d)(P.out); n = 0
                for f in P.fns:
                    t = next((t for t in T if t[0] <= f.start < t[1]), None)
                    # (a proof of `no -k-` is one of -Y too: shown_by_code)
                    for x, v in f.sw.items() if t else (): n += 1; self.assertTrue(v == switchtruth.given(t[3], x) or x == 'k' and not v and '-Y' in t[3].split(), (seed, f.name, t, x, v))
                self.assertGreater(n, 100)


@unittest.skipIf(missing(), missing())
class Given(unittest.TestCase):
    def test_parameter_in_a_file(self):
        """in the C of a whole file too: a function that the decompiler finds only without -k- gets the parameter, and one it finds under -k- stays"""
        import exe2c, pickle, types
        r = lambda v, sig='void f(void)': pickle.dumps(types.SimpleNamespace(verdict=v, text=sig + '\n{\n}\n', parts=dict(sig=sig, old=[], args=[])))
        k, b = exe2c._given((1, r('NEAR'), r('EXACT'))); a = pickle.loads(b); self.assertEqual((k, a.text, a.parts['sig'], a.parts['old']), (1, 'void f(unused)\nint unused;\n{\n}\n', 'void f(unused)', ['int unused;']))
        for was, now in ((r('EXACT'), r('EXACT')), (r('NEAR'), r('NEAR')), (r('NEAR'), None), (r('NEAR'), r('EXACT', 'void f(int a)'))): self.assertEqual(exe2c._given((1, was, now)), (1, None))


if __name__ == '__main__': unittest.main()

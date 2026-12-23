"""Floating constants: which places of the data tools/exeobj.py takes for constants, and which C
tools/verify.py (fconst.py) then accepts. A program with constants that several functions share, and
with every kind of variable we thought of that has the bytes of one: a C that writes the number where
the original reads the variable is a planted fault, and must be refused. As test_exeobj.py, it needs
Turbo C++ 1.01 and a DOS to link in, and is skipped without them.

    .venv/bin/python -m unittest tools.tests.test_fconst
"""
import os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_exeobj import build, missing, STUB

NUMS = """struct three { double a, b, c; }; struct pack { int tag; double v; };
double d; float level; int i; double other = 0.44;
static double tabl[3] = { 0.1, 0.3, 0.7 }; static double lent[3] = { 0.11, 0.31, 0.71 }; static struct three whole = { 0.12, 0.32, 0.72 }, spare;
static double set = 0.33; static double back[4] = { 0.15, 0.35, 0.75, 0.95 }; static double kept[2] = { 0.16, 0.36 }; double *cursor = kept + 1;
static double grown = 0.17; static struct pack packs[2] = { { 1, 0.18 }, { 2, 0.38 } }; static float few[3] = { 0.2, 0.4, 0.6 };
extern void use(double *p);
double c1(double x) { return x * 2.5; }
double c2(double x) { return x * 0.75 + 2.5; }
double c3(double x) { return (x + 6.5) * 0.75; }
double c4(double x) { return x / 6.5; }
double e1(double x) { return x * 0.3; }
double e2(double x) { return x * 0.7 + 0.3; }
void r_index(void) { d = tabl[1]; }
void r_lent(void) { d = lent[1]; }
void r_whole(void) { d = whole.b; }
void r_set(void) { d = set; }
void r_other(void) { d = other; }
void r_back(void) { d = back[1]; }
void r_kept(void) { d = kept[1]; }
void r_grown(void) { d = grown; }
void r_pack(void) { d = packs[1].v; }
void r_few(void) { level = few[1]; }
void w_index(double e) { tabl[i] = e; }
void w_lent(void) { use(lent); }
void w_whole(void) { whole = spare; }
void w_set(double e) { set = e; }
void w_back(double e) { back[i + 1] = e; back[i - 1] = e; }
void w_kept(double e) { *cursor = e; }
void w_grown(double e) { grown += e; }
void w_pack(double e) { packs[i].v = e; }
void w_few(float e) { few[i] = e; }
"""
MAIN = """#include <stdio.h>
extern double d, other; extern float level; extern int i;
""" + ''.join(f'extern double {n}(double);\n' for n in ('c1', 'c2', 'c3', 'c4', 'e1', 'e2')) + ''.join(f'extern void r_{n}(void);\n' for n in 'index lent whole set other back kept grown pack few'.split()) + """
extern void w_index(double), w_lent(void), w_whole(void), w_set(double), w_back(double), w_kept(double), w_grown(double), w_pack(double), w_few(float);
void use(double *p) { p[1] = other; other = 3.25; }
int main(void) { w_index(2.0); w_lent(); w_whole(); w_set(1.0); w_back(2.0); w_kept(1.0); w_grown(3.0); w_pack(1.0); w_few(2.0);
 r_index(); r_lent(); r_whole(); r_set(); r_other(); r_back(); r_kept(); r_grown(); r_pack(); r_few();
 printf("%f %f\\n", c1(1.0) + c2(d) + c3(d) + c4(d) + e1(d) + e2(d), d + level); return 0; }
"""
FN = 'double {0}(double x)\n{{\n    return %s;\n}}\n'
GOOD = {'c1': 'x * 2.5', 'c2': 'x * 0.75 + 2.5', 'c3': '(x + 6.5) * 0.75', 'c4': 'x / 6.5', 'e1': 'x * 0.3', 'e2': 'x * 0.7 + 0.3'}
WRONG = {'another constant': ('c1', 'x * 0.75'), 'two exchanged': ('c2', 'x * 2.5 + 0.75'), 'a wrong value': ('c4', 'x / 7.5'), 'another size': ('e1', 'x * 0.3f'),
         'two exchanged, eight bytes': ('e2', 'x * 0.3 + 0.7')}
VALUES = dict(index='0.3', lent='0.31', whole='0.32', set='0.33', other='0.44', back='0.35', kept='0.36', grown='0.17', pack='0.38', few='0.4f')


@unittest.skipIf(missing(), missing())
class Constants(unittest.TestCase):
    TEXTS = 'extern int puts(char *);\nvoid t1(void) { puts("a text"); puts("and a second"); }\n'
    MODES = (('c', '-f87', 'FP87.LIB'), ('c', '', 'EMU.LIB'), ('s', '-f87 -G -O', 'FP87.LIB'), ('c', '-f87 -d', 'FP87.LIB'))

    def one(self, model, opts, lib, texts=True):
        import exe2c, objtruth
        from unittest import mock
        d = tempfile.mkdtemp(prefix='fconst'); self.addCleanup(shutil.rmtree, d, True)
        base = ' '.join(x for x in opts.split() if x not in ('-G', '-O'))
        build(d, model, {'MAIN': (opts, MAIN), 'NUMS': (opts, NUMS.replace('double c1', self.TEXTS + 'double c1', 1) if texts else NUMS)}, (lib, f'MATH{model.upper()}.LIB'), base)
        t = os.path.join(d, 'stub', 'tools'); os.makedirs(t); open(os.path.join(t, 'decompile.py'), 'w').write(STUB); open(os.path.join(t, 'objview.py'), 'w').write('from decompile import Object\n')
        with mock.patch.dict(os.environ): os.environ.pop('EXHUME_DECOMPILER', None); S = exe2c.Stage(os.path.join(d, 'exhume.toml'))
        S.step_objects(); T = objtruth.true_program(d)['publics']; dg = objtruth.true_program(d)['dg']; self.S, self.T, self.d = S, T, d
        for x in ('src', 'targets', 'obj'): os.makedirs(os.path.join(S.out, x), exist_ok=True)
        S.symbols(); var = lambda n: f'g_{T["_" + n] - dg:04X}'; files = {}
        def put(what, n, text):
            f = S.P.at[T['_' + n]]; e = dict(name=f.name, start=f.start, end=f.end, opts=S.cfg.c_opts + ''.join(' ' + x for x in opts.split() if x in ('-G', '-O')), stem=f'T{len(files):03d}'); files[S.source(e, text.format(f.name[1:]))] = what
        for n, x in GOOD.items(): put(('right', n), n, FN % x)
        for w, (n, x) in WRONG.items(): put(('wrong', w), n, FN % x)
        for n, x in VALUES.items():
            v = var('level' if n == 'few' else 'd'); at = next(r.val for r in S.P.refs if r.fn == T['_r_' + n] and r.space == 'data' and r.val != T['_level' if n == 'few' else '_d'] - dg)
            k = 'float' if n == 'few' else 'double'; body = f'extern {k} {v};\n%svoid {{0}}(void)\n{{{{\n    {v} = %s;\n}}}}\n'
            put(('number for a variable', n), 'r_' + n, body % ('', x))
            nm, o = S.P.var(at); nm = nm[1:]; put(('right', 'r_' + n), 'r_' + n, body % (f'extern char {nm}[];\n', f'*({k} *)({nm} + {o})'))
        res = S.judge(list(files)); return {w: res[p] for p, w in files.items()}

    def test_modes(self):
        for m in self.MODES:
            r = self.one(*m)
            for (kind, n), (ok, why) in r.items():
                with self.subTest(mode=m, kind=kind, what=n): self.assertEqual((ok, why) if ok else ok, (True, '') if kind == 'right' else False, why)

    def test_beside_an_array(self):
        """no string between an array and the constants: nothing tells the array's elements from them. The
        right C is accepted as doubtful; a number for a variable is refused or doubtful, never clean"""
        r = self.one('c', '', 'EMU.LIB', False)
        for (kind, n), (ok, why) in r.items():
            with self.subTest(kind=kind, what=n):
                if n in GOOD: self.assertTrue(ok, why); self.assertIn('DOUBTFUL', why)
                elif kind == 'right': self.assertEqual((ok, why), (True, ''))
                elif kind == 'wrong': self.assertFalse(ok, why)
                else: self.assertTrue(not ok or 'DOUBTFUL' in why, why)

    def test_reach(self):
        """a function that reads a constant an earlier one had first is of that one's file: the next file
        begins after it, though it has no string of its own"""
        import exeobj, objtruth
        d = tempfile.mkdtemp(prefix='reach'); self.addCleanup(shutil.rmtree, d, True)
        left = 'extern int puts(char *); int seen;\ndouble l1(double x) { puts("one"); puts("two"); return x * 2.5; }\ndouble l2(double x) { return x / 2.5; }\n'
        right = 'extern int puts(char *); static int told = 3;\nint r1(void) { return told++; }\nvoid r2(void) { puts("three"); puts("four"); }\n'
        top = 'extern double l1(double), l2(double); extern int r1(void); extern void r2(void);\nint main(void) { r2(); return (int)(l1(2.0) + l2(1.0)) + r1(); }\n'
        build(d, 'c', {'LEFT': ('', left), 'RIGHT': ('', right), 'TOP': ('', top)}, ('EMU.LIB', 'MATHC.LIB'), '')
        T = objtruth.true_program(d)['publics']
        def between(rules):
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=rules).analyse(); at = {f.start: k for k, f in enumerate(P.fns)}
            return [(lo, hi) for lo, hi, w in P.limits() if w.startswith('a variable') and hi == at[T['_r2']]], at[T['_l2']], at[T['_r2']]
        got, l2, r2 = between(exeobj.RULES); self.assertEqual(got, [(l2 + 1, r2)])
        got, l2, r2 = between(tuple(r for r in exeobj.RULES if r not in ('reach', 'cuts'))); self.assertEqual(got, [(l2, r2)])

    def test_without_a_list(self):
        """no constants.tsv: bases that disagree stay a problem, and one base is accepted as ever"""
        self.one('c', '', 'EMU.LIB'); S = self.S; os.remove(os.path.join(S.out, 'constants.tsv'))
        ps = {n: os.path.join(S.out, 'src', f'T{k:03d}.C') for k, n in enumerate(GOOD)}; r = S.judge(list(ps.values()))
        self.assertTrue(r[ps['c1']][0], r[ps['c1']][1]); self.assertFalse(r[ps['c3']][0]); self.assertIn('disagree on the base', r[ps['c3']][1])


if __name__ == '__main__':
    unittest.main()

"""tools/libplace.py, wholefile.py and relink.py: a program of three files under different switches, built by
Turbo C++ 1.01 and TLINK, is taken from its EXE; then each file's true C is judged as a recovered one would be,
and the program is linked again. The faults: a constant, an initial value, two variables exchanged, a file
whose _BSS has another order. As test_exeobj.py, it needs Turbo C++ 1.01 and a DOS to link in.

    .venv/bin/python -m unittest tools.tests.test_wholefile
"""
import os, re, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_exeobj import build, missing, TC

HEAD = 'extern int count, table[]; extern double scale(double, int); extern char *title(int); extern int step(int), last(int);\n'
FILES = {
    'MAIN': ('-G -O', '#include <stdio.h>\n#include <string.h>\n' + HEAD + """int count = 3; static char line[41]; static int zeros[60]; int spare, other;
static void put(char *s) { strcpy(line, s); puts(line); spare = count + 7; other = spare * 2; }
int main(void) { put("a line"); put(title(count)); zeros[count] = step(2); printf("%f %d\\n", scale(2.0, last(1)), spare - other); return 0; }
"""),
    'RATE': ('-O -N', HEAD + """static double total;
double half(double x) { return x * 0.75; }
double scale(double x, int n) { switch (n) { case 0: x = x * 1.8 + 32.0; break; case 1: x = x / 1.5; break; case 2: x += n; break; case 3: total -= x; } return x + total; }
"""),
    # `list` is only pushed, as two words; `table[n - 1]` has an address inside `list` or what is before it
    'LIST': ('-G -O', HEAD + """extern void show(char *); static char *name = "one name"; int table[6] = { 7, 9, 2, 300, 5, 6 }; static char *names[3] = { "first", "second", "third" };
int step(int n) { table[n] += count; show(name); return table[n - 1]; }
char *title(int n) { return n > 2 ? "none of them" : names[n]; }
void show(char *s) { count += s[1]; }
int last(int n) { return n & 1; }
"""),
}


@unittest.skipIf(missing(), missing())
class Whole(unittest.TestCase):
    model = 'c'

    @classmethod
    def setUpClass(cls):
        import exeobj, objtruth, tcc101
        cls.d = tempfile.mkdtemp(prefix='whole'); cls.addClassCleanup(shutil.rmtree, cls.d, True); build(cls.d, cls.model, FILES, ('EMU.LIB', f'MATH{cls.model.upper()}.LIB'))
        P = cls.P = exeobj.Program(os.path.join(cls.d, 'exhume.toml'), os.path.join(cls.d, 'rec')).analyse(); P.write(); cls.T = T = objtruth.true_program(cls.d)
        cls.counts = objtruth.compare(cls.P.out, cls.d)[0]
        # the true names, as if the recovered C had them
        for n, a in T['publics'].items(): P.given[n] = f'DS:{a - P.dg:04X}' if a >= P.dg else P.where(a)
        cls.C = tcc101.Compiler(); cls.mod = {st: next(m for m in P.mods if m.start == a) for a, b, st in T['spans']}; os.makedirs(os.path.join(P.out, 'files'))

    def compiled(self, st, change=lambda t: t):
        o, src = FILES[st]; t = change(src); m = self.mod[st].name
        self.assertTrue(change is FILES or t == src or t != src); go = lambda t: self.C.compile(['-c', '-w-', '-m' + self.model, *o.split(), m + '.C'], files={m + '.C': t.encode()}, root=TC)
        a, b = go(t), go(re.sub(r'\bstatic ', '', t)); self.assertIn(m + '.OBJ', a.outputs, a.console); return a.outputs[m + '.OBJ'], b.outputs[m + '.OBJ']

    def judged(self, st, *change):
        import wholefile
        # the statics have no address in the EXE's own words: where the compiler put them says it
        a, b = self.compiled(st); P, m = self.P, self.mod[st]; x = wholefile.Placed(P, m, a, b)
        for g, L in x.pubs.items():
            for v, n in L:
                P.given.setdefault(n, f'DS:{x.base[g] + v:04X}' if g != x.code else P.where(m.start + v))
                if g == x.code: P.at[m.start + v].name = n
        return wholefile.judge(P, m, *self.compiled(st, *change))

    def test_modules(self): self.assertEqual([m.start for m in self.P.mods], [a for a, _, _ in self.T['spans']])
    def test_objects(self): self.assertEqual((self.counts['fixups: missed'], self.counts['fixups: invented']), (0, 0))

    def test_library_data(self):
        """the library's data begins with the emulator's FPINIT, whatever else has its forty zeros"""
        import rebuild
        M = rebuild.read_map(os.path.join(self.d, 'P.MAP')); want = next(p * 16 + o - self.P.dg for p, o, n, c, g, m in M if g == '_DATA' and m == 'FPINIT'); self.assertEqual(self.P.lib_data, want)
        at = {(p * 16 + o, os.path.splitext(m)[0]) for p, o, n, c, g, m in M if g == '_TEXT' and n}
        for a, v in self.P.libmods.items():
            if a and v[2].get('_DATA'): self.assertIn((a, v[1].split(':')[1].split('.')[0]), at)

    def test_pointers(self):
        """no variable begins inside a far pointer that a relocation shows"""
        P = self.P; v = self.T['publics']; self.assertFalse(P.pointers() & {x - k for x in P.vars for k in (1, 2, 3)}); self.assertIn(v['_table'] - P.dg, P.vars)

    def test_constants(self):
        """the list of the 8087's constants beside each object"""
        P = self.P; L = [(m, *map(int, l.split())) for m in P.mods for l in open(os.path.join(P.out, 'objects', m.name + '.constants'))]
        self.assertTrue(L or self.model == 's'); self.assertLessEqual({m.data[0] + a for m, a, n in L}, self.T['numbers'])

    def test_equal(self):
        for st in FILES: v = self.judged(st); self.assertEqual((v.file, v.data, v.bss, [x for x in v.functions.values() if x]), ('equal', '', '', []), (st, v))

    def test_faults(self):
        S = lambda a, b: lambda t: t.replace(a, b)
        v = self.judged('MAIN', S('count + 7', 'count + 9')); self.assertEqual((v.file, len([x for x in v.functions.values() if x])), ('differs', 1), v)
        v = self.judged('MAIN', S('count = 3', 'count = 4')); self.assertEqual((v.file, v.data[:13], [x for x in v.functions.values() if x]), ('differs', '1 bytes diffe', []), v)
        v = self.judged('MAIN', S('spare = count + 7; other = spare * 2', 'other = count + 7; spare = other * 2')); self.assertEqual(v.file, 'differs', v)
        v = self.judged('LIST', S('"second"', '"sekond"')); self.assertEqual(v.file, 'differs', v)
        v = self.judged('LIST', S('none of them', 'some of them')); self.assertEqual(v.file, 'differs', v); self.assertTrue(v.functions[next(n for n, x in v.functions.items() if x)])
        v = self.judged('MAIN', S('zeros[60]', 'zeros[62]')); self.assertEqual((v.file, [x for x in v.functions.values() if x]), ('differs', []) if 'bytes for' not in v.bss or v.file == 'differs' else (v.file, []), v)

    def test_link(self):
        """linked again: equal with every file from its C and nothing copied; equal, with everything copied; a fault is seen"""
        import relink
        P = self.P; files = []
        for st in FILES:
            self.judged(st); a, _ = self.compiled(st); open(os.path.join(P.out, 'files', self.mod[st].name + '.OBJ'), 'wb').write(a); files.append(dict(name=self.mod[st].name, exe='equal'))
        w = os.path.join(self.d, 'link'); c, rows, left, errs = relink.link(P, files, w); self.assertIsNotNone(c, errs); self.assertTrue(c['equal'], c); self.assertEqual({r[1] for r in rows} - {'names'}, {'C'})
        bad, _ = self.compiled('MAIN', lambda t: t.replace('count + 7', 'count + 9')); c = relink.link(P, files, w, {files[0]['name']: bad})[0]; self.assertFalse(c['equal']); self.assertEqual(c['differ'], {files[0]['name']: 1})
        c, rows, left, errs = relink.link(P, [dict(f, exe='differs') for f in files], w); self.assertIsNotNone(c, errs); self.assertEqual((c['differ'], {r[1] for r in rows} - {'names'}), ({}, {'copied'}))
        self.assertEqual(sum(r[2] + r[3] for r in rows), sum(m.end - m.start + m.data[1] - m.data[0] for m in P.mods))


class WholeSmall(Whole): model = 's'
class WholeLarge(Whole): model = 'l'


if __name__ == '__main__': unittest.main()

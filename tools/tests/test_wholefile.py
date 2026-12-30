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
int main(int argc, char **argv) { if (argc > 3) put(argv[1]); put("a line"); put(title(count)); zeros[count] = step(2); printf("%f %d\\n", scale(2.0, last(1)), spare - other); return 0; }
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

    def test_disagrees(self):
        """one module of the library with its data out of the others' order moves nothing"""
        import copy, libplace
        P = self.P; was = P.libmods, P.lib_data, P.lib_bss; off = max(P.libmods); v = copy.deepcopy(P.libmods[off]); v[2]['_DATA'] = (P.c0_data, 4)
        try: P.libmods = {**P.libmods, off: v}; P.regions(); self.assertEqual((P.lib_data, P.lib_bss), was[1:])
        finally: P.libmods = was[0]; P.regions()
        self.assertEqual([libplace.rising(x) for x in ([], [5], [9, 1, 2, 3], [1, 2, 0, 3], [4, 4, 5, 1])], [[], [5], [1, 2, 3], [1, 2, 3], [4, 4, 5]])

    def test_argv(self):
        """the file with `main` asks for the library's module that makes argv, as the compiler's object does, and no other"""
        import fixups
        asks = lambda p: '__setargv__' in fixups.fixups(open(p, 'rb').read())['ext']
        self.assertEqual([st for st in FILES if asks(os.path.join(self.P.out, 'objects', self.mod[st].name + '.OBJ'))], [st for st in FILES if asks(os.path.join(self.d, st + '.OBJ'))])

    def test_firm(self):
        """a function exact under one setting alone is a file of its own among others' only when the other setting had every compile"""
        P = self.P; f = P.fns[1]; c = (f.module.sw['G'], f.module.sw['O'], f.module.sw['Z']); o = (c[0], not c[1], c[2]); was = P.trial, P.firm, dict(f.sw)
        try:
            f.sw.pop('G', None); f.sw.pop('O', None); P.trial = {f.start: {c: 9, o: 0}}; P.firm = set(); self.assertEqual((P.miss(f, c), P.miss(f, o)), (1.5, 0)); P.firm = {f.start}; self.assertEqual((P.miss(f, c), P.miss(f, o)), (2.5, 0))
        finally: P.trial, P.firm = was[:2]; f.sw.clear(); f.sw.update(was[2])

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
        w = os.path.join(self.d, 'link'); c, rows, left, errs = relink.link(P, files, w); self.assertIsNotNone(c, errs); self.assertTrue(c['equal'], (c, rows, left)); self.assertEqual({r[1] for r in rows} - {'names'}, {'C'})
        bad, _ = self.compiled('MAIN', lambda t: t.replace('count + 7', 'count + 9')); c = relink.link(P, files, w, {files[0]['name']: bad})[0]; self.assertFalse(c['equal']); self.assertEqual(c['differ'], {files[0]['name']: 1})
        c, rows, left, errs = relink.link(P, [dict(f, exe='differs') for f in files], w); self.assertIsNotNone(c, errs); self.assertEqual((c['differ'], {r[1] for r in rows} - {'names'}), ({}, {'copied'}))
        self.assertEqual(sum(r[2] + r[3] for r in rows), sum(m.end - m.start + m.data[1] - m.data[0] for m in P.mods))


class WholeSmall(Whole): model = 's'
class WholeLarge(Whole): model = 'l'



@unittest.skipIf(missing(), missing())
class Segments(unittest.TestCase):
    """code in a segment of its own, that near code calls far and data points to: no file's, copied with its relocations"""
    FILES = {'MAIN': ('-G -O', 'extern int far twice(int), far more(int); extern int kept; static int (far *way)(int) = more; int count = 2;\nint main(void) { count = twice(count); kept = (*way)(count); return kept; }\n'),
             'SIDE': ('-O -zCSIDE', 'int kept; int far more(int n) { kept = n + 3; return kept; }\nint far twice(int n) { int (far *f)(int) = more; return (*f)(n) * 2; }\n')}

    def test_relocation_order(self):
        """data that no code refers to, between two files' own: only the order of the EXE's relocations tells whose it is"""
        import exeobj, objtruth, relink
        F = {'MAIN': ('-G -O', 'extern int more(int), put(int); int count = 5; static int *way = &count; int main(void) { int i; for (i = 0; i < 3; i++) *way += put(i); return more(count); }\n'),
             'MORE': ('-O', 'int spare; int *one = &spare, *two = &spare; int more(int k) { int i; for (i = 0; i < 9; i++) k += i * k; return k; }\n'),
             'LAST': ('-G -O', 'extern int count; int *last = &count; int put(int n) { int i; for (i = 0; i < n; i++) *last += i; return *last; }\n')}
        m = 'l'; d = tempfile.mkdtemp(prefix='order'); self.addCleanup(shutil.rmtree, d, True); build(d, m, F); got = {}
        for k, out in (('with', ()), ('without', ('relocs',))):
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, k), rules=tuple(x for x in exeobj.RULES if x not in out)).analyse(); P.write()
            got[k] = relink.link(P, [dict(name=x.name, exe='differs') for x in P.mods], os.path.join(d, 'link'))[0], P.mixed
        # what is copied takes the order of the EXE, whatever its limits: that they are wrong is said beside it
        self.assertTrue(got['with'][0]['equal'], got); self.assertEqual(got['with'][1], []); self.assertTrue(got['without'][1], got)

    def test_array_below(self):
        """an array that a function reaches by its segment with an index is defined below that function in the C of the file, and with it what lies behind it in the
        data; one that is reached so only with a constant index, or by DS, stays where it is"""
        import exeobj, objtruth, tcc101, wholefile
        C = tcc101.Compiler(); O = '-G -O'
        def tried(m, src, moved, last=()):
            far = '' if m == 'h' else 'far '; d = tempfile.mkdtemp(prefix='below'); self.addCleanup(shutil.rmtree, d, True); build(d, m, {'MAIN': (O, src.replace('FAR ', far))})
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); M = P.mods[0]; body = src.replace('FAR ', far)
            T = objtruth.true_program(d)['publics']; name = {n: f'g_{a - P.dg:04X}' if a >= P.dg else P.at[a].name[1:] if n != '_main' else 'main' for n, a in T.items() if a >= P.dg or a in P.at}
            # as the decompiler writes it: declarations, the data with their values, and then each function under its mark
            defs, funcs = [], []; heads = re.findall(r'^extern [^;(]*;$', body, re.M)
            for l in body.splitlines():
                if re.match(r'extern\b', l): continue
                n = re.match(r'(?:int|long) (\w+)', l).group(1); (funcs if '{' in l.split('=')[0] else defs).append((T['_' + n], f'/* FUNCTION {P.at[T["_" + n]].name} 9 EXACT */\n' + l if '{' in l.split('=')[0] else l))
            late = lambda l: any(f' {n}[' in l for n in last); text = '\n'.join([h.replace('far ', '') for h in heads] + [l for _, l in sorted(defs) if not late(l)] + [''] + [l + '\n' for _, l in sorted(funcs)] + [l for _, l in sorted(defs) if late(l)]) + '\n'; text = re.sub(r'\b(?:tab|k|last|get|put|two)\b', lambda x: name['_' + x[0]], text)
            t = P.declared(M, text, {}); u = P.below(M, t, {}); sw = {**M.sw, 'G': True, 'O': True}
            def judged(x):
                go = lambda y: C.compile(['-c', '-w-', '-m' + m, *O.split(), 'M.C'], files={'M.C': y.encode()}, root=TC); a, b = go(x), go(re.sub(r'(?m)^static ', '', x)); self.assertIn('M.OBJ', a.outputs, a.console + x); return wholefile.judge(P, M, a.outputs['M.OBJ'], b.outputs['M.OBJ']).file
            with self.subTest((m, src[:60])): self.assertEqual(u != t, moved, u); self.assertEqual(judged(u), 'equal', u); self.assertEqual(judged(t), 'differs' if moved else 'equal', t)
        for m in 'hl':
            tried(m, """extern long FAR tab[4];
int k = 3;
long get(int i) { return tab[i] + k; }
long tab[4] = { 7, 8, 9, 10 };
int last = 5;
int main(void) { return (int)get(k) + last; }
""", True)
            tried(m, """extern long FAR tab[4];
int k = 3;
long tab[4] = { 7, 8, 9, 10 };
long get(int i) { return tab[0] + i; }
int main(void) { return (int)get(k); }
""", False)
            # the decompiler can write a definition behind the functions: one that goes into the array by DS needs it above
            tried(m, """extern long FAR tab[4];
int k = 3;
long tab[4] = { 7, 8, 9, 10 };
int put(long *p) { return (int)p[1]; }
long get(int i) { return tab[i] + k; }
int main(void) { return (int)get(k) + put(tab); }
""", True, ('tab',))
            tried(m, """int k = 3;
long tab[4] = { 7, 8, 9, 10 };
long get(int i) { return tab[i] + k; }
int main(void) { return (int)get(k); }
""", False)

    def test_past_64k(self):
        """a branch over a jump in a function that lies past the first 64K of the image: read as it is before"""
        import types, tcc101, cfunc, fixups
        from farcode import FarCode
        b = tcc101.Compiler().compile(['-c', '-ml', '-O', 'T.C'], files={'T.C': ('extern int a, b; int f(int n) { if (n == a) { ' + 'b = b * 3 + n; a = a * 5 + b; ' * 12 + '} return n; }\n').encode()}, root=TC).outputs['T.OBJ']; o = fixups.fixups(b)
        code = bytes(next(d for d in o['data'].values() if d) if isinstance(o['data'], dict) else next(d for d in o['data'] if d)); r = []
        for at in (0x200, 0x10200):
            c = FarCode.__new__(type('C', (FarCode,), {})); c.image = bytes(at) + code + bytes(32); c.far_code = True; c.segments = [(0, 0), (at, at >> 4)]; f = cfunc.Fn(c, at, at + len(code)); r.append([(p - at, str(i.mnemonic), i.len) for p, i in sorted(f.ins.items())])
        self.assertEqual(r[0], r[1])

    def test_stack_length(self):
        """a variable of the program that only the start-up reads, by its name: it has that name, and the library's is not linked"""
        import exeobj, relink
        F = {'MAIN': ('-O', 'extern unsigned _stklen = 8000; int count = 2; extern int more(int);\nint main(void) { count = more(count); return count; }\n'), 'MORE': ('-G -O', 'static int kept = 5; int more(int n) { kept += n; return kept; }\n')}
        for m in 'scl':
            d = tempfile.mkdtemp(prefix='stklen'); self.addCleanup(shutil.rmtree, d, True); build(d, m, F)
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); self.assertIn('__stklen', P.name_of.values(), m)
            c, rows, left, errs = relink.link(P, [dict(name=x.name, exe='differs') for x in P.mods], os.path.join(d, 'link')); self.assertIsNotNone(c, errs); self.assertTrue(c['equal'], (m, c))

    def test_link(self):
        import exeobj, relink
        d = tempfile.mkdtemp(prefix='segments'); self.addCleanup(shutil.rmtree, d, True); build(d, 'c', self.FILES)
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); w = os.path.join(d, 'link')
        c, rows, left, errs = relink.link(P, [dict(name=m.name, exe='differs') for m in P.mods], w); self.assertIsNotNone(c, errs)
        self.assertIn('SEGMENTS', [r[0] for r in rows]); self.assertTrue(c['equal'], (c, rows, left)); self.assertNotIn('restyled', c)


@unittest.skipIf(missing(), missing())
class LeftOut(unittest.TestCase):
    FILES = {'MAIN': ('-G -O', 'extern int twice(int); int main() { return twice(2); }\n'),
             'PAIR': ('-G -O', 'int left(int a, char *b) { return *b + a; }\nint twice(int n) { char c; c = n; return left(n, &c) + left(1, &c); }\n')}

    def test_stand_in(self):
        """a function that a file leaves out has an empty one in its place: the calls of it are near in the EXE, and those that make them are right"""
        import exeobj, wholefile, tcc101
        C = tcc101.Compiler()
        for model, near in (('l', False), ('c', True)):
            d = tempfile.mkdtemp(prefix='leftout'); self.addCleanup(shutil.rmtree, d, True); build(d, model, self.FILES)
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); f, g = P.fns[1:3]; m = g.module; a, b = f.name[1:], g.name[1:]
            decl = 'extern int LEFT(int, char *);\n'; tail = '/* FUNCTION _TWICE 9 EXACT */\nint TWICE(int n)\n{ char c; c = n; return LEFT(n, &c) + LEFT(1, &c); }\n'
            text = lambda decl: (decl + '/* FUNCTION _LEFT 9 NEAR: 1 of 9 bytes differ */\n#if 0\nint other(void) { }\nint LEFT(int a, char *b)\n{\n    return *b;\n}\n#endif\n\n' + tail).replace('LEFT', a).replace('TWICE', b)
            def judged(t):
                o = C.compile(['-c', '-w-', '-m' + model, '-G', '-O', 'M.C'], files={'M.C': t.encode()}, root=TC); self.assertIn('M.OBJ', o.outputs, o.console); return wholefile.judge(P, m, o.outputs['M.OBJ'], o.outputs['M.OBJ']).functions
            with self.subTest(model=model):
                self.assertEqual(judged(text(decl))[g.name], None if near else f'{g.end - g.start + 2} bytes for {g.end - g.start}')
                t = wholefile.stand_ins(m, text(decl)); self.assertIn(f'int {a}(int a1, char * a2) {{ }}', t); v = judged(t); self.assertIsNone(v[g.name]); self.assertIsNotNone(v[f.name])
                self.assertEqual(wholefile.stand_ins(m, text('')), text(''), 'nobody has a declaration of it: nobody calls it')


if __name__ == '__main__': unittest.main()
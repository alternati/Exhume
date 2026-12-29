"""What tools/relink.py links besides the files: small programs, each with one thing that TLINK does and that a link of
the recovered files alone would miss, are built by Turbo C++ 1.01 and TLINK, taken from their EXE and linked again with
the EXE's bytes. Equal is the only right result: nothing here is a file from its C. Then what judges and what controls
that link. As test_exeobj.py, it needs Turbo C++ 1.01 and a DOS to link in.

    .venv/bin/python -m unittest tools.tests.test_link
"""
import concurrent.futures as cf, json, os, re, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
from test_exeobj import missing, TC

TASM = os.path.join(os.environ.get('EXHUME_TASM') or os.path.join(os.path.dirname(TC), 'TASM'), 'TASM.EXE')
A = '#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n'; EMU = ['EMU.LIB', 'MATH{M}.LIB']
two = lambda a, b, **k: dict(files={'MAIN': ('-G -O', A + a), 'MORE': ('-O', A + b)}, **k)
ASM = "%s_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _twice\n_twice proc %s\n %s\n ret\n_twice endp\n_TEXT ends\n end\n"
MAIN = 'extern int more(int); int main(void) { return more(3); }\n'
PROGRAMS = {
    # rows of the start-up's tables, in a file with other data and in one without
    'startup': ('scl', two('extern int kept; extern int more(int); int main(void) { return more(kept); }\n', 'int kept = 3; void begin(void) { kept = 9; }\n#pragma startup begin\nvoid done(void) { kept = 0; puts("done"); }\n#pragma exit done 65\nint more(int n) { return n * kept; }\n')),
    # the relocations of the rows stand between the code's and the data's
    'constructor': ('l', dict(files={'MAIN': ('-P', '#include <iostream.h>\nclass box { public: int n; box(int k) { n = k; } virtual int get() { return n; } virtual ~box() { n = 0; } };\nbox global(4);\nint main() { box *p = new box(3); cout << p->get() << global.get(); delete p; return 0; }\n')})),
    # an object of the toolchain that is in no library, behind the program's files and before them
    'wildcards': ('sl', two('extern int more(int); int main(int argc, char **argv) { int i; for (i = 1; i < argc; i++) puts(argv[i]); return more(argc); }\n', 'static int k = 4; int more(int n) { return n + k++; }\n', after=['WILDARGS'])),
    'wildcards_first': ('c', two('extern int more(int); int main(int argc, char **argv) { return more(argc) + argv[0][0]; }\n', 'static int k = 4; int more(int n) { return n + k++; }\n', before=['WILDARGS'])),
    # a variable of the library that the program defines itself, beside another of its own
    'own_variable': ('c', two('extern int more(int); extern int _fmode; int main(void) { FILE *f = fopen("x", "w"); fputs("a", f); fclose(f); return more(_fmode); }\n', 'int _fmode = 0x8000; unsigned _heaplen = 4096; int more(int n) { return n + 1; }\n')),
    # a module of the library that has only data, and that only the program asks for, by a macro
    'only_data': ('sl', two('#include <ctype.h>\n' + MAIN, '#include <ctype.h>\nint more(int n) { return isalpha(n) + isdigit(n); }\n')),
    'few_bytes': ('sl', two('extern int _fmode, _wscroll; extern int more(int); int main(void) { _fmode = 3; _wscroll = 0; return more(2); }\n', 'static int k = 3; int more(int n) { return k += n; }\n')),
    # modules too short to look for, and one with the code of another
    'short': ('scl', two('#include <conio.h>\n#include <dir.h>\n#include <alloc.h>\nextern int more(int); int main(void) { while (!kbhit()) more(1); return coreleft() > 9; }\n', '#include <dos.h>\nstatic int k; int more(int n) { getdta(); return k += n + getpsp(); }\n')),
    'twins': ('sl', dict(files={'MAIN': ('-P', 'class box { public: int n; box(int k) { n = k; } int get() { return n; } };\nint main() { box *p = new box(3); int k = p->get(); delete p; return k; }\n')})),
    'same_code': ('cl', two('extern void _graphexit(int); extern int more(int); int main(void) { _graphexit(1); return more(3); }\n', 'extern void far *_graphgetmem(unsigned); int more(int n) { return n + (_graphgetmem(n) != 0); }\n')),
    'one_of_two': ('cl', two('extern void far *_graphgetmem(unsigned); extern int more(int); int main(void) { return more(3) + (_graphgetmem(5) != 0); }\n', 'int more(int n) { return n + 1; }\n')),
    # other languages' code in _TEXT: in large, where no C file is, calling one; and without a frame before the C files and behind them
    'text_in_large': ('l', dict(files={'MAIN': ('-G -O', A + 'extern int far twice(int); extern int more(int); int main(void) { return twice(4) + more(1); }\n'), 'TWICE': ('asm', ASM % ('extrn _more:far\n', 'far', 'mov ax,seg _more\n push ax\n call _more\n pop cx')), 'MORE': ('-O', A + 'static int k = 2; int more(int n) { puts("more"); return n + k; }\n')})),
    'no_frame_first': ('s', dict(files={'TWICE': ('asm', ASM % ('', 'near', 'mov bx,sp\n shl ax,cl')), 'MAIN': ('-G -O', A + 'extern int twice(int); int main(void) { return twice(4); }\n')})),
    'no_frame_last': ('c', dict(files={'MAIN': ('-G -O', A + 'extern int twice(int); int main(void) { return twice(4); }\n'), 'TWICE': ('asm', ASM % ('', 'near', 'mov bx,sp\n shl ax,cl'))})),
    # GRAPHICS.LIB: called far in the same segment, and its first module has only data
    'graphics': ('scl', two('#include <graphics.h>\nextern int more(int); int main(void) { int d = 0, m; initgraph(&d, &m, ""); line(1, 2, 3, 4); return more(1); }\n', '#include <graphics.h>\nint more(int n) { outtextxy(n, 3, "text"); circle(5, 5, n); closegraph(); return n; }\n', libs=['GRAPHICS.LIB'])),
    # far variables; behind the emulator's code; and one that nothing names, before one that only data name
    'far_data': ('scl', two('extern int far big[]; extern int more(int); int main(void) { big[3] = 4; return more(big[2]); }\n', 'int far big[2000]; int far some[3] = { 1, 2, 3 }; int more(int n) { return big[n] + some[n]; }\n')),
    'far_floats': ('sl', two('extern double far big[]; extern double more(double); int main(void) { big[3] = 4; return (int)more(big[2]); }\n', '#include <math.h>\ndouble far big[200]; char far *far names[2] = { "one", "two" }; double more(double n) { puts(names[1]); return big[1] + sqrt(n); }\n', libs=EMU)),
    'far_unnamed': ('cl', two(MAIN, 'int far unused[100]; int far some[3] = { 1, 2, 3 }; int far *far at = &some[1]; int more(int n) { return *at + n; }\n')),
    # the image holds the uninitialised data
    'debugger': ('s', two(MAIN, 'int kept = 2; int more(int n) { return n + kept; }\n', link='/c /m /s /v')),
}


def make(d, model, p):
    import tcc101
    C = tcc101.Compiler(); M = model.upper(); objs = list(p['files'])
    for n, (o, s) in p['files'].items():
        if o == 'asm': open(os.path.join(d, n + '.ASM'), 'w', newline='').write(s.replace('\n', '\r\n')); continue
        r = C.compile(['-c', '-w-', '-m' + model, *o.split(), n + '.C'], files={n + '.C': s.encode()}, root=TC); b = r.outputs.get(n + '.OBJ')
        if not b: raise AssertionError(f'{n}: {r.console}')
        open(os.path.join(d, n + '.OBJ'), 'wb').write(b)
    L = ['C0' + M, *p.get('before', []), *objs, *p.get('after', [])]
    open(os.path.join(d, 'L.RSP'), 'w', newline='').write(f"{p.get('link', '/c /m /s')} {' '.join(L)}\r\nP.EXE\r\nP.MAP\r\n{' '.join(x.format(M=M) for x in [*p.get('libs', []), 'C{M}.LIB'])}\r\n")
    cmd = ['node', os.path.join(TOOLS, 'dosrun.mjs'), d, '-t', '120', '--stage', TC]
    asm = [n for n in objs if p['files'][n][0] == 'asm']
    if asm and not os.path.exists(TASM): raise unittest.SkipTest('no TASM in ' + TASM)
    for n in objs: cmd += ['-f', os.path.join(d, n + ('.ASM' if n in asm else '.OBJ'))]
    for n in asm: cmd += ['--stage', os.path.dirname(TASM), '-c', f'TASM /ml {n}.ASM', '-o', n + '.OBJ']
    r = subprocess.run(cmd + ['-f', os.path.join(d, 'L.RSP'), '-c', 'TLINK @L.RSP', '-o', 'P.EXE', '-O', 'P.MAP'], capture_output=True, text=True)
    if not os.path.exists(os.path.join(d, 'P.EXE')): raise unittest.SkipTest('no DOS to link in: ' + (r.stdout + r.stderr)[-200:])
    open(os.path.join(d, 'exhume.toml'), 'w').write(f'[project]\nname = "P"\nroot = "."\nbuild = "build"\n[binary]\nexe = "P.EXE"\n[toolchain]\nprofile = "borland-tc101"\nhome = "{TC}"\nstage = ["{TC}"]\nnative = "tcc101"\nc_opts = "-m{model}"\n')


def again(d):
    """(program, comparison, errors) of the EXE in d linked again with everything copied"""
    import exeobj, relink
    P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write()
    c, rows, left, errs = relink.link(P, [dict(name=m.name, exe='differs') for m in P.mods], os.path.join(d, 'link')); return P, c, errs


def one(job):
    name, model = job; d = tempfile.mkdtemp(prefix='link')
    try:
        make(d, model, PROGRAMS[name][1]); P, c, errs = again(d); return f'{name} {model}', c, errs
    except unittest.SkipTest as x: return f'{name} {model}', 'skip', str(x)
    except (Exception, SystemExit) as x: return f'{name} {model}', None, repr(x)
    finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Link(unittest.TestCase):
    def temp(self): d = tempfile.mkdtemp(prefix='link'); self.addCleanup(shutil.rmtree, d, True); return d

    def test_programs(self):
        with cf.ProcessPoolExecutor(min(6, os.cpu_count() or 1)) as ex: got = list(ex.map(one, [(n, m) for n, (models, _) in PROGRAMS.items() for m in models]))
        for name, c, errs in got:
            with self.subTest(name):
                if c == 'skip': self.skipTest(errs)
                self.assertIsNotNone(c, errs)
                # behind the image of one linked for the debugger is what only its compiler's objects have
                self.assertEqual((c['differ'], c['header'], c['relocations'], c['equal']), ({}, [], 'the same', not name.startswith('debugger')), name); self.assertEqual(bool(c['behind']), name.startswith('debugger'))

    def test_frame(self):
        """near code that takes another file's function for an array: the object counts its address from DGROUP. It is
        judged by that frame, and is not equal"""
        import types, exeobj, tcc101, wholefile
        d = self.temp(); F = {'MAIN': ('-G -O', A + 'extern int more(int); int main(void) { int (*f)(int) = more; return (*f)(1); }\n'), 'MORE': ('-O', 'static int gap[9]; int *back(int n) { return &gap[n - 4]; }\nint more(int n) { return n + 1; }\n')}
        make(d, 's', dict(files=F)); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); C = tcc101.Compiler(); m = P.mods[0]; more = P.fns[-1].name[1:]
        def judged(decl, use):
            t = f'{decl} int main(void) {{ int (*f)(int) = {use}; return (*f)(1); }}\n'; b = C.compile(['-c', '-w-', '-ms', '-G', '-O', 'M.C'], files={'M.C': t.encode()}, root=TC).outputs['M.OBJ']; return wholefile.judge(P, m, b, b)
        self.assertIsNone(judged(f'extern int {more}(int);', more).functions['_main'])
        v = judged(f'extern char {more}[];', f'(int (*)(int)){more}'); self.assertEqual(v.file, 'differs'); self.assertTrue(v.functions['_main'], v)
        # a place before a variable is no such thing: what the bytes hold is added in 16 bits
        k = next(m for m in P.mods if P.fns[-1] in m.fns); p = wholefile.Placed(P, k, open(os.path.join(P.out, 'objects', k.name + '.OBJ'), 'rb').read()); self.assertEqual(p.resolve(p.code, False)[2], [])

    def test_mended(self):
        """what the linker cannot do with one file or one name is given to it otherwise, counted, and the rest is linked"""
        import exeobj, relink, fixups, objasm, objwrite
        from unittest import mock
        d = self.temp(); make(d, 's', PROGRAMS['startup'][1]); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); a, m = P.mods[:2]; os.makedirs(os.path.join(P.out, 'files')); was = relink.copied
        def changed(b, name):
            o = fixups.fixups(b); segs, body, fx = objasm.parts(o, b); return objasm.write(o, b, objasm.full(segs, body), fx, [name if n == o['ext'][1] else n for n in o['ext'][1:]], objasm.order(o))
        def linked(right=(), **k):
            P.mends = None; p = os.path.join(P.out, 'mended.json'); os.path.exists(p) and os.unlink(p)
            with mock.patch.object(relink, 'copied', k.get('copied', was)): c, rows, left, errs = relink.link(P, [dict(name=q.name, exe='equal' if q.name in right else 'differs') for q in P.mods], os.path.join(d, 'link'))
            self.assertIsNotNone(c, errs); again = json.load(open(p)) if os.path.exists(p) else {}; return c, P.mends, again
        c, M, again = linked(); self.assertTrue(c['equal']); self.assertEqual((M.count(), again), (0, {}))
        # the C of a file names what is nowhere: its bytes are copied, and the EXE is the same
        open(os.path.join(P.out, 'files', a.name + '.OBJ'), 'wb').write(changed(open(os.path.join(P.out, 'objects', a.name + '.OBJ'), 'rb').read(), '_nowhere'))
        c, M, again = linked([a.name]); self.assertTrue(c['equal']); self.assertEqual(list(M.copies), [a.name]); self.assertIn('_nowhere', M.say()[0]); self.assertEqual(list(again['copies']), [a.name])
        # a copy does: the name is a number, and only what has it can differ
        c, M, _ = linked(copied=lambda P, q, w: changed(was(P, q, w), '_nowhere') if q is a else was(P, q, w)); self.assertEqual(list(M.names), ['_nowhere']); self.assertLessEqual(c['differ'].keys(), {a.name})
        # two objects define a name
        n = m.fns[0].name.encode(); two = objwrite.make_record(0x90, bytes([0, 1, len(n)]) + n + b'\0\0\0')
        c, M, _ = linked(copied=lambda P, q, w: was(P, q, w)[:-5] + two + was(P, q, w)[-5:] if q is a else was(P, q, w)); self.assertTrue(c['equal'], c); self.assertEqual([x[1] for x in M.twice], [n.decode()])
        # an object that can not be made with its names
        def fails(P, q, w):
            if q is a: raise KeyError('not foreseen')
            return was(P, q, w)
        c, M, _ = linked(copied=fails); self.assertIn(a.name, M.numbers); self.assertLessEqual(c['differ'].keys(), {a.name})
        # and the EXE's numbers in the place of every name, in every copy
        with mock.patch.object(relink.Mends, 'learn', lambda *a: False):
            P.mends = relink.Mends(os.path.join(d, 'none')); P.mends.numbers = {q.name: 'forced' for q in P.mods}; self.assertTrue(relink.link(P, [dict(name=q.name, exe='differs') for q in P.mods], os.path.join(d, 'link'))[0]['equal'])

    def test_control(self):
        """a change that lies at a byte which differed already, and one that makes the link less different"""
        import relink
        d = self.temp()
        def exe(name, body): os.makedirs(os.path.join(d, name, 'run')); open(os.path.join(d, name, 'run', 'PROG.EXE'), 'wb').write(b'MZ' + (32 + len(body)).to_bytes(2, 'little') + b'\1\0\0\0\2\0' + bytes(14) + b'\x1c\0' + bytes(6) + body)
        exe('all', b'abcdef'); exe('same', b'abcdef'); exe('one', b'abXdef'); exe('longer', b'abcdefgh'); at = lambda n: os.path.join(d, n)
        self.assertEqual([relink.changed(at('all'), at(n)) for n in ('same', 'one', 'longer')], [0, 1, 2])

    def test_order_of_names(self):
        """the objects of a link are the same whatever the order of Python's sets"""
        import hashlib
        d = self.temp(); make(d, 'c', PROGRAMS['startup'][1]); got = []
        code = 'import sys, os; sys.path.insert(0, sys.argv[2]); import exeobj, relink; d = sys.argv[1]; P = exeobj.Program(d + "/exhume.toml", sys.argv[3]).analyse(); P.write(); os.makedirs(sys.argv[3] + "/l"); relink.plan(P, [dict(name=m.name, exe="differs") for m in P.mods], sys.argv[3] + "/l")'
        for seed in '1234':
            w = os.path.join(d, 'r' + seed); r = subprocess.run([sys.executable, '-c', code, d, TOOLS, w], env={**os.environ, 'PYTHONHASHSEED': seed}, capture_output=True, text=True); self.assertEqual(r.returncode, 0, r.stderr[-500:])
            got.append({n: hashlib.sha1(open(os.path.join(w, 'l', n), 'rb').read()).hexdigest() for n in sorted(os.listdir(os.path.join(w, 'l')))})
        self.assertTrue(got[0]); self.assertEqual(got[1:], got[:1] * 3)

    def test_new_names(self):
        """variables with another name in the files' C: the copied objects have it, those of objects/ do not"""
        import exeobj, fixups, relink
        d = self.temp(); make(d, 's', PROGRAMS['startup'][1]); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write()
        old = next(n for n in P.name_of.values() if n.startswith('_g_')); P.rename({old: old + '_zz'}); w = os.path.join(d, 'link')
        c, rows, left, errs = relink.link(P, [dict(name=m.name, exe='differs') for m in P.mods], w); self.assertIsNotNone(c, errs); self.assertTrue(c['equal'], c)
        pubs = lambda q: {n for m in P.mods for n in fixups.fixups(open(os.path.join(q, m.name + '.OBJ'), 'rb').read())['pubs']}
        self.assertIn(old + '_zz', pubs(w)); self.assertNotIn(old, pubs(w)); self.assertIn(old, pubs(os.path.join(P.out, 'objects')))

    def test_filler(self):
        """bytes of _BSS that nothing names have the decompiler's name for their place, with letters for its order"""
        import wholefile
        at = lambda n: (m := wholefile.PLACE.match(n)) and (m.group(1), int(m.group(2), 16))
        self.assertEqual([at(n) for n in ('_bss_10', '_g_bss_3f1_aaaava', 'a_bss_a1a', 'bss_2_gf', '_data_1c', '_g_1234', '_bss_10x', '_g_1234_aa')], [('bss', 0x10), ('bss', 0x3F1), ('bss', 0xA1A), ('bss', 2), ('data', 0x1C), None, None, None])

    def test_headers(self):
        """a toolchain with its headers loose beside TCC.EXE: they are found in INCLUDE, and those of <sys/...> below"""
        import includes, tcc101
        d = self.temp(); root = includes.root(TC, d); t = '#include <stdio.h>\n#include <sys/stat.h>\nint f(struct stat *s) { return s->st_mode + EOF; }\n'
        r = tcc101.Compiler().compile(['-c', '-w-', *includes.flags(t), '-ms', 'T.C'], files={'T.C': t.encode()}, root=root); self.assertIn('T.OBJ', r.outputs, r.console); self.assertEqual(includes.flags('int f(void) { return 1; }\n'), [])

    def test_strings_with_controls(self):
        """a string with control characters that code only points to is in the list for the decompiler, and so is one that code reads a letter of"""
        import exeobj
        d = self.temp(); make(d, 's', dict(files={'FIRST': ('-O', '#include <string.h>\nstatic int seen; char *s; extern void second(char *);\nvoid first(char *b) { if (!strcmp(b, "none")) seen = 3; if (!memcmp(b, "\\037\\213", 2)) seen = 1; s = strchr(b, "-"[0]); if (strcmp(b, "gz")) s = "xz"; }\nint main(void) { first("some text"); second("other text"); return seen; }\n'), 'NEXT': ('-G', 'static int here = 7; extern char *s;\nvoid second(char *b) { s = here ? b : "none"; here += 2; }\n')}))
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write(); at = P.ds.index(b'\x1f\x8b\0')
        L = {int(x) + k.data[0] for k in P.mods for x in open(os.path.join(P.out, 'objects', k.name + '.strings'))}; self.assertIn(at, L); self.assertNotIn(at, P.name_of)
        minus = P.ds.index(b'-\0', at); self.assertNotIn(minus, P.name_of); self.assertIn(minus, L)


if __name__ == '__main__': unittest.main()

"""[toolchain] native = "tcc101": Turbo C++ 1.01 compiled in-process by the tc101 port's library
(tools/tcc101.py, tools/build.py's build_native, permute.py --compiler tcc101).

The first class needs nothing installed: which sources go in-process, and that with native
unset nothing does. The second needs the port's library (TCC101_LIB, or borland-reborn's
tc101/port/build beside this checkout) and Turbo C++ 1.01 (EXHUME_TC, default
<Exhume>/toolchain/borland-tc101/TC); it is skipped without them, and says which is missing.
Its DOS comparison also needs node and emu2 (sh tools/setup-emu2.sh).

    .venv/bin/python -m unittest tools.tests.test_tcc101
"""
import os, sys, shutil, tempfile, subprocess, unittest
from pathlib import Path
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXHUME = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
TC = os.environ.get('EXHUME_TC') or os.path.join(EXHUME, 'toolchain', 'borland-tc101', 'TC')

SOURCE = r"""/* target: T */
/* opts: -mc -G -O */
int table[8];

int sum(int n)
{
    register int i;
    int s = 0;
    for (i = 0; i < n; i++)
        s += table[i] * 3;
    return s;
}

int pick(int a, int b)
{
    int x, y;
    x = a + b;
    y = a - b;
    return x > y ? x : y;
}
"""


def library():
    """the tc101 port's library, or None"""
    import tcc101
    try:
        return tcc101.default_library()
    except SystemExit:
        return None


def project(root, native=None, profile='borland-tc101', extra=''):
    """a project in root with SOURCE as src/T.C (and an assembly source), configured with native"""
    os.makedirs(os.path.join(root, 'src'), exist_ok=True)
    with open(os.path.join(root, 'src', 'T.C'), 'w') as f: f.write(SOURCE)
    with open(os.path.join(root, 'src', 'A.ASM'), 'w') as f: f.write('; /* target: A */\nend\n')
    with open(os.path.join(root, 'src', 'O.C'), 'w') as f: f.write('/* target: O */\n/* compiler: OLD */\nint o;\n')
    path = os.path.join(root, 'exhume.toml')
    with open(path, 'w') as f:
        f.write(f'[project]\nname = "T"\nroot = "{root}"\n[toolchain]\nprofile = "{profile}"\n'
                f'home = "{TC}"\nstage = ["{TC}"]\n'
                + (f'native = "{native}"\n' if native else '')
                + '[toolchain.compilers.OLD]\nstage = []\nc_command = "TCC {opts} {file}"\n' + extra)
    return path


class Selection(unittest.TestCase):
    """which sources build.py gives the native compiler; no library needed"""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {k: os.environ.pop(k) for k in ('EXHUME_NATIVE',) if k in os.environ}

    def tearDown(self):
        os.environ.update(self.env)
        self.tmp.cleanup()

    def cfg(self, native=None, profile='borland-tc101'):
        import config
        # config.load caches by path: a fresh one each time
        self.n = getattr(self, 'n', 0) + 1
        return config.Config(project(self.tmp.name, native, profile))

    def src(self, name):
        return os.path.join(self.tmp.name, 'src', name)

    def test_unset_compiles_nothing_in_process(self):
        import build
        cfg = self.cfg()
        self.assertIsNone(cfg.native)
        for s in ('T.C', 'A.ASM', 'O.C'):
            self.assertFalse(build.native_wanted(cfg, self.src(s)), s)

    def test_tcc101_takes_the_default_compilers_c_sources(self):
        import build
        cfg = self.cfg('tcc101')
        self.assertTrue(build.native_wanted(cfg, self.src('T.C')))
        self.assertFalse(build.native_wanted(cfg, self.src('A.ASM')))     # TASM: DOS
        self.assertFalse(build.native_wanted(cfg, self.src('O.C')))       # another compiler: DOS
        self.assertEqual(build.native_module(cfg).NAME, 'tcc101')

    def test_tcc101_only_on_a_turbo_c_profile(self):
        import build
        self.assertFalse(build.native_wanted(self.cfg('tcc101', 'borland-bc20'), self.src('T.C')))
        self.assertFalse(build.native_wanted(self.cfg('bcc20', 'borland-tc101'), self.src('T.C')))

    def test_environment_wins(self):
        import build
        os.environ['EXHUME_NATIVE'] = 'tcc101'
        self.assertTrue(build.native_wanted(self.cfg(), self.src('T.C')))
        os.environ['EXHUME_NATIVE'] = '0'
        self.assertFalse(build.native_wanted(self.cfg('tcc101'), self.src('T.C')))
        del os.environ['EXHUME_NATIVE']

    def test_unknown_native_is_refused(self):
        import build
        cfg = self.cfg('gcc')
        with self.assertRaises(SystemExit):
            build.native_module(cfg)

    def test_library_not_found_says_how_to_name_it(self):
        import tcc101
        old = os.environ.pop('TCC101_LIB', None)
        try:
            os.environ['TCC101_LIB'] = os.path.join(self.tmp.name, 'none.so')
            self.assertEqual(str(tcc101.default_library()), os.environ['TCC101_LIB'])
        finally:
            if old is None: os.environ.pop('TCC101_LIB', None)
            else: os.environ['TCC101_LIB'] = old


LIB = library()
HAVE_TC = os.path.isfile(os.path.join(TC, 'TCC.EXE'))


@unittest.skipUnless(LIB and HAVE_TC, ('the tc101 port\'s library (TCC101_LIB) not found' if not LIB else '')
                     + ('; ' if not LIB and not HAVE_TC else '') + ('Turbo C++ 1.01 (EXHUME_TC) not found' if not HAVE_TC else ''))
class WithLibrary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {k: os.environ.pop(k) for k in ('EXHUME_NATIVE',) if k in os.environ}

    def tearDown(self):
        os.environ.update(self.env)
        self.tmp.cleanup()

    def build(self, native):
        """build.py on src/T.C with native set or not; (object bytes, sources compiled in-process)"""
        import config, build
        root = os.path.join(self.tmp.name, native or 'dos')
        cfg = config.Config(project(root, native))
        res = build.build(cfg, [os.path.join(root, 'src', 'T.C')])
        self.assertTrue(res['T'][0], res)
        return Path(cfg.obj('T')).read_bytes(), build.last_in_process

    def test_compiler(self):
        import tcc101
        r = tcc101.Compiler().compile(['-c', '-mc', '-O', 'T.C'], files={'T.C': SOURCE.encode()}, root=TC)
        self.assertEqual(r.status, 0, r.console)
        self.assertIn('T.OBJ', r.outputs)
        self.assertEqual(r.outputs['T.OBJ'][:1], b'\x80')                 # an OMF THEADR

    def test_explain(self):
        import tcc101
        r = tcc101.Compiler().compile(['-c', '-mc', '-O', 'T.C'], files={'T.C': SOURCE.encode()}, root=TC, explain=True)
        self.assertTrue(r.explain, 'no explanation lines')

    @unittest.skipUnless(shutil.which('node') and os.path.exists(os.path.join(TOOLS, 'emu2', 'emu2')), 'node or emu2 not found')
    def test_build_same_object_as_dos(self):
        native, n = self.build('tcc101')
        self.assertEqual(n, 1)                      # T.C went in-process
        dos, m = self.build(None)
        self.assertEqual(m, 0)
        # the objects differ only in the dependency comment's time stamp (OMF COMENT A0 E9)
        import omf
        strip = lambda b: [r for r in omf.records(b) if not (r[0] == 0x88 and r[1][1:2] == b'\xe9')]
        self.assertEqual(strip(native), strip(dos))

    def test_permuter_finds_the_declaration_order(self):
        # pick() compiled from its locals declared y, x; the permuter is given x, y swapped back
        import tcc101
        target = SOURCE
        spoiled = SOURCE.replace('    int x, y;\n    x = a + b;\n    y = a - b;', '    int y, x;\n    x = a + b;\n    y = a - b;')
        r = tcc101.Compiler().compile(['-c', '-mc', '-G', '-O', 'T.C'], files={'T.C': spoiled.encode()}, root=TC)
        self.assertEqual(r.status, 0, r.console)
        same = tcc101.Compiler().compile(['-c', '-mc', '-G', '-O', 'T.C'], files={'T.C': target.encode()}, root=TC)
        if r.outputs['T.OBJ'] == same.outputs['T.OBJ']:
            self.skipTest('the declaration order does not change pick() under this compiler')
        tobj = os.path.join(self.tmp.name, 'T.OBJ'); Path(tobj).write_bytes(r.outputs['T.OBJ'])
        src = os.path.join(self.tmp.name, 'T.C'); Path(src).write_text(target)
        out = os.path.join(self.tmp.name, 'BEST.C')
        p = subprocess.run([sys.executable, os.path.join(TOOLS, 'permute.py'), src, 'pick', '--target-obj', tobj,
                            '--compiler', 'tcc101', '--opts', '-mc -G -O', '--root', TC, '--jobs', '2',
                            '--iterations', '400', '--seed', '1', '--out', out],
                           capture_output=True, text=True, timeout=600)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:] + p.stderr[-2000:])
        self.assertIn('match', p.stdout)
        self.assertNotIn('start: score 0', p.stdout)                      # it had something to find
        self.assertIn('int y, x;', Path(out).read_text())


if __name__ == '__main__':
    unittest.main()

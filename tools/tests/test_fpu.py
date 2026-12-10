"""Floating point under Turbo C++ 1.01: one small source, compiled once (-f and -f87 write the
same object), linked twice with TLINK, with EMU.LIB (the emulator) and with FP87.LIB (real
8087 instructions), each EXE then matched and verified as a project's original with
[toolchain] fpu set right and set wrong (tools/fpu.py).

Needs the toolchain (profiles/borland-tc101/setup-tc.sh; EXHUME_TC names its TC directory,
default <Exhume>/toolchain/borland-tc101/TC), node and a DOS for tools/dosrun.mjs (emu2 by
default: sh tools/setup-emu2.sh). Skipped without them.

    .venv/bin/python -m unittest tools.tests.test_fpu
"""
import os, re, sys, shutil, tempfile, subprocess, unittest
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXHUME = os.path.dirname(TOOLS)
TC = os.environ.get('EXHUME_TC') or os.path.join(EXHUME, 'toolchain', 'borland-tc101', 'TC')

SOURCE = r"""/* target: FL */
/* opts: -mc */
double scale;
float tab[4];

double mul(double a, int n)
{
    return a * n + scale;
}

int trunc4(float x)
{
    tab[1] = x;
    return (int)(tab[1] * 4.0f);
}

int main(void)
{
    scale = 0.5;
    return trunc4((float)mul(1.5, 3));
}
"""
FUNCS = ['mul', 'trunc4', 'main']


def dosrun(d, files, cmd, outs):
    args = ['node', os.path.join(TOOLS, 'dosrun.mjs'), d, '-t', '300', '--stage', TC]
    for f in files: args += ['-f', f]
    args += ['-c', cmd]
    for o in outs: args += ['-o', o]
    subprocess.run(args, capture_output=True, text=True, env=dict(os.environ, EXHUME_DOS=os.environ.get('EXHUME_DOS', 'emu2')))
    for o in outs:
        if not os.path.exists(os.path.join(d, o)): raise RuntimeError(f'{cmd}: no {o} (see {d}/RUN.LOG)')


def read_map(path):
    """FL's code (offset, length) in _TEXT, DGROUP's paragraph, and the publics {name: (seg, off)}."""
    text = open(path, encoding='latin1').read()
    m = re.search(r'^\s*0000:([0-9A-F]{4}) ([0-9A-F]{4}) C=CODE\s+S=_TEXT\s+G=\S+\s+M=fl\.c', text, re.M)
    dg = re.search(r'^\s*([0-9A-F]{4}):0000 [0-9A-F]{4} C=DATA\s+S=_DATA\s+G=DGROUP', text, re.M)
    pubs = {n: (int(s, 16), int(o, 16)) for s, o, n in re.findall(r'^\s*([0-9A-F]{4}):([0-9A-F]{4}) (?:idle |Abs  |     )\s*(\S+)$', text, re.M)}
    return int(m.group(1), 16), int(m.group(2), 16), int(dg.group(1), 16), pubs


@unittest.skipUnless(os.path.isfile(os.path.join(TC, 'TCC.EXE')) and os.path.isfile(os.path.join(TC, 'FP87.LIB'))
                     and shutil.which('node'), 'Turbo C++ 1.01 (EXHUME_TC) or node not found')
class FloatingPoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(); r = cls.tmp.name
        src = os.path.join(r, 'FL.C')
        with open(src, 'w') as f: f.write(SOURCE)
        cls.exe = {}
        for lib in ('EMU', 'FP87'):
            d = os.path.join(r, lib); os.mkdir(d)
            dosrun(d, [src], 'TCC -mc -c FL.C', ['FL.OBJ'])
            with open(os.path.join(d, 'LINK.RSP'), 'w', newline='') as f:
                f.write(f'/c /m /s C0C FL\r\nFL.EXE\r\nFL.MAP\r\n{lib} MATHC CC\r\n')
            dosrun(d, [os.path.join(d, 'FL.OBJ'), os.path.join(d, 'LINK.RSP')], 'TLINK @LINK.RSP', ['FL.EXE', 'FL.MAP'])
            cls.exe[lib] = d

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def project(self, lib, fpu):
        """A project whose original is the EXE linked with lib, configured with fpu (None: unset)."""
        d = self.exe[lib]
        off, size, dg, pubs = read_map(os.path.join(d, 'FL.MAP'))
        p = tempfile.mkdtemp(dir=self.tmp.name)
        for sub in ('src', 'targets', 'map'): os.mkdir(os.path.join(p, sub))
        with open(os.path.join(p, 'src', 'FL.C'), 'w') as f: f.write(SOURCE)
        hdr = int.from_bytes(open(os.path.join(d, 'FL.EXE'), 'rb').read()[8:10], 'little') * 16
        starts = sorted((pubs['_' + n][1] - off, n) for n in FUNCS)
        rows = [f'{n}\t{n}\t{s:#x}\t{(starts[k + 1][0] if k + 1 < len(starts) else size) - s:#x}' for k, (s, n) in enumerate(starts)]
        with open(os.path.join(p, 'targets', 'FL.tsv'), 'w') as f:
            f.write(f'# segment FL base {hdr + off:#x} size {size:#x} org {off:#x}\n' + '\n'.join(rows) + '\n')
        def addr(n):
            s, o = pubs[n]
            return f'DS:{(s - dg) * 16 + o:04X}' if s >= dg else f'{s:04X}:{o:04X}'
        with open(os.path.join(p, 'symbols.tsv'), 'w') as f:
            f.write('# name\taddress\tname source\n')
            for n in ['N_FTOL@', '_scale', '_tab'] + ['_' + n for n in FUNCS]:
                f.write(f'{n}\t{addr(n)}\toriginal\n')
        with open(os.path.join(p, 'exhume.toml'), 'w') as f:
            f.write(f'[project]\nname = "FL"\nroot = "{p}"\n[binary]\nexe = "{d}/FL.EXE"\ndgroup_para = {dg:#x}\n'
                    f'[toolchain]\nprofile = "borland-tc101"\nhome = "{TC}"\nstage = ["{TC}"]\n'
                    f'dos = "{os.environ.get("EXHUME_DOS", "emu2")}"\n' + (f'fpu = "{fpu}"\n' if fpu else ''))
        return p

    def run_tool(self, p, tool, *args):
        r = subprocess.run([sys.executable, os.path.join(TOOLS, tool), '--config', os.path.join(p, 'exhume.toml'), *args],
                           cwd=p, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def check(self, lib, fpu):
        p = self.project(lib, fpu)
        mrc, mout = self.run_tool(p, 'match.py', 'src/FL.C')
        vrc, vout = self.run_tool(p, 'verify.py', 'src/FL.C')
        return mrc, mout, vrc, vout

    def test_emulator(self):
        # EMU.LIB, Turbo C's default: matches and verifies with fpu unset, as before
        mrc, mout, vrc, vout = self.check('EMU', None)
        self.assertIn('WHOLE SEGMENT MATCHES', mout, mout)
        self.assertEqual(vrc, 0, vout); self.assertNotIn('PROBLEM', vout)
        self.assertIn('14 floating-point fixups checked (the emulator (EMU.LIB))', vout)

    def test_fp87(self):
        # FP87.LIB: every FIxRQQ is 0; with fpu = "8087" it matches and verifies
        mrc, mout, vrc, vout = self.check('FP87', '8087')
        self.assertIn('WHOLE SEGMENT MATCHES', mout, mout)
        self.assertEqual(vrc, 0, vout); self.assertNotIn('PROBLEM', vout)
        self.assertIn('14 floating-point fixups checked (real 8087 instructions (FP87.LIB))', vout)

    def test_fp87_set_wrong(self):
        # the same EXE with the emulator's values: no match, and both tools name the setting
        mrc, mout, vrc, vout = self.check('FP87', None)
        self.assertNotIn('WHOLE SEGMENT MATCHES', mout)
        self.assertIn('fpu = "8087"', mout)
        self.assertNotEqual(vrc, 0, vout)
        self.assertRegex(vout, r'PROBLEM \+[0-9A-F]+: FI[DW]RQQ adds 0000, the value of real 8087 instructions')

    def test_emulator_set_wrong(self):
        mrc, mout, vrc, vout = self.check('EMU', '8087')
        self.assertNotIn('WHOLE SEGMENT MATCHES', mout)
        self.assertIn('fpu = "emulator"', mout)
        self.assertNotEqual(vrc, 0, vout)
        self.assertRegex(vout, r'PROBLEM \+[0-9A-F]+: FIDRQQ adds 5C32, the value of the emulator')


if __name__ == '__main__':
    unittest.main()

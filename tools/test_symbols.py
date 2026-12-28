"""The two spellings of an address in DGROUP, DS:x and PPPP:x with DGROUP's paragraph, in symbols.tsv: the same variable for
verify.py and gate.py, and nothing else is. The object and the EXE are made here, so no compiler and no game.

    python3 -m unittest tools.test_symbols"""
import contextlib, importlib.util, io, os, struct, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config, gate, verify

HEAD = '# name\taddress\tname source\n'
CODE = b'\xB8\x04\x00\xC3'                      # mov ax,offset _a; ret, with _a at DGROUP:0004


def exe():
    """a header of two paragraphs, the code at paragraph 0, DGROUP at paragraph 1"""
    image = CODE.ljust(16, b'\0') + bytes(16)
    return struct.pack('<2s13H', b'MZ', 32 + len(image), 1, 0, 2, 0, 0xFFFF, 1, 64, 0, 0, 0, 28, 0).ljust(32, b'\0') + image


def obj():
    """extern int far a; its offset alone is used, framed by the target, as Turbo C writes it"""
    rec = lambda t, b: (lambda r: r + bytes([-sum(r) & 255]))(bytes([t]) + struct.pack('<H', len(b) + 1) + b)
    name = lambda s: bytes([len(s)]) + s
    return (rec(0x80, name(b'T.C')) + rec(0x96, name(b'') + name(b'_TEXT') + name(b'CODE')) + rec(0x98, b'\x28\x04\x00\x02\x03\x01')
            + rec(0x8C, name(b'_a') + b'\0') + rec(0x90, b'\0\x01' + name(b'_f') + b'\0\0\0')
            + rec(0xA0, b'\x01\0\0\xB8\0\0\xC3') + rec(0x9C, b'\xC4\x01\x56\x01') + rec(0x8A, b'\0'))


class Symbols(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.d = t.name
        self.put('P.EXE', exe()); self.put('T.OBJ', obj()); self.put('src/T.C', b'/* target: T */\n'); self.put('build/check/x', b'')
        self.put('targets/T.tsv', b'# segment T base 0x20 size 0x4\nf\t_f\t0000\t4\n')
        self.put('exhume.toml', b'[binary]\nexe = "P.EXE"\ndgroup_para = 1\n[toolchain]\nprofile = "borland-tc101"\n')
        self.cfg = config.load(os.path.join(self.d, 'exhume.toml')); verify.CFG = self.cfg

    def put(self, name, data):
        p = os.path.join(self.d, name); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f: f.write(data)

    def table(self, *rows):
        self.put('symbols.tsv', (HEAD + ''.join(f'{n}\t{a}\tprovisional\n' for n, a in rows)).encode())

    def update(self, name, address, write=False):
        problems = []
        with contextlib.redirect_stdout(io.StringIO()): verify.update({name: (address, None)}, {}, problems, write)
        return problems

    def test_load(self):
        """only DGROUP's own paragraph is another spelling of DS"""
        self.table(('_a', '0001:0004'), ('_b', 'DS:0006'), ('_c', '0000:0004'), ('_d', '0002:0004'))
        self.assertEqual({n: v for n, (v, _) in self.cfg.load_symbols().items()}, {'_a': 'DS:0004', '_b': 'DS:0006', '_c': '0000:0004', '_d': '0002:0004'})

    def test_no_dgroup(self):
        """a project that does not name DGROUP keeps what it wrote"""
        self.table(('_a', '0001:0004'))
        with mock.patch.object(self.cfg, 'dgroup_para', None): self.assertEqual(self.cfg.load_symbols()['_a'][0], '0001:0004')

    def test_reference(self):
        self.table(('_a', '0001:0004')); self.assertEqual(self.update('_a', ('DS', 4)), [])
        self.table(('_a', 'DS:0004')); self.assertEqual(self.update('_a', ('DS', 4)), [])

    def test_other_address(self):
        """another offset, another paragraph, and the paragraph and offset that make the same place in memory"""
        for a in ('0001:0006', '0002:0004', '0000:0014'):
            self.table(('_a', a)); self.assertEqual(len(self.update('_a', ('DS', 4))), 1, a)

    def test_two_names(self):
        """one address, one name, whichever way each is written"""
        for a in ('0001:0004', 'DS:0004'):
            self.table(('_a', a), ('_b', 'DS:0008')); p = self.update('_b2', ('DS', 4))
            self.assertEqual(len(p), 1, a); self.assertIn('already calls _a', p[0])

    def test_written_one_way(self):
        self.table(('_a', '0001:0004')); self.update('_b', ('DS', 8), True)
        with open(self.cfg.symbols) as f: self.assertEqual([l.split('\t')[:2] for l in f if l[0] != '#'], [['_a', 'DS:0004'], ['_b', 'DS:0008']])

    @unittest.skipUnless(importlib.util.find_spec('iced_x86'), 'no iced_x86')
    def test_offset_alone(self):
        """the whole of verify.py, on code with only the offset of a far variable"""
        for a, good in (('0001:0004', True), ('DS:0004', True), ('0001:0006', False), ('DS:0006', False)):
            self.table(('_a', a)); out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = verify.main([os.path.join(self.d, 'src/T.C'), '--object', os.path.join(self.d, 'T.OBJ'), '--config', self.cfg.file])
            self.assertEqual(not code, good, f'{a}\n{out.getvalue()}'); self.assertEqual('only the offset half' in out.getvalue(), not good, a)

    def test_gate(self):
        """the table the gate rebuilds has DS:x; the committed one may have either"""
        for a, good in (('0001:0004', True), ('DS:0004', True), ('0001:0006', False), ('0002:0004', False)):
            self.table(('_a', a)); g = gate.Gate(self.cfg)
            def rebuild(path, srcs=None, keep=None):
                with open(path, 'w') as f: f.write(HEAD + '_a\tDS:0004\tprovisional\n')
                return []
            with mock.patch.object(g, 'rebuild_symbols', rebuild): ok, why = g.symbols_from_scratch()
            self.assertEqual(ok, good, f'{a}: {why}')


if __name__ == '__main__': unittest.main()

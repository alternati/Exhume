"""tools/clift.py: C drafts from machine code, on functions written for the test. Each is compiled
in-process by Turbo C++ 1.01 (the tc101 port's library: TCC101_LIB, or borland-reborn's
tc101/port/build beside this checkout; and the toolchain: EXHUME_TC, default
<Exhume>/toolchain/borland-tc101/TC), placed at fixed addresses, lifted from those bytes alone and
compiled again: the draft must give the same bytes, addresses included, and must stop doing so
without the rule the case is for. Skipped without the library or the toolchain.

    .venv/bin/python -m unittest tools.tests.test_clift
"""
import os, sys, struct, unittest
from types import SimpleNamespace as NS
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXHUME = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
TC = os.environ.get('EXHUME_TC') or os.path.join(EXHUME, 'toolchain', 'borland-tc101', 'TC')
OPTS = ['-mc', '-G', '-O', '-N', '-Z']

DECL = """extern unsigned char a, b, c, d; extern int n, m; extern long l, k; extern unsigned char *p, *q;
extern unsigned char t[]; extern int w[]; unsigned char f(unsigned char); void g(int); int h(void);
"""
# (what, the rule it needs or None, the function)
CASES = [
    ('plain statements', None, 'void F(void) { a = b; n += 3; if (a != 4) { g(n); } p[3] = c; }'),
    ('a parameter and an array', None, 'int F(int x, unsigned char i) { n = w[i] + x; return n; }'),
    ('register variables', None, 'void F(int x) { register int i, j; i = x << 3; j = n + 7; g(j); g(i); }'),
    ('index before pointer', None, 'void F(void) { if (p[a + 8] == 3) h(); }'),
    ('merged tails', 'dup', 'void F(void) { if (a) f(1); else if (b) f(2); else f(c); n = 1; }'),
    ('conditional value', 'ternary', 'void F(void) { register int i; i = a ? n : m; g(i); g(b && c == d ? 5 : 9); }'),
    ('assignment in an expression', 'embed', 'void F(void) { if ((a = f(3)) == 2) b = c = 0; }'),
    ('step in an expression', 'step', 'unsigned char F(void) { return f(t[a++]); }'),
    ('long arithmetic', 'long', 'void F(void) { if (l < k) l += 250; }'),
    ('switch by table', 'switch', 'void F(void) { switch (n) { case 1: g(4); break; case 2: h(); break; case 3: a = 1; break; case 4: b = 7; break; case 5: c = 2; } }'),
    ('switch by compares', 'switch', 'void F(void) { switch (n) { case 10: g(4); break; case 200: h(); break; case 3000: a = 1; break; case -4: b = 7; } }'),
    ('initialised local', 'init', 'void F(void) { unsigned char v[6] = {1, 2, 3, 4, 5, 6}; g(v[a]); }'),
    ('registers kept into a block', 'block', 'void F(void) { unsigned char v; v = p[1]; if (v != 0) { a = v; h(); } }'),
    ('loop before a jump', 'loop', 'void F(void) { unsigned char v; v = 0; if (n) { while (v == 0) h(); return; } b = 1; h(); }'),
    ('a copy merged with its twin', 'tail', 'void F(void) { if (a == 4) { h(); return; } if (b > 7) { if (c == 14) { f(5); return; } } if (d) { g(1); return; } f(5); }'),
    ('branch then jump', 'order', 'void F(void) { do { a = f(1); if (a == 255) { do { a = f(2); } while (a != 0 && a != 255); if (a != 0) return; goto L; } } while (b != c); L: b = c; h(); }'),
    ('dead value', 'cond', 'void F(void) { a ? b++ : (b = 0); h(); }'),
    ('bit field', 'bits', 'struct B { unsigned char x:4, y:1, z:3; }; void F(void) { ((struct B *)p)->y = 1; }'),
    ('step in a for', 'for', 'void F(void) { unsigned char v, u[9]; for (v = 0; v <= a; u[v++] = 32) ; g(u[b]); }'),
]


def library():
    import tcc101
    try: return tcc101.default_library()
    except SystemExit: return None


@unittest.skipUnless(os.path.isdir(os.path.join(TC, 'INCLUDE')) or os.path.isdir(TC), f'no Turbo C++ 1.01 in {TC} (EXHUME_TC)')
class Lift(unittest.TestCase):
    CODE, PARA = 0x140, 0x200                  # the function's offset; the data segment's paragraph

    @classmethod
    def setUpClass(cls):
        if library() is None: raise unittest.SkipTest('no tc101 port library (TCC101_LIB)')
        import tcc101
        cls.tcc = tcc101.Compiler()

    def build(self, src, name, places=None):
        """(the function's bytes at CODE with every name resolved, {name: address}, _DATA)"""
        import fixups
        r = self.tcc.compile(['-c', *OPTS, 'T.C'], files={'T.C': src.encode()}, root=TC)
        if r.status or 'T.OBJ' not in r.outputs: return None, r.console, b''
        o = fixups.fixups(r.outputs['T.OBJ']); at = {} if places is None else places
        code = next(i for i, s in enumerate(o['segs']) if s and s[1] == 'CODE')
        data = bytearray(o['data'][code]); own = {}
        for i, s in enumerate(o['segs']):
            if s and s[1] in ('DATA', 'BSS'): own[i] = 0x100 if s[1] == 'DATA' else 0x400
        for x in o['fixups']:
            if x['seg'] != code: continue
            m, i = x['target']; v = struct.unpack_from('<H', data, x['off'])[0]
            if m == 2:
                n = o['ext'][i]
                if n not in at:
                    if places is not None and n[1:3] == 'g_': at[n] = int(n[3:], 16)
                    elif places is not None and n[1:5] == 'sub_': at[n] = int(n[5:], 16)
                    else: at[n] = (0x1000 + 0x40 * len(at)) if n[1:] in ('a', 'b', 'c', 'd', 'n', 'm', 'l', 'k', 'p', 'q', 't', 'w') else 0x900 + 0x10 * len(at)
                base = at[n]
            else: base = self.CODE if i == code else own.get(i, 0)
            if x['loc'] in (0, 4, 2): continue
            v += base + x['disp'] - (self.CODE + x['off'] + 2 if not x['rel'] else 0)
            struct.pack_into('<H', data, x['off'], v & 0xFFFF)
        s, off = o['pubs'][name]
        return bytes(data[off:]), at, bytes(o['data'].get(next((i for i, s in enumerate(o['segs']) if s and s[1] == 'DATA'), 0), b''))

    def context(self, code, at, data):
        import cdraft
        image = bytearray(self.PARA * 16 + 0x3000); image[self.CODE:self.CODE + len(code)] = code
        image[self.PARA * 16 + 0x100:self.PARA * 16 + 0x100 + len(data)] = data
        lib = {a: n for n, a in at.items() if n.endswith('@')}
        D = NS(r=NS(image=bytes(image), dgroup=self.PARA, rel=[], cfg=NS(c_opts=' '.join(OPTS))), lib=lib, lst=NS(base=0))
        # the compiler's own names (helpers, the stack limit) keep their addresses in a draft
        return cdraft.Ctx(D), {n: a for n, a in at.items() if n.endswith('@') or n.startswith('__')}

    def drafts(self, code, at, data, rules):
        """does some variant of the draft compile to the same bytes?"""
        import clift
        ctx, lib = self.context(code, at, data); name = '_' + ctx.fname(self.CODE)
        for ret in (0, 1, 2, 4):
            try: d = clift.lift(ctx, self.CODE, self.CODE + len(code), rules, ret)
            except clift.NoDraft: continue
            for t in d.text.values():
                got = self.build(t, name, dict(lib))
                if got[0] == code and got[2] == data: return True
        return False

    def test_cases(self):
        import clift
        for what, rule, src in CASES:
            with self.subTest(what):
                code, at, data = self.build(DECL + src, '_F'); self.assertIsNotNone(code, at)
                self.assertTrue(self.drafts(code, at, data, clift.RULES), 'the draft does not give the same bytes')
                if rule: self.assertFalse(self.drafts(code, at, data, tuple(r for r in clift.RULES if r != rule)), f'matches without rule {rule}')

    def test_no_draft(self):
        """what is not the compiler's code is refused with a reason, not drafted wrongly"""
        import clift
        for code in (b'\x55\x8b\xec\xfa\x5d\xc3', b'\x55\x8b\xec\x0f\xff\x5d\xc3', b'\x55\x8b\xec\x5d'):
            ctx, _ = self.context(code + b'\x90' * 4, {}, b'')
            with self.assertRaises(clift.NoDraft): clift.lift(ctx, self.CODE, self.CODE + len(code), clift.RULES, 0)

    def test_same_twice(self):
        import clift
        code, at, data = self.build(DECL + CASES[7][2], '_F'); ctx, _ = self.context(code, at, data)
        one, two = (clift.lift(ctx, self.CODE, self.CODE + len(code), clift.RULES, 1).text for _ in range(2))
        self.assertEqual(one, two)


if __name__ == '__main__': unittest.main()

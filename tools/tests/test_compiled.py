"""What shows that a function is not the compiler's (compiled.foreign): code written by hand that does what the exit code never does is told,
and no entry and no exit that the compiler writes is taken for it.

    python3 -m unittest tools.tests.test_compiled

The second part needs what test_exeobj.py needs."""
import os, sys, types, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [TOOLS, HERE]
from test_exeobj import missing
from test_switches import analysed

# the bytes of a function with a frame: `push bp; mov bp,sp` before, and what stands here behind
HAND = {'a call': '8B5608 8B4606 5D 9A00001000 CB', 'a near call': '8B4604 5D E80000 C3', 'arguments in SI and DI': '8B7E06 8B7604 5D 9A00001000 C3',
        'another instruction': '8B4604 5D 21C0 C3', 'a jump': '8B4604 5D EB00 C3', 'an end before the last': '8B4604 0BC0 7402 5D C3 40 5D C3', 'locals': '83EC02 8B4604 8BE5 5D 9A00001000 CB',
        'SI, not saved': '8B7604 8B04 5D C3', 'DI, not saved': '56 8B7E04 8B05 5E 5D C3', 'an argument of the caller': '8B4604 5D 59 C3',
        'behind DS': '1E B81000 8ED8 A10000 1F E80000 5D CB'}
OURS = {'a call': 'FF7608 FF7606 9A00001000 83C404 5D CB', 'SI and DI': '83EC04 56 57 8B7604 8B7E06 8BC6 03C7 5F 5E 8BE5 5D C3', 'a word dropped': 'FF7604 E80000 59 5D C2 0200', 'DS': '56 1E B81000 8ED8 8B7604 8B04 1F 5E 5D CB',
        'BP kept around an interrupt': '8B4604 55 CD10 5D 8946FE 5D C3', 'DS put on the stack again': '56 1E B81000 8ED8 1E 1F 33C0 1F 5E 5D CB'}

KINDS = '''int g(int n) { return n + 1; } int v;
int _saveregs keeps(void) { return g(1); }
int _saveregs keeps2(int x, int y) { int b[5]; b[x] = y; g(b[2]); return x; }
long _saveregs keeps3(long x) { return x + g(2); }
void interrupt tick(void) { v++; }
void interrupt tick2(void) { int b[3]; b[v] = 2; g(b[1]); }
void interrupt tick3(unsigned bp, unsigned di, unsigned si, unsigned ds, unsigned es, unsigned dx, unsigned cx, unsigned bx, unsigned ax) { ax = bx + si; g(ax); }
int pascal back(int x, int y) { return x - y + g(x); }
int both(int x, int y) { register int i, j; for (i = x, j = y; i < j; i++) g(j); return g(i); }
int large(int x) { char b[200]; b[x] = 1; return b[g(x)]; }
int cases(int x) { switch (x) { case 1: return 5; case 2: return g(3); case 3: v = 2; case 4: return 8; case 5: g(1); break; case 6: return 1; } return 0; }
void ever(void) { for (;;) g(v); }
'''
LOADS = '''int _loadds loads(int x) { v = x; return v + g(x); }
int _loadds loads2(int x, int y) { register int i; int b[4]; for (i = 0; i < x; i++) b[i & 3] = g(y); return b[1]; }
int _loadds loads3(void) { return v; }
'''
CALLS = 'int main(void) { long l = 0; int n = 0; %s l = keeps3(l); n += keeps() + keeps2(1, 2) + back(1, 2) + both(1, 2) + large(3) + cases(4); tick(); tick2(); tick3(1, 2, 3, 4, 5, 6, 7, 8, 9); if (n) ever(); return n + (int)l; }\n'


def of(hexes):
    """what is said of the function that these bytes are"""
    import cfunc, compiled
    b = bytes.fromhex(hexes); ctx = types.SimpleNamespace(image=b + bytes(16), near=lambda i: i.near_branch16, origin=lambda a: 0, callee=lambda i: None, huge=False, marks=())
    return compiled.foreign(ctx, cfunc.Fn(ctx, 0, len(b)), set())


class Bytes(unittest.TestCase):
    def test_hand(self):
        for k, b in HAND.items():
            with self.subTest(k): self.assertTrue(of('55 8BEC ' + b))
        self.assertTrue(of('C8040000 8B4604 C9 9A00001000 CB')); self.assertTrue(of('1E B81000 8ED8 A10000 1F E80000 C3'))

    def test_ours(self):
        for k, b in OURS.items():
            with self.subTest(k): self.assertIsNone(of('55 8BEC ' + b))
        self.assertIsNone(of('C8040000 8B4604 C9 CB')); self.assertIsNone(of('45 55 8BEC 8B4606 5D 4D CB')); self.assertIsNone(of('1E B81000 8ED8 A10000 1F C3'))


@unittest.skipIf(missing(), missing())
class Compiled(unittest.TestCase):
    def test_every_entry(self):
        """interrupt, _saveregs, _loadds and pascal functions, with locals and registers and without, are the compiler's in every model"""
        import compiled
        for model, opts in ('s', '-O -y'), ('m', '-1 -k-'), ('c', '-G -O -k-'), ('l', '-N -O'), ('h', '-O'):
            with self.subTest(model=model, opts=opts):
                own = model != 'h'; P = analysed(model, {'MAIN': (opts, KINDS + LOADS * own + CALLS % ('n = loads(1) + loads2(1, 2) + loads3();' * own))}); self.assertEqual(len(P.fns), 13 + 3 * own)
                self.assertEqual([(f.name, w) for f in P.fns for w in [compiled.foreign(P, f.fn, P.at)] if w], [])


if __name__ == '__main__': unittest.main()

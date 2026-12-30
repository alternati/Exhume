"""The limit of time of tools/exe2c.py (tools/workers.py), what is kept of a step that is stopped, and what the stage says when it can not begin: with functions
and a decompiler made up here, so nothing else is needed but Python.

    .venv/bin/python -m unittest tools.tests.test_workers
"""
import os, re, struct, sys, tempfile, time, types, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
import answers, exe2c, sieve, workers


def begin(*a): pass


def job(j):
    key, what = j
    if what == 'loop':
        while True: pass
    if what == 'compiled': re.match('(a+)+$', 'a' * 64 + 'b')          # (one call into C that does not come back)
    if what == 'die': os.kill(os.getpid(), 9)
    if what == 'wrong': raise ValueError('wrong')
    return key, (what, os.getpid())


DECOMPILER = '''import os, time
class Result: verdict = 'EXACT'; text = 'x'; score = 0; why = (); gotos = 0; compiles = 1; parts = None
def decompile(ob, name, opts, budget):
    with open(os.path.join(os.path.dirname(__file__), '..', 'asked'), 'a') as f: f.write(name + ' ' + ' '.join(opts) + '\\n')
    if name == '_endless':
        while True: pass
    r = Result(); r.text = name; return r
'''


class Workers(unittest.TestCase):
    def test_limit(self):
        """a job that does not end, in Python or in C, and one that takes its process with it, cost their own result and no other's"""
        kept = []; t = time.time(); L = [('a', 'x'), ('b', 'loop'), ('c', 'y'), ('d', 'die'), ('e', 'compiled'), ('f', 'z')]
        got = workers.work(L, job, begin, (), 2, limit=lambda j: 1, keep=lambda j, r: kept.append(j[0])); self.assertLess(time.time() - t, 60)
        self.assertEqual(list(got), list('abcdef')); self.assertEqual([got[k][0] for k in 'acf'], ['x', 'y', 'z']); self.assertEqual(sorted(kept), list('abcdef'))
        self.assertEqual([(isinstance(got[k], workers.Late), got[k].limit) for k in 'bde'], [(True, 1), (True, None), (True, 1)]); self.assertIn('1 seconds', got['b'].why)

    def test_group(self):
        """what has passed its limit is not begun again in another job of the same function, unless it is given more time"""
        late = {}; kept = []; run = lambda L, n: workers.work(L, job, begin, (), 1, limit=lambda j: n, group=lambda j: j[0][0], late=late, keep=lambda j, r: kept.append(j[0]))
        got = run([(('f', 1), 'loop'), (('f', 2), 'loop'), (('g', 1), 'x')], 1); self.assertEqual(kept, [('f', 1), ('g', 1)]); self.assertEqual(late, {'f': 1}); self.assertIsInstance(got['f', 2], workers.Late)
        self.assertEqual(run([(('f', 3), 'x')], 2)['f', 3][0], 'x')

    def test_trouble(self):
        with self.assertRaises(ValueError): workers.work([('a', 'wrong')], job, begin, (), 1)


class Kept(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.d = d = t.name; self.asked = os.path.join(d, 'dec', 'asked')       # (what is in tools/ is in the key of an answer)
        for x in ('dec/tools', 'out/objects', 'inc'): os.makedirs(os.path.join(d, x))
        open(os.path.join(d, 'dec/tools/decompile.py'), 'w').write(DECOMPILER); open(os.path.join(d, 'dec/tools/objview.py'), 'w').write('class Object:\n    def __init__(s, *a): pass\n')
        for x in ('OBJ', 'strings', 'constants'): open(os.path.join(d, 'out/objects/M1.' + x), 'wb').close()
        open(os.path.join(d, 'lib'), 'wb').close()

    def stage(self, **o):
        """the stage as main() has it, with what a pool needs and nothing else"""
        S = object.__new__(sieve.Stage); d = self.d; S.opt = dict(budget=400, limit=1, trial_limit=1, file_limit=1, **o); S.step = 'decompile'; S.late = {}; S.workers = 1; S.decompiler = os.path.join(d, 'dec'); S.lib = os.path.join(d, 'lib'); S.include = os.path.join(d, 'inc')
        S.cache = answers.Cache(os.path.join(d, 'cache'), run=str(time.time())); S.kinds = 'one', 'whole'; S.told_late = True; S.asks = {}; S.spent = {}; S.jobs = {}; S.asked = []; S.seen = {}; S.main = sieve.Turn()
        S.who = answers.Who(S.cache, types.SimpleNamespace(home=os.path.join(d, 'inc'), native=None), S.decompiler, S.lib, S.include); return S

    def jobs(self, names, budget=400): return [(n, os.path.join(self.d, 'out/objects/M1.OBJ'), n, ['-ms'], budget) for n in names]
    def told(self): return [l.split()[0] for l in open(self.asked)]

    def test_neighbours(self):
        S = self.stage(); r = S.pool(self.jobs(['_a', '_endless', '_b'])); self.assertEqual([r[n]['verdict'] for n in r], ['EXACT', 'INCOMPLETE', 'EXACT']); self.assertEqual(r['_endless']['late'], 1); self.assertNotIn('late', r['_a'])
        # the file is written without it, and no other asks the decompiler again
        import pickle
        sys.path.insert(0, os.path.join(self.d, 'dec/tools')); self.addCleanup(sys.path.remove, os.path.join(self.d, 'dec/tools')); sys.modules.pop('decompile', None); self.addCleanup(sys.modules.pop, 'decompile', None)
        a = S.pool(self.jobs(['_a', '_endless', '_b']), exe2c._alone); self.assertEqual([pickle.loads(a[n]).verdict for n in a], ['EXACT', 'INCOMPLETE', 'EXACT']); self.assertIsNone(pickle.loads(a['_endless']).parts); self.assertEqual(sorted(self.told()), ['_a', '_b', '_endless'])

    def test_goes_on(self):
        """a step that is stopped has kept what was done, what passed its limit too; a longer limit asks that again"""
        S = self.stage(); put = S.cache.put; n = []
        def stop(*a):
            put(*a); n.append(a)
            if len(n) == 3: raise KeyboardInterrupt
        S.cache.put = stop
        with self.assertRaises(KeyboardInterrupt): S.pool(self.jobs(['_a', '_endless', '_b', '_c', '_d']))
        was = self.told(); self.assertEqual(was[:3], ['_a', '_endless', '_b']); r = self.stage().pool(self.jobs(['_a', '_endless', '_b', '_c', '_d'])); self.assertEqual([r[x]['verdict'] == 'EXACT' for x in r], [True, False, True, True, True])
        self.assertEqual([x for x in self.told()[len(was):] if x in was[:3]], []); S = self.stage(); S.opt['limit'] = 2; S.pool(self.jobs(['_a', '_endless'])); self.assertEqual(self.told()[-1], '_endless'); self.assertEqual(self.told().count('_a'), 1)

    def test_measured(self):
        """a run that measures (sieve.py) does not keep what the clock said"""
        for _ in range(2): S = self.stage(); S.told_late = False; self.assertEqual(S.pool(self.jobs(['_endless']))['_endless']['late'], 1); self.assertEqual(S.asked, [])
        self.assertEqual(self.told(), ['_endless'] * 2)


class Words(unittest.TestCase):
    def test_unfit(self):
        # (768 bytes, 512 of them the header, and one relocation, of the image's second byte: the start-up has some)
        e = bytearray(0x300); struct.pack_into('<2s4H', e, 0, b'MZ', 0x100, 2, 1, 0x20); struct.pack_into('<H', e, 0x18, 0x40); e[0x40] = 1; e[0x200] = 0xBA; self.assertIsNone(exe2c.unfit(bytes(e)))
        none = bytearray(e); none[6] = 0; self.assertIn('no relocations', exe2c.unfit(bytes(none)))
        for at, what, said in (0x1C, b'LZ91', 'LZEXE'), (0x1E, b'PKLITE Copr.', 'PKLITE'), (0x280, b'Packed file is corrupt', 'EXEPACK'), (0x200, b'\xB8', 'start-up code'), (0, b'ZZ', 'no DOS EXE'):
            f = bytearray(e); f[at:at + len(what)] = what; self.assertIn(said, exe2c.unfit(bytes(f)))
        self.assertIn('no DOS EXE', exe2c.unfit(b'MZ'))

    def test_lacks(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(exe2c.lacks(d, 'objects')); self.assertIn('Run: objects switches decompile judge ', exe2c.lacks(d, 'judge')); open(os.path.join(d, 'summary.json'), 'w').close(); open(os.path.join(d, 'exe2c.json'), 'w').close()
            self.assertIsNone(exe2c.lacks(d, 'judge')); self.assertTrue(exe2c.lacks(d, 'control').endswith('Run: judge control')); self.assertTrue(exe2c.lacks(d, 'link').endswith('Run: files link'))


if __name__ == '__main__': unittest.main()

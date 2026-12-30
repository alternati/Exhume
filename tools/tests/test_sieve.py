"""The cache of the stage's answers (tools/answers.py), and what each answer is kept by.

Keys: a small invented program goes through the stage in a copy of Exhume's tools, the toolchain, the library and the decompiler.
Then one thing is changed, and the stage run again: what decides an answer has to have it asked again, and what does not, not.
Questions and Kept: what is in a question, and the files.

Needs what test_exeobj.py needs, and EXHUME_DECOMPILER for Keys; Kept needs nothing."""
import json, multiprocessing as mp, os, re, shutil, struct, subprocess, sys, tempfile, time, types, unittest
from unittest import mock
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
import answers
from test_exeobj import TC, missing

DECOMPILER = os.environ.get('EXHUME_DECOMPILER'); EMU2 = os.environ.get('EXHUME_EMU2') or os.path.join(TOOLS, 'emu2', 'emu2')
def lacking(): return missing() or (None if DECOMPILER else 'no EXHUME_DECOMPILER') or (None if os.path.exists(EMU2) else 'no emu2')


def small(d, name='P'):
    """a program of two files, linked, and its configuration"""
    from ruleprogs import PROGS, PUTS
    import test_rules
    os.makedirs(d); test_rules.make(d, PROGS['cuts_acts']._replace(files={'MAIN': ('-G -O', PUTS + 'int a = 3; int more(int); int main(void) { puts("first"); return more(2) + a; }\n'), 'MORE': ('-O', PUTS + 'int b = 7; int more(int n) { b += n; puts("third"); return b * 3; }\n')}))


class Copy:
    """Exhume's tools, a toolchain, a library and a decompiler that a test may change"""
    def __init__(s, d):
        import tcc101
        s.d = d; at = s.at = lambda *p: os.path.join(d, *p); skip = shutil.ignore_patterns('__pycache__', 'emu2', '.git'); lib = str(tcc101.default_library())
        shutil.copytree(TOOLS, at('x/tools'), ignore=skip); shutil.copytree(os.path.join(TOOLS, '../profiles/borland-tc101'), at('x/profiles/borland-tc101'), ignore=skip); shutil.copytree(os.path.join(TOOLS, '../runtime/include'), at('x/runtime/include'))
        shutil.copytree(TC, at('tc')); shutil.copytree(os.path.join(DECOMPILER, 'tools'), at('dec/tools'), ignore=skip); shutil.copy(lib, at('lib.so')); shutil.copy(tcc101.default_program(), at('server')); shutil.copy(EMU2, at('emu2'))
        small(at('p')); c = open(at('p/exhume.toml')).read().replace(TC, at('tc')); open(at('p/exhume.toml'), 'w').write(c)
        s.env = {k: v for k, v in os.environ.items() if k not in ('EXHUME', 'EXHUME_CONFIG', 'SIEVE_FRESH', 'SIEVE_RUN', 'SIEVE_FLOWS', 'SIEVE_TURNS')}
        s.env.update(TCC101_LIB=at('lib.so'), TCC101_RUN=at('server'), EXHUME_DECOMPILER=at('dec'), EXHUME_EMU2=at('emu2'), EXHUME_DOS='emu2', SIEVE_CACHE=at('cache'), TCC101_WORKERS='2', EXHUME_NATIVE_WORKERS='2'); s.n = 0

    def run(s, out=None, config='p/exhume.toml', **env):
        """({kind: how many questions were asked}, result) of the stage"""
        s.n += 1; out = out or s.at(f'out{s.n}'); r = subprocess.run([sys.executable, s.at('x/tools/sieve.py'), 'stage', '--config', s.at(config), '--out', out, '--keep'], env=dict(s.env, **env), capture_output=True, text=True); f = os.path.join(out, 'result.json')
        if not os.path.exists(f): raise AssertionError((r.stdout + r.stderr)[-2000:])
        r = json.load(open(f))
        if r['failed']: raise AssertionError(r['failed'])
        n = {}
        for what, _, _, run in json.load(open(os.path.join(out, 'asked.json'))): n[what.split()[0]] = n.get(what.split()[0], 0) + (run == r['run'])
        return {k for k, v in n.items() if v} | ({'flow'} if r['settled'] else set()), r


def add(path, more):
    with open(path, 'ab') as f: f.write(more.encode() if isinstance(more, str) else more)


CODE, NOTE = '\nKEPT_FOR_A_TEST = 1\n', '\n# a comment, which nobody runs\n'
DECIDES = {                                                     # {what is changed: (file, what is added to it, who has to be asked again)}
    'the judge': ('x/tools/verify.py', CODE, 'judge'), 'what the judge imports': ('x/tools/fconst.py', CODE, 'judge'), 'what the judge loads from the profile': ('x/profiles/borland-tc101/bssorder.py', CODE, 'judge'),
    'the profile': ('x/profiles/borland-tc101/profile.toml', '\n[of_a_test]\na = 1\n', 'judge'), 'the server that build.py compiles with': ('server', b'\0', 'judge'),
    'the library': ('lib.so', b'\0', 'one whole'), 'a header': ('tc/STDIO.H', '\n#define KEPT_FOR_A_TEST 1\n', 'one whole judge'),
    'the decompiler': ('dec/tools/cgen.py', CODE, 'one whole'), 'a table of the decompiler': ('dec/tools/table.txt', 'a table', 'one whole'),
    'the linker': ('tc/TLINK.EXE', b'\0', 'link'), 'a library of the link': ('tc/CS.LIB', b'\0', 'link'), 'the emulator': ('emu2', b'\0', 'judge link'), 'what runs the emulator': ('x/tools/dosrun.mjs', '\n// changed\n', 'judge link'),
    'the flow of types': ('x/tools/typeflow.py', CODE, 'flow'), 'what the flow of types asks': ('x/tools/hugedata.py', CODE, 'flow'),
    'the cache': ('x/tools/answers.py', CODE, 'one whole judge link flow')}
DOES_NOT = {
    'a comment of the judge': ('x/tools/verify.py', NOTE), 'a comment of the decompiler': ('dec/tools/cgen.py', NOTE), 'a comment of the cache': ('x/tools/answers.py', NOTE), 'the text of the profile': ('x/profiles/borland-tc101/compiler.md', 'more'),
    'what the linker alone can read, for the others': ('tc/CL.LIB', b'\0'), 'a file no tool reads': ('tc/NOTES.TXT', 'notes'), 'a step of the stage that asks nobody': ('x/tools/linkparts.py', CODE), 'how a run goes': ('x/tools/sieverun.py', CODE),
    'how many work at once': ('p/exhume.toml', 'native_workers = 1\nsessions = 1\n')}


@unittest.skipIf(lacking(), lacking())
class Keys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='keys'); cls.c = Copy(cls.tmp); cls.first, cls.result = cls.c.run()

    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.tmp, True)

    def changed(self, path, more):
        """who is asked when a file has something more, and is put back"""
        p = self.c.at(path); was = open(p, 'rb').read() if os.path.exists(p) else None
        try: add(p, more); asked, r = self.c.run()
        finally:
            if was is None: os.unlink(p)
            else: open(p, 'wb').write(was)
        self.assertEqual({k: r[k] for k in ('match', 'equal', 'texts')}, {k: self.result[k] for k in ('match', 'equal', 'texts')}); return asked

    def test_first(self):
        self.assertEqual(self.first, {'one', 'whole', 'judge', 'link', 'flow'}); self.assertEqual((self.result['match'], self.result['link']['equal']), (2, True))
        # nothing changed, and the output is somewhere else
        self.assertEqual(self.c.run(self.c.at('another/place'))[0], set())

    def test_same_program_elsewhere(self):
        shutil.copytree(self.c.at('p'), self.c.at('q')); self.assertEqual(self.c.run(config='q/exhume.toml')[0], set())

    def test_environment(self): self.assertEqual(self.c.run(DECOMPILE_DEBUG='1')[0], {'one', 'whole'})

    def test_lines_of_the_stage(self):
        """of exe2c.py, only the lines that ask decide an answer"""
        p = self.c.at('x/tools/exe2c.py'); t = open(p).read()
        def but(old, new):
            self.assertEqual(t.count(old), 1); open(p, 'w').write(t.replace(old, new))
            try: return self.c.run()[0]
            finally: open(p, 'w').write(t)
        self.assertEqual(but("    def judged(s, files, objs):\n", "    def judged(s, files, objs):\n        s.kept_for_a_test = 1\n"), {'judge'})
        self.assertEqual(but("def _alone(job):\n", "def _alone(job):\n    global KEPT\n"), {'one', 'whole'})
        self.assertEqual(but("    def load(s):\n", "    def load(s):\n        s.kept_for_a_test = 1\n"), set())

    def test_cut(self):
        """an entry that a run left half written, and one that was changed on the disk"""
        F = sorted(os.path.join(a, f) for a, _, L in os.walk(self.c.at('cache/answers')) for f in L); a, b = open(F[0], 'rb').read(), bytearray(open(F[1], 'rb').read()); open(F[0], 'wb').write(a[:len(a) // 2]); b[40] ^= 1; open(F[1], 'wb').write(b)
        _, r = self.c.run(); self.assertEqual((r['damaged'], r['asked'] - r['hits'], r['texts']), (2, 2, self.result['texts'])); self.assertEqual(self.c.run()[0], set())

    def test_modules_the_judge_loads(self):
        """every module of Exhume that build.py, match.py and verify.py load is among those of the key"""
        o = self.c.at('loads'); self.c.run(o); o = os.path.join(o, 'build/exe2c'); src = os.path.join(o, 'src', sorted(os.listdir(os.path.join(o, 'src')))[0]); T = self.c.at('x/tools')
        known = {os.path.basename(p)[:-3] for p in answers.reached(answers.Cache(self.c.at('cache')), *(os.path.join(T, n + '.py') for n in ('build', 'match', 'verify', 'dosbatch', 'tcc101')))}
        for a in (['build.py', src], ['match.py', src, '--no-build'], ['verify.py', src]):
            r = subprocess.run([sys.executable, '-X', 'importtime', os.path.join(T, a[0]), '--config', os.path.join(o, 'exhume.toml'), *a[1:]], env=self.c.env, capture_output=True, text=True); self.assertEqual(r.returncode, 0, r.stderr[-300:])
            got = {l.split('|')[-1].strip() for l in r.stderr.splitlines() if l.startswith('import time')}; mine = {n for n in got if os.path.exists(os.path.join(T, n + '.py'))}; self.assertGreater(len(mine), 2); self.assertEqual(mine - known, set())


    def test_files_the_stage_reads(self):
        """every file of Python that a run of the stage reads, in all its processes, is in a program's fingerprint"""
        import sieverun
        h, log = self.c.at('hook'), self.c.at('opened'); os.makedirs(h); open(os.path.join(h, 'sitecustomize.py'), 'w').write("import os, sys\nf = os.open(os.environ['OPENED'], os.O_WRONLY | os.O_APPEND | os.O_CREAT)\n"
            "sys.addaudithook(lambda e, a: os.write(f, (str(a[0]) + '\\n').encode()) if e == 'open' and str(a[0]).endswith(('.py', '.pyc')) else None)\n")
        self.c.run(PYTHONPATH=h, OPENED=log, SIEVE_CACHE=self.c.at('cache2')); T = self.c.at('x/tools'); C = answers.Cache(self.c.at('cache2')); P = self.c.at('x/profiles')
        read = {re.sub(r'__pycache__/(\w+)\.[\w-]+\.pyc$', r'\1.py', l) for l in open(log).read().split('\n')}; mine = {os.path.normpath(p) for p in read if p.startswith(T) and '<' not in p}
        known = set(answers.reached(C, *(os.path.join(T, os.path.relpath(p, TOOLS)) for p in sieverun.STAGE), leave=('sieverun',))); self.assertGreater(len(mine), 30); self.assertEqual(mine - known, set())
        self.assertEqual({os.path.dirname(p) for p in read if p.startswith(P)}, {os.path.join(P, 'borland-tc101')})      # all of which is in the judge's part


def key(what, path, more, kinds):
    return lambda self: self.assertEqual(self.changed(path, more), set(kinds.split()), what)


for _w, (_p, _m, _k) in DECIDES.items(): setattr(Keys, 'test_decides_' + _w.replace(' ', '_').replace('.', '_'), key(_w, _p, _m, _k))
for _w, (_p, _m) in DOES_NOT.items(): setattr(Keys, 'test_does_not_' + _w.replace(' ', '_').replace(',', ''), key(_w, _p, _m, ''))


class Questions(unittest.TestCase):
    def test_time_in_an_object(self):
        rec = lambda t, b: bytes([t]) + struct.pack('<H', len(b) + 1) + b + bytes([-(t + sum(struct.pack('<H', len(b) + 1)) + sum(b)) & 0xFF]); obj = lambda time: rec(0x80, b'\3A.C') + rec(0x88, b'\0\xe9' + time + b'\3A.C') + rec(0x88, b'\0\xe9') + rec(0x88, b'\0\xea\1\2') + rec(0x8A, b'\0')
        a, b = answers.untimed(obj(b'\1\2\3\4')), answers.untimed(obj(b'\5\6\7\x08')); self.assertEqual(a, b); self.assertEqual(a, obj(bytes(4))); self.assertNotEqual(a, answers.untimed(obj(bytes(4)).replace(b'\3A.C', b'\3B.C')))

    def test_seconds_are_no_part_of_an_answer(self):
        """nor the steps it took, which change with the order of Python's sets; nor of what a whole file is made from: its key would be another each time a function is asked again"""
        import exe2c, pickle, sieve
        R = types.SimpleNamespace; made = iter((1.5, 2.5)); steps = iter((70001, 70120)); r = lambda *a: R(verdict='EXACT', text='int f;', score=0, why=[], gotos=0, compiles=3, seconds=next(made), work=next(steps))
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(exe2c._tool, d=R(decompile=r), o=R(Object=lambda *a, **k: None), lists=[]):
            for x in ('OBJ', 'strings', 'constants'): open(os.path.join(d, 'M.' + x), 'w').close()
            a, b = (sieve._both((0, os.path.join(d, 'M.OBJ'), '_f', ['-ms'], 9))[1] for _ in 'ab')
        self.assertEqual(a[1], b[1]); self.assertTrue(answers.same('one', a, b)); self.assertNotEqual(pickle.loads(a[1]).text, '')
        c = types.SimpleNamespace(blob=answers.digest); w = types.SimpleNamespace(key=answers.digest); self.assertEqual(*(answers.whole(c, w, ('o', None, None), ['-ms'], 9, {'_f': x[1]}, None)[0] for x in (a, b)))
        self.assertFalse(answers.same('one', a, (dict(b[0], text='int g;'), b[1])))

    def test_order_of_a_set(self):
        """a packed result is the same whatever the order its sets were written in, and is another with another member, or in another order of a list"""
        code = "import pickle, sys, types\nm = types.ModuleType('cgen'); sys.modules['cgen'] = m\nclass Struct: pass\nStruct.__module__ = 'cgen'; m.Struct = Struct\nr = Struct(); r.used = set(sys.argv[1].split()); r.list = [r, 'a', {'k': frozenset(sys.argv[1].split())}, sys.argv[2:]]\nsys.stdout.buffer.write(pickle.dumps(r))"
        def packed(seed, *a): return subprocess.run([sys.executable, '-c', code, *a], env=dict(os.environ, PYTHONHASHSEED=str(seed)), capture_output=True, check=True).stdout
        a = [packed(k, 'one two three four five six', 'x', 'y') for k in (1, 2, 3)]; self.assertGreater(len(set(a)), 1); self.assertEqual(len(set(map(answers.meaning, a))), 1); one = dict(verdict='EXACT', seconds=1)
        self.assertTrue(answers.same('one', (one, a[0]), (one, a[1]))); self.assertNotEqual(answers.meaning(a[0]), answers.meaning(packed(1, 'one two three four five', 'x', 'y'))); self.assertNotEqual(answers.meaning(a[0]), answers.meaning(packed(1, 'one two three four five six', 'y', 'x')))
        with tempfile.TemporaryDirectory() as d:
            c = answers.Cache(d); w = types.SimpleNamespace(key=lambda *q: answers.digest(*q)); K = [answers.whole(c, w, ('o', None, None), ['-mh'], 9, {'_f': b, '_g': None}, None) for b in a[:2]]; self.assertEqual(K[0][0], K[1][0]); self.assertEqual(c.input(K[1][1][5][0][1]), a[1])
            # the order of a file's functions, and of its new names, is the decompiler's to go by
            of = lambda F, N: answers.whole(c, w, ('o', None, None), ['-mh'], 9, dict(F), dict(N)); F, N = [('_main', a[0]), ('_f', a[1])], [('_x', '_p'), ('_a', '_q')]; k, q = of(F, N); self.assertEqual((list(dict(q[5])), list(q[6])), (['_main', '_f'], N)); self.assertEqual(len({k, of(F[::-1], N)[0], of(F, N[::-1])[0]}), 3)

    def test_places_in_memory(self):
        """a text with an object of Python in it is the same in every process"""
        import exe2c
        class Call: pass
        a, b = (types.SimpleNamespace(text=f'/* {c!r} */', why=[dict(x=(f'rv({c!r}, 2)', 3)), 'none'], n=5) for c in (Call(), Call())); self.assertNotEqual(a, b); a, b = exe2c.steady(a), exe2c.steady(b); self.assertEqual(a, b); self.assertIn('Call object>, 2)', a.why[0]['x'][0]); self.assertEqual(a.n, 5); L = ['x', ('y', 1)]; self.assertIs(exe2c.steady(L), L)

    def test_lists_in_huge(self):
        """an object's strings and constants are in the key of what the decompiler answers about it, in huge as in the others"""
        import sieve
        with tempfile.TemporaryDirectory() as d:
            s = types.SimpleNamespace(cache=answers.Cache(d), seen={}); p = os.path.join(d, 'M.OBJ'); got = {}
            for n in '12':
                for x in ('OBJ', 'strings', 'constants'): open(p[:-3] + x, 'w').write('o' if x == 'OBJ' else n)
                s.seen.clear()
                for m in ('-mh', '-ms'): got[m, n] = sieve.Stage.kept(s, p, [m])
        self.assertNotEqual(got['-mh', '1'], got['-mh', '2']); self.assertNotEqual(got['-ms', '1'], got['-ms', '2'])

    def test_settings(self):
        raw = lambda **t: dict(project=dict(name='a', root='/x'), binary=dict(exe='/x/P.EXE', dgroup_para=5), toolchain=dict(profile='p', home='/h', stage=['/h'], fpu='emulator', **t), exe2c=dict(budget=400)); a = answers.settings(raw())
        self.assertEqual(a, answers.settings(raw(native_workers=9))); b = raw(); b['project']['root'] = '/y'; b['exe2c']['budget'] = 20; b['binary']['exe'] = '/y/P.EXE'; self.assertEqual(a, answers.settings(b))
        for t, k, v in (('toolchain', 'fpu', '8087'), ('binary', 'dgroup_para', 6)): b = raw(); b[t][k] = v; self.assertNotEqual(a, answers.settings(b), k)

    @unittest.skipIf(missing(), missing())
    def test_what_the_flow_reads(self):
        """typeflow.settle reads nothing of the program that sieve.flow_question does not have, or that does not follow from it"""
        import exeobj, sieve, test_rules, typeflow
        from ruleprogs import PROGS
        taken = {'refs', 'fns', 'at', 'ds', 'image', 'rules', 'r', 'based', 'far_vars', 'flow', 'deep', *sieve.FLOW_READS, *sieve.FLOW_SORTED, *sieve.FLOW_IF_ANY}; seen, rules, on = set(), set(), []; settle = typeflow.settle; names = [n for n in PROGS if n.startswith(('elements', 'compared', 'sums', 'signedcmp', 'formats', 'calltable')) and n.endswith('acts')][:4]
        class Rules(tuple):
            def __contains__(s, x): on and rules.add(x); return tuple.__contains__(s, x)
        class Watched(exeobj.Program):
            def __getattribute__(s, n):
                v = super().__getattribute__(n)
                if on and n[:2] != '__' and not callable(v): seen.add(n)
                return v
        def watched(P): was = P.rules; P.rules = Rules(was); on.append(1); settle(P); on.clear(); P.rules = was
        self.assertTrue(names)
        for n in names:
            for model in (PROGS[n].model, 'h'):
                with tempfile.TemporaryDirectory() as d, mock.patch.object(typeflow, 'settle', watched):
                    try: test_rules.make(d, PROGS[n]._replace(model=model))
                    except AssertionError: continue
                    Watched(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse()
        self.assertGreater(len(seen), 10); self.assertEqual(seen - taken, set()); import rulebook; self.assertEqual(rules - set(rulebook.FLOW), set())


def _write(a):
    c = answers.Cache(a[0], run=str(a[1]))
    for k in range(200): c.put(answers.digest(k % 20), 'judge', (k % 20,), (True, 'x' * 5000 * (k % 20)), 0); e = c.entry(answers.digest(k % 7)); assert e is None or e['answer'][1] == 'x' * 5000 * (k % 7)
    return c.damaged


class Kept(unittest.TestCase):
    def setUp(self): self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)

    def test_several_at_once(self):
        with mp.get_context('spawn').Pool(4) as p: self.assertEqual(p.map(_write, [(self.d, n) for n in range(4)]), [0] * 4)
        left = [f for a, _, L in os.walk(self.d) for f in L]; self.assertEqual(len(left), 20)

    def test_from_nothing(self):
        """a full run takes nothing that another left, takes its own, and says which were other than its own"""
        a, b = answers.Cache(self.d, run='a'), answers.Cache(self.d, True, 'b')
        for k, v in (('1' * 64, True), ('2' * 64, False)): a.put(k, 'judge', (), (v, ''), 0)
        self.assertIsNone(b.get('1' * 64)); b.put('1' * 64, 'judge', (), (True, ''), 3); b.put('2' * 64, 'judge', (), (True, ''), 3); self.assertEqual(b.differ, [('judge', '2' * 64)]); self.assertEqual(b.get('1' * 64)['run'], 'b'); self.assertEqual(answers.Cache(self.d, run='c').get('2' * 64)['answer'], (True, ''))

    def test_clean(self):
        c = answers.Cache(self.d); c.put('1' * 64, 'judge', (), (True, ''), 0); c.put('2' * 64, 'judge', (), (True, ''), 0); c.write(os.path.join(self.d, 'state'), b'{}')
        for p in (c.path('1' * 64), c.path('2' * 64), os.path.join(self.d, 'state')): os.utime(p, (1, time.time() - 9 * 86400))
        self.assertIsNotNone(c.get('2' * 64)); self.assertEqual(c.clean(8)[0][0], 1); self.assertIsNone(c.get('1' * 64)); self.assertIsNotNone(c.get('2' * 64)); self.assertTrue(os.path.exists(os.path.join(self.d, 'state')))


if __name__ == '__main__': unittest.main()

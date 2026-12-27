"""The runs over a list of programs (tools/sieverun.py).

Runs: programs that are only names, with results made up, for what a run says, stops at and leaves. Asked: a small invented
program run over and over, every answer asked again, and one that is wrong put in the cache; it needs what test_sieve.py needs."""
import json, os, shutil, subprocess, sys, tempfile, unittest
from unittest import mock
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
import answers, sieverun
from test_sieve import add, lacking, small


def result(match=3, equal=True, wall=5.0, failed=None, **k): return dict(dict(functions=4, match=match, doubtful=1, closed_match=0, compiles=40, equal=1, failed=failed, wall=wall, time={'decompile': wall}, asked=9, hits=2, matching={f'{x:05X}': False for x in range(match)}, files={'M0000': ['IDENTICAL', 'equal', 9], 'M0100': ['PARTIAL', 'differs', 9]}, texts=dict(src='s', files='f'), link=dict(equal=equal, differ=0 if equal else 7, errors=[]), flows=[], differ=[]), **k)


class Runs(unittest.TestCase):
    """the run over a list, with the stage and the sample's answers made up"""
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True); at = lambda *p: os.path.join(self.d, *p); self.at = at; self.n = 0
        for d in ('dec/tools', 'tc'): os.makedirs(at(d))
        for f in ('dec/tools/decompile.py', 'lib', 'server', 'tc/TLINK.EXE'): open(at(f), 'w').write('x = 1\n')
        L = ''
        for k, n in enumerate('abcd'):
            os.makedirs(at(n)); open(at(n, 'P.EXE'), 'wb').write(b'MZ' + bytes([k]) * 100 * (4 - k)); open(at(n, 'exhume.toml'), 'w').write('[project]\nname = "x"\n[binary]\nexe = "P.EXE"\n[toolchain]\nhome = "../tc"\nstage = ["../tc"]\nnative = "tcc101"\n')
            L += f'[[program]]\nname = "{n}"\nconfig = "{n}/exhume.toml"\n' + ('totals = true\n' if n == 'b' else 'last = true\n' if n == 'd' else '')
        open(at('list.toml'), 'w').write(L); self.results = {n: result(wall=w) for n, w in zip('abcd', (30.0, 10.0, 20.0, 1.0))}; self.wrong = {}; self.asked = {n: [[f'judge {n}', n * 64, 'as it was', 'the first']] for n in 'abcd'}
        for p in (mock.patch.dict(os.environ, EXHUME_DECOMPILER=at('dec'), TCC101_LIB=at('lib'), TCC101_RUN=at('server')), mock.patch.object(sieverun, 'run', self.stage), mock.patch.object(sieverun, 'sample', self.sample)): p.start(); self.addCleanup(p.stop)

    def stage(self, L, o, cache, was, done):
        self.ran = []; os.makedirs(os.path.join(cache.root, 'answers'), exist_ok=True)
        for k, p in enumerate(L):
            os.makedirs(os.path.join(o['out'], p.name)); json.dump(self.asked[p.name], open(os.path.join(o['out'], p.name, 'asked.json'), 'w')); self.ran.append(p.name)
            if done(p, self.results[p.name]): return [q.name for q in L[k + 1:]]
        return []

    def sample(self, cache, held, before, o): self.before = before; return self.wrong, dict(seed=1, size=9, from_cache=len(held), at_random=0, chance_of_one=None, changed_before=len(before), asked_again=0, gone=0, seconds=0)

    def go(self, **o):
        self.n += 1; out = self.at(f'run{self.n}')
        with mock.patch('builtins.print') as say: code = sieverun.runs(self.at('list.toml'), dict(dict(out=out, cache=self.at('cache'), processes=2, sample=9, seed=1, full=False, go_on=False, only=[], without=[], set={}), **o))
        self.said = '\n'.join(str(c.args[0]) for c in say.call_args_list); return code, json.load(open(os.path.join(out, 'summary.json')))

    def test_taken_from_the_last_run(self):
        code, a = self.go(); self.assertEqual((code, a['mode'], a['complete'], self.ran), (0, 'full', True, ['c', 'b', 'a', 'd']))          # (not yet known: by the size of the EXE)
        code, b = self.go(); self.assertEqual((code, b['mode'], b['why'], self.ran, [p['reused_from'] for p in b['programs']]), (0, 'incremental', None, [], [a['run']] * 4)); self.assertIn(f'a: taken from run {a["run"]}', self.said)
        self.assertEqual([p['exact'] for p in a['programs']], [p['exact'] for p in b['programs']]); self.go(only=['a']); self.assertEqual(self.ran, [])
        # another EXE is another question, and only of that program
        add(self.at('c/P.EXE'), b'1'); self.go(); self.assertEqual(self.ran, ['c']); add(self.at('lib'), 'y = 1\n'); self.go(full=True); self.assertEqual(self.ran, ['b', 'c', 'a', 'd']); self.assertNotIn('no full run', self.said)

    def test_a_result_stands_for_its_parts(self):
        self.go()
        for f, said in (('dec/tools/decompile.py', 'decompiler'), ('lib', 'library'), ('server', 'library'), ('tc/TLINK.EXE', 'toolchain')):
            add(self.at(f), 'y = 2\n'); code, s = self.go(); self.assertEqual((code, s['mode'], sorted(self.ran)), (0, 'incremental', list('abcd')), f); self.assertIn(said, s['changed_since']); self.assertIn(f'the {said} changed: no full run is needed for it', self.said)
        add(self.at('dec/tools/decompile.py'), '# a comment\n'); self.go(); self.assertEqual(self.ran, []);
        # one program that is built by another compiler: a run of a part of the list has not changed anything
        c = open(self.at('d/exhume.toml')).read(); open(self.at('d/exhume.toml'), 'w').write(c.replace('native = "tcc101"\n', '')); self.go(); self.assertEqual(self.ran, ['d'])
        for only in ('a', 'd'): _, s = self.go(only=[only]); self.assertEqual((s['changed_since'], self.ran), ([], []))
        add(self.at('lib'), 'z = 1\n'); _, s = self.go(only=['a']); self.assertEqual(s['changed_since'], ['library']); _, s = self.go(); self.assertEqual((s['changed_since'], len(self.ran)), (['library'], 3)); self.go(without=['cuts']); self.assertEqual(len(self.ran), 4)

    def test_order(self):
        self.go(); self.asked['a'][0][2] = 'another'; add(self.at('dec/tools/decompile.py'), 'y = 2\n'); _, s = self.go(); self.assertEqual(self.ran, ['b', 'c', 'a', 'd']); add(self.at('dec/tools/decompile.py'), 'y = 3\n'); self.go(); self.assertEqual(self.ran, ['a', 'b', 'c', 'd'])
        self.assertEqual(self.before, {'a' * 64})                # and what changed then is asked again now

    def test_serious(self):
        self.go(); add(self.at('dec/tools/decompile.py'), 'y = 2\n'); self.results['b'] = result(match=2, wall=10.0); code, s = self.go(); self.assertEqual((code, s['complete']), (0, True)); self.assertEqual({p['name']: p['changed'] for p in s['programs']}, dict(a={}, b={'match': [3, 2]}, c={}, d={}))
        for bad in (dict(equal=False), dict(failed='link: OSError')):
            add(self.at('dec/tools/decompile.py'), 'y = 3\n'); self.results['b'] = result(match=2, wall=10.0, **bad); code, s = self.go(); self.assertEqual((code, s['complete'], self.ran, s['not_run']), (1, False, ['b'], ['c', 'a', 'd'])); self.assertIn('b: ', s['stopped']); self.assertIn('STOPPED', self.said)
            self.assertEqual([p['exact'] for p in s['programs']], [None, 2, None, None])
            code, s = self.go(go_on=True); self.assertEqual((code, s['complete'], self.ran), (1, False, ['b', 'c', 'a', 'd']))       # nothing of either is kept
        self.results['b'] = result(match=2, wall=10.0); self.assertEqual(self.go()[0], 0); self.assertEqual(len(self.ran), 4)

    def test_a_wrong_answer(self):
        self.go(); self.wrong = {'a' * 64: 'judge: another answer'}; code, s = self.go(); self.assertEqual((code, s['complete'], s['sample']['different']), (1, False, 1)); self.assertIn('--full', self.said); self.wrong = {}
        code, s = self.go(); self.assertEqual((code, s['programs']), (2, [])); self.assertIn('not what is answered now', s['needs_full'])
        self.assertEqual(self.go(full=True, only=['a'])[0], 0); self.assertEqual(self.go()[0], 2); self.assertEqual(self.go(full=True)[0], 0); self.assertEqual(self.go()[0], 0)
        add(self.at('dec/tools/decompile.py'), 'y = 2\n'); self.results['a']['flows'] = [['k', False]]; self.assertEqual(self.go()[0], 1)

    def test_cut(self):
        """a run that is killed says that it did not end"""
        def killed(*a): raise KeyboardInterrupt
        with mock.patch.object(sieverun, 'run', killed), self.assertRaises(KeyboardInterrupt): self.go()
        s = json.load(open(self.at('run1/summary.json'))); self.assertEqual((s['complete'], s['stopped']), (False, 'it did not get to its end')); self.assertEqual(self.go()[0], 0); self.assertEqual(len(self.ran), 4)

    def test_the_keys_changed(self):
        self.go(); k = sieverun.Kept(answers.Cache(self.at('cache'))); s = k.get('state'); s['parts']['cache'] = ['as it was']; k.put(s, 'state'); code, s = self.go(); self.assertEqual((code, s['complete']), (2, False)); self.assertIn('answers.py', s['needs_full']); self.assertEqual(self.go(full=True)[0], 0); self.assertEqual(self.go()[0], 0)

    def test_summary(self):
        _, s = self.go(); a, b = s['programs'][:2]; self.assertEqual(a['exact_functions'], ['00000', '00001', '00002']); self.assertEqual(a['equal_files'], ['M0000']); self.assertNotIn('M0000', json.dumps(b)); self.assertNotIn('exact_functions', b); self.assertEqual((b['exact'], b['files'], b['compiles'], b['truth'], b['reused_from']), (3, 2, 40, None, None))
        self.assertEqual(set(s['hashes']), {'cache', 'stage', 'decompiler', 'library', 'toolchain', 'judge'}); add(self.at('lib'), 'y'); self.results['b'] = result(match=2); _, s = self.go(); self.assertNotIn('lost', json.dumps(s['programs'][1])); self.assertNotIn('00002', self.said)

    def test_lists(self):
        def bad(t, said):
            open(self.at('bad.toml'), 'w').write(t)
            with self.assertRaises(SystemExit) as e: sieverun.programs(self.at('bad.toml'))
            self.assertIn(said, str(e.exception))
        one = '[[program]]\nname = "a"\nconfig = "a/exhume.toml"\n'; bad('', 'no programs')
        for n in ('../a', '/a', '.', '..', '.tmp', 'b/a', '', 'summary.json', 'a.log'): bad(one.replace('"a"', f'"{n}"'), 'no name for a directory'); bad(one * 2, 'not one program'); bad(one + 'colour = 1\n', 'unknown colour'); bad('[[program]]\nname = "a"\n', 'no config'); bad(one.replace('a/', 'z/'), 'there is no')


@unittest.skipIf(lacking(), lacking())
class Asked(unittest.TestCase):
    def test_nothing_outside(self):
        """a program whose configuration has every place it can name somewhere else, and two runs of it at the same time: what is there
        stays as it was, and there is nothing new, not even for a while in the system's directory for that"""
        with tempfile.TemporaryDirectory() as d:
            at = lambda *p: os.path.join(d, *p); small(at('p')); os.makedirs(at('theirs/build/exe2c')); os.makedirs(at('theirs/tmp')); c = open(at('p/exhume.toml')).read(); names = dict(src='src', targets='targets', symbols='symbols.tsv', matched='matched.txt', map='map', build='build', queue='queue', include='include')
            c = ''.join(l for l in c.splitlines(True) if l.split('=')[0].strip() not in (*names, 'root')); places = ''.join(f'{k} = {json.dumps(at("theirs", v))}\n' for k, v in names.items())
            open(at('p/exhume.toml'), 'w').write(c.replace('[project]\n', '[project]\nroot = "."\n' + places, 1) + f'[exe2c]\nout = {json.dumps(at("theirs/build/exe2c"))}\n[rebuild]\nout = {json.dumps(at("theirs/rebuild"))}\n')
            for f in ('build/exe2c/exe2c.json', 'symbols.tsv', 'matched.txt'): open(at('theirs', f), 'w').write('of an earlier run')
            open(at('list.toml'), 'w').write('[[program]]\nname = "p"\nconfig = "p/exhume.toml"\n'); there = lambda: sorted((p, os.stat(p).st_mtime_ns) for w in ('p', 'theirs') for a, D, F in os.walk(at(w)) for p in [a, *(os.path.join(a, f) for f in F)]); was = there()
            env = dict(os.environ, TMPDIR=at('theirs/tmp'), TCC101_ROOT=''); go = lambda n, *a: subprocess.Popen([sys.executable, os.path.join(TOOLS, 'sieve.py'), 'programs', at('list.toml'), '--out', at(n), '--cache', at('cache'), '--processes', '2', *a], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
            two = [go('run1'), go('run2')]; said = [p.communicate()[0] for p in two]; self.assertEqual([p.returncode for p in two], [0, 0], said); self.assertEqual(there(), was); r = [json.load(open(at(n, 'p/result.json'))) for n in ('run1', 'run2')]
            for x in r: self.assertEqual((x['match'], x['link']['equal'], x['failed']), (2, True, None))
            self.assertEqual(r[0]['texts'], r[1]['texts'])
            for n in ('run1', 'run2'): self.assertTrue(os.path.exists(at(n, 'p/build/exe2c/files.json'))); self.assertEqual(sorted(os.listdir(at(n))), ['p', 'p.log', 'summary.json'])
            self.assertEqual(sorted(os.listdir(d)), ['cache', 'list.toml', 'p', 'run1', 'run2', 'theirs'])

    def test_a_planted_answer(self):
        """every answer of a run asked again is the same; one put in the cache in its place is found, and a full run puts it right"""
        with tempfile.TemporaryDirectory() as d:
            at = lambda *p: os.path.join(d, *p); small(at('p')); open(at('list.toml'), 'w').write('[[program]]\nname = "p"\nconfig = "p/exhume.toml"\n'); n = iter(range(9))
            def go(*a): out = at(f'run{next(n)}'); r = subprocess.run([sys.executable, os.path.join(TOOLS, 'sieve.py'), 'programs', at('list.toml'), '--out', out, '--cache', at('cache'), '--processes', '3', '--sample', '1000', *a], capture_output=True, text=True); return r.returncode, json.load(open(os.path.join(out, 'summary.json'))), r.stdout + r.stderr
            code, s, said = go(); self.assertEqual((code, s['programs'][0]['exact'], s['programs'][0]['link_equal']), (0, 2, True), said)
            code, s, said = go(); m = s['sample']; self.assertEqual((code, m['different'], m['gone']), (0, 0, 0), said); self.assertEqual(m['asked_again'], m['from_cache']); self.assertGreater(m['asked_again'], 8)
            c = answers.Cache(at('cache'), run='planted'); k, e = next((k, e) for a, _, L in os.walk(at('cache/answers')) for k in L for e in [c.entry(k)] if e['kind'] == 'judge'); c.put(k, 'judge', e['question'], (not e['answer'][0], ''), 1)
            code, s, said = go(); self.assertEqual((code, s['sample']['different'], s['complete']), (1, 1, False), said); self.assertIn(k[:16], said); self.assertEqual(go()[0], 2)
            code, s, said = go('--full'); self.assertEqual((code, s['other_than_kept']), (0, 1), said); self.assertEqual(go()[0], 0)


if __name__ == '__main__': unittest.main()

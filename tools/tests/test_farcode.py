"""The large model (tools/farcode.py, tools/objwrite.py): the objects of a program with far variables,
functions' addresses and calls inside a file, and the judge on one function whose C needs stand-ins for
the others of its file. As test_exeobj.py, skipped without Turbo C++ 1.01 and a DOS.

    .venv/bin/python -m unittest tools.tests.test_farcode
"""
import os, re, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_exeobj import build, missing, STUB

FAR = """extern int outer(int), later(int), second(int); extern void take(int (*f)(int)); int (*slot)(int); int which; int (*tab[2])(int) = { outer, 0 };
char far big[100]; extern char far other[50]; extern char far more[50];
static int own(int a) { return a + 1; }
static int twin(int a) { return a + 2; }
int calls(int a) { take(own); take(outer); slot = twin; return own(a) + outer(a) + later(1) + second(2) + (*slot)(3); }
int later(int a) { return twin(a); }
int second(int a) { return own(a) * 2; }
char bytes(int i) { big[i] = 1; other[3] = 2; more[i] = 5; return big[2] + other[i]; }
int cases(int i) { switch (i) { case 1: return 5; case 2: return 7; case 3: return 9; case 4: return 1; case 5: return 2; } return slot == own ? 1 : tab[0] == outer; }
"""
REST = """#include <stdio.h>
char far other[50]; char far more[50]; extern int calls(int), cases(int); extern char bytes(int); extern int which;
int outer(int n) { which = n; return n * 3; }
void take(int (*f)(int)) { which += (*f)(4); }
int main(void) { printf("%d %d %d\\n", calls(3), cases(2), bytes(4)); return which; }
"""


@unittest.skipIf(missing(), missing())
class Large(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import exe2c, objtruth
        from unittest import mock
        cls.d = d = tempfile.mkdtemp(prefix='far'); cls.addClassCleanup(shutil.rmtree, d, True); build(d, 'l', {'REST': ('-O', REST), 'FAR': ('-G -O', FAR)})
        t = os.path.join(d, 'stub', 'tools'); os.makedirs(t); open(os.path.join(t, 'decompile.py'), 'w').write(STUB); open(os.path.join(t, 'objview.py'), 'w').write('from decompile import Object\n')
        with mock.patch.dict(os.environ): os.environ.pop('EXHUME_DECOMPILER', None); cls.S = S = exe2c.Stage(os.path.join(d, 'exhume.toml'))
        S.step_objects(); cls.counts, cls.T, cls.R = objtruth.compare(S.out, d)
        for x in ('src', 'targets', 'obj'): os.makedirs(os.path.join(S.out, x), exist_ok=True)
        S.symbols()

    def test_objects(self):
        n = self.counts
        self.assertEqual((n['fixups: missed'], n['fixups: invented'], n['fixups: of another kind'], n['calls: missed'], n['modules: limits missed'], n['modules: limits invented']), (0,) * 6, self.R['lost'])
        self.assertGreater(n['fixups: found'], 40)

    def judge(self, *texts):
        P = self.S.P; a = self.T['publics']; f = P.at[a['_calls']]; F = [g for g in f.module.fns if g.start < f.start]; fn = lambda n: P.at[a[n]].name[1:]
        names = dict(me=f.name[1:], own=F[0].name[1:], twin=F[1].name[1:], later=fn('_later'), second=fn('_second'), outer=fn('_outer'), take=fn('_take'), slot=f'g_{a["_slot"] - self.T["dg"]:04X}'); files = []
        for k, t in enumerate(texts):
            e = dict(name=f.name, start=f.start, end=f.end, opts='-ml -G -O', stem=f'T{k}'); files.append(self.S.source(e, re.sub(r'\$(\w+)', lambda m: names[m.group(1)], t)))
        r = self.S.judge(files); return [r[p] for p in files]

    def test_stand_ins(self):
        """a call to an earlier function of the file, to a later one, to another file's, and addresses of each"""
        head = 'extern int $outer(int); extern void $take(int (*f)(int)); extern int (*$slot)(int); int $later(int); int $second(int);\n'
        own, twin = 'int $own(int a) { return 0; }\n', 'int $twin(int a) { return 0; }\n'; tail = 'int $later(int a) { return 0; }\nint $second(int a) { return 0; }\n'
        body = 'int $me(int a)\n{\n    $take($own); $take($outer); $slot = $twin; return $own(a) + $outer(a) + $later(1) + $second(2) + (*$slot)(3);\n}\n'
        good, *bad = self.judge(head + own + twin + body + tail,
                                head + own + twin + body.replace('return $own(a)', 'return $twin(a)') + tail, head + own + twin + body.replace('$take($own)', '$take($twin)') + tail,
                                head + own + twin + body.replace('$later(1)', '$second(1)').replace('$second(2)', '$later(2)') + tail,
                                (head + twin + body + tail).replace('int $later(int);', 'int $later(int); extern int $own(int);'))
        self.assertTrue(good[0], good[1])
        for ok, why in bad: self.assertFalse(ok, why)


if __name__ == '__main__':
    unittest.main()

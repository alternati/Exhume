"""The assembler of what has no right C (tools/codemap.py, tools/objasm.py): small programs with hand-written code in them are
built by Turbo C++ 1.01, TASM and TLINK, read from their EXE alone, and written as TASM source, the C files too, as if none of
their C were right. The sources have to give the EXE again with no byte copied; what is data in the code has to stay data; and a
change in a source has to show at its place and at no other. As test_link.py, whose programs it uses too, it needs the toolchain.

    .venv/bin/python -m unittest tools.tests.test_objasm
"""
import concurrent.futures as cf, os, re, shutil, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
from test_exeobj import missing
import test_link

TEXT = 'PQRS, WORDS THAT READ AS CODE'                            # push ax, push cx, push dx, push bx, sub al,20h ...
# {near} the distance of its procedures, {arg} where the parameter is, {ret} what goes back to an address the code pushed
HAND = '''{seg}_TEXT segment byte public 'CODE'
        assume cs:{seg}_TEXT
        public _said,_hand,_hook
say     proc near
        pop     si
again:  lods    byte ptr cs:[si]
        or      al,al
        jnz     again
        push    si
        ret
say     endp
_said   proc {near}
        call    say
        db      '{text}',0
        mov     ax,1
        ret
_said   endp
_hand   proc {near}
        mov     bx,sp
        mov     bx,ss:[bx+{arg}]
        cmp     bx,2
        ja      out1
        shl     bx,1
        jmp     word ptr cs:tab[bx]
tab     dw      one,two,three
one:    mov     ax,1
        ret
two:    inc     word ptr cs:count
        mov     ax,cs:count
        ret
three:  {push}
        mov     ax,offset back
        push    ax
        {ret}
        db      0B8h,1,2
back:   mov     ax,3
out1:   ret
count   dw      0
_hand   endp
_hook   proc {near}
        push    ds
        push    cs
        pop     ds
        mov     dx,offset tick
        mov     ax,251Ch
        int     21h
        db      0A1h                    ; mov ax,ds:count, with DS this segment
        dw      offset count
        pop     ds
        ret
_hook   endp
tick:   push    ax
        inc     word ptr cs:count
        pop     ax
        iret
{seg}_TEXT ends
        end
'''
C = 'extern int {f} said(void), {f} hand(int), {f} hook(void); int kept[3] = {{ 1, 2, 3 }}; char *name = "a name"; int main(void) {{ hook(); return said() + hand(kept[1]) + name[0]; }}\n'


def hand(model):
    far = model in 'mlh'; seg = 'HAND' if far else ''
    return dict(files={'MAIN': ('-G -O', C.format(f='far' if far else 'near')), 'HAND': ('asm', HAND.format(seg=seg, near='far' if far else 'near', arg=4 if far else 2, text=TEXT, push='push    cs' if far else 'nop', ret='retf' if far else 'ret'))})


CHECKED = dict(files={'MAIN': ('-N', 'extern int more(int); int main(void) { return more(2); }\n'), 'MORE': ('-N', 'int kept = 4; int more(int n) { char room[40]; room[n] = kept; return room[n]; }\n')})


# a file of which the second function is not right: its C is without it, so that the strings, and the functions behind, have other places there. {{0}} a function's name, {{a}} a variable's
SPLIT = '''int {a} = 4; int {b}[3] = {{ 5, 6, 7 }};
int {2}(int n);
static int own(int n) {{ return n * 77; }}
int {0}(int n) {{ {b}[1] = n; return {2}(n) + {b}[n] + own(n); }}
%sint {2}(int n) {{ switch (n) {{ case 0: return {0}(3); case 1: puts("another"); return 9; case 2: return {a}; case 3: return 2; case 4: return 8; }} return {b}[2]; }}
'''
SECOND = 'int {1}(int n) {{ puts("one string"); return {a} += n * 1234 + *{b}; }}\n'
NAMES = {'0': 'first', '1': 'second', '2': 'third', 'a': 'kept', 'b': 'three'}


def split(P, model, change=lambda t: t, m=None):
    """{module: (object, object without `static`, the functions)} of the C of SPLIT's file without the second function, in the names of the program P"""
    import tcc101
    m = next(m for m in P.mods if len(m.fns) == 4); f = sorted(m.fns, key=lambda f: f.start); v = sorted({int(a[3:], 16): n for n, a in P.given.items() if a[:3] == 'DS:' and m.data[0] <= int(a[3:], 16) < m.data[1]}.items())
    names = {'0': f[1].name[1:], '1': f[2].name[1:], '2': f[3].name[1:], 'a': v[0][1][1:], 'b': v[1][1][1:]}; t = change((SPLIT % '').format(*[names[k] for k in '012'], **names).replace('own', f[0].name[1:]))
    comp = lambda t: tcc101.Compiler().compile(['-c', '-w-', '-m' + model, '-G', '-O', 'T.C'], files={'T.C': t.encode()}, root=test_link.TC).outputs['T.OBJ']
    return {m.name: (comp(t), comp(t.replace('static ', '')), [f[0], f[1], f[3]])}


def written(d, model, p, right=False, C=lambda P: {}):
    """(program, {object: what it came to}, the comparison) of the program p, all of it from assembler but the functions of C"""
    import exeobj, objasm, relink
    test_link.make(d, model, p); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write()
    files = [dict(name=m.name, exe='differs', wrong={}) for m in P.mods]; os.environ.setdefault('EXHUME_TASM', os.path.dirname(test_link.TASM)); cfg = objasm.assembler(P.r.cfg)
    if not cfg: raise unittest.SkipTest('no TASM in ' + test_link.TASM)
    cfg.asm_jobs = 1; res, errs = objasm.program(P, files, os.path.join(d, 'asm'), {}, {f.start for f in P.fns} if right else set(), lambda where, jobs: objasm.assemble(cfg, where, jobs), C(P))
    if res is None: raise AssertionError(errs)
    return P, res, relink.link(P, files, os.path.join(d, 'link'))[:2], cfg, files


def source(d, n):
    with open(os.path.join(d, 'asm', n + '.ASM'), encoding='latin1', newline='') as f: return f.read().replace('\r\n', '\n')


def one(job):
    name, model = job; d = tempfile.mkdtemp(prefix='objasm')
    try: P, res, (c, rows), _, _ = written(d, model, test_link.PROGRAMS[name][1]); return job, (c['differ'], c['header'], c['relocations']), {n: r['why'] for n, r in res.items() if not r['linked']}
    except unittest.SkipTest as x: return job, 'skip', str(x)
    except (Exception, SystemExit) as x: return job, None, repr(x)
    finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Written(unittest.TestCase):
    def temp(self): d = tempfile.mkdtemp(prefix='objasm'); self.addCleanup(shutil.rmtree, d, True); return d

    def test_hand(self):
        """text and numbers in the code are data, with their reason; what the code reaches by a table, a pushed address or an interrupt's vector is instructions"""
        for model in 'sc':
            with self.subTest(model):
                d = self.temp(); P, res, (c, rows), cfg, files = written(d, model, hand(model)); self.assertEqual((c['differ'], c['relocations'], [r for r in rows if r[1] in ('copied', 'between') and r[2] + r[3]]), ({}, 'the same', []), res)
                t = '\n'.join(source(d, n) for n in res); self.assertIn(TEXT, t.replace("'\n        db      '", '')); self.assertNotRegex(t, r'push    dx\n        push    bx\n        sub     al,'); self.assertIn('behind a call to a routine that takes its return address', t)
                # the number behind the pushed return, which would read as `mov ax,201h`
                self.assertNotIn('ax,201h', t); self.assertRegex(t, r'; data: nothing shows what this is\n        db      0B8h,1h,2h\n')
                self.assertRegex(t, r'dw      offset (\w+)\n        dw      offset (\w+)\n        dw      offset (\w+)\n'); self.assertRegex(t, r'mov     ax,offset \w+\n        push    ax\n'); self.assertRegex(t, r'mov     dx,offset (\w+)\n        mov     ax,251Ch'); self.assertRegex(t, r':\n(; code.*\n)?        push    ax\n        inc     word ptr cs:\w+\n        pop     ax\n        iret\n')
                self.assertRegex(t, r'assume  ds:_TEXT\n        mov     ax,word ptr ds:\[offset \w+\]\n        assume  ds:DGROUP\n')
                self.assertRegex(t, r'; data: the code reads or writes it as data\n        db      0h,0h\n')

    def test_change(self):
        """one number of an instruction and one datum changed in a source: the linked EXE differs there, and nowhere else"""
        import objasm, relink, fixups
        d = self.temp(); P, res, (c, rows), cfg, files = written(d, 's', hand('s')); seen = {}
        for st in sorted(res):
            was = P.source.objs[st]
            for k, t in objasm.faults(source(d, st)):
                if k in seen: continue
                b = objasm.assemble(cfg, os.path.join(d, 'f'), {st: t})[st][1]; at = b and objasm.moved(was, b)
                if not at: continue
                self.assertEqual(len(at), 1); code, data = objasm.layout(P, st, fixups.fixups(was)); g, x = at[0]; P.source.objs[st] = b; self.assertIsNotNone(relink.link(P, files, os.path.join(d, k))[0]); P.source.objs[st] = was
                seen[k] = relink.places(os.path.join(d, 'link'), os.path.join(d, k)); self.assertEqual(seen[k], [code[g][0] + x if g in code else P.dg + data[g] + x])
        self.assertEqual(sorted(seen), ['datum', 'instruction'])

    def test_judge(self):
        """an assembled object that says something else than the copy is not taken for it"""
        import objasm
        d = self.temp(); P, res, _, cfg, files = written(d, 's', hand('s')); st = next(n for n in res if TEXT[:20] in source(d, n)); b = P.source.objs[st]; e = objasm.effect(b); t = source(d, st); self.assertEqual(objasm.unlike(e, e), '')
        for a, z in (("'PQRS", "'PQRT"), ('jmp     word ptr cs:', 'jmp     word ptr cs:2+'), ('public  _said', 'public  say'), ("segment word public 'DATA'", "segment para public 'DATA'")):
            if a in t: x = objasm.assemble(cfg, os.path.join(d, 'j'), {st: t.replace(a, z)})[st][1]; self.assertTrue(x is None or objasm.unlike(e, objasm.effect(x)), a)

    def test_checked(self):
        """the word that a stack check compares SP with is the library's, and is counted from DGROUP though its fixup names no frame"""
        for model in 'smclh':
            with self.subTest(model):
                d = self.temp(); P, res, (c, rows), _, _ = written(d, model, CHECKED, True); self.assertEqual((c['differ'], c['relocations'], {n: r['why'] for n, r in res.items() if not r['linked']}), ({}, 'the same', {}))
                t = '\n'.join(source(d, n) for n in res); self.assertRegex(t, r'cmp     (word ptr )?.*(___brklvl|__stklen)'); self.assertIn('; (the C of this function is right, in files/', t)

    def test_split(self):
        """in a file with one function that is not right the others come from their C, whose strings and functions lie elsewhere; a function
        whose C says something else than the EXE does not; and what is changed in the C is changed in the EXE"""
        import objasm, relink, fixups
        p = dict(files={'MAIN': ('-G -O', 'extern int first(int), second(int); int seen[2] = { 8, 9 }; int main(void) { puts("the first file"); return first(seen[1]) + second(2); }\n'), 'MORE': ('-G -O', (SPLIT % SECOND).format(*[NAMES[k] for k in '012'], **NAMES))})
        for model in 'smclh':
            with self.subTest(model):
                d = self.temp(); P, res, (c, rows), cfg, files = written(d, model, p, C=lambda P: split(P, model)); (st, (_, _, fns)), = split(P, model).items(); t = source(d, st); own, first, second, third = sorted(next(m for m in P.mods if m.name == st).fns, key=lambda f: f.start)
                self.assertEqual((c['differ'], c['relocations'], {n: r['why'] for n, r in res.items() if not r['linked']}), ({}, 'the same', {})); self.assertEqual([x[3] for x in res[st]['C']], [f.name for f in fns])
                self.assertEqual(t.count('; from its C, in files/'), 3); self.assertIn('4D2h', t); self.assertNotIn('4Dh', t); self.assertEqual(sum(res[st]['instructions'].values()) + res[st]['data'].get('encoding', 0), second.end - second.start)
                m = next(m for m in P.mods if m.name == st); was = P.source.objs[st]; other = split(P, model, lambda t: t.replace('return 9', 'return 11'))[st]
                self.assertEqual([x[3] for x in objasm.compiled(P, m, P.source.copies[st], *other)[1]], [own.name, first.name]); b = objasm.compiled(P, m, was, *other, False)[0]; (g, x), = objasm.moved(was, b)
                # an object can have a name of its own as an external one too: it is the same place
                ref = P.source.copies[st]; o = fixups.fixups(ref); segs, body, fx = objasm.parts(o, ref); name = next(n for n, (_, z) in o['pubs'].items() if n.startswith('_g_') and z); k, z = o['pubs'][name]; n = 0
                for f in o['fixups']:
                    if f['loc'] == 1 and f['rel'] and (f['target'] == (0, k) or f['target'][0] == 2 and o['ext'][f['target'][1]] == name) and objasm.held(o, f) == z: fx[f['seg']][f['off']] = f['loc'], f['rel'], f['frame'], (2, len(o['ext'])); body[f['seg']][f['off']:f['off'] + 2] = b'\0\0'; n += 1
                self.assertTrue(n); again = objasm.write(o, ref, objasm.full(segs, body), fx, o['ext'][1:] + [name], objasm.order(o)); self.assertEqual(objasm.effect(again), objasm.effect(ref)); self.assertEqual(len(objasm.compiled(P, m, again, *split(P, model)[st])[1]), 3)
                P.source.objs[st] = b; self.assertIsNotNone(relink.link(P, files, os.path.join(d, 'k'))[0]); self.assertEqual(relink.places(os.path.join(d, 'link'), os.path.join(d, 'k')), [m.start + x]); self.assertTrue(third.start <= m.start + x < third.end)

    def test_same_twice(self):
        got = []
        for _ in range(2): d = self.temp(); P, res, _, _, _ = written(d, 'c', hand('c')); got.append({n: source(d, n) for n in res})
        self.assertTrue(got[0]); self.assertEqual(*got)

    def test_programs(self):
        """the programs of test_link.py, which have what a linker lays besides the files: nothing of them is copied"""
        with cf.ProcessPoolExecutor(min(6, os.cpu_count() or 1)) as ex: got = list(ex.map(one, [(n, m) for n, (models, _) in test_link.PROGRAMS.items() for m in models + ('mh' if n in ('startup', 'own_variable', 'far_data') else '')]))
        for job, c, why in got:
            with self.subTest(job):
                if c == 'skip': self.skipTest(why)
                self.assertEqual((c, why), (({}, [], 'the same'), {}))


if __name__ == '__main__': unittest.main()

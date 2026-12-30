"""Hand-written files in segments of their own among the C files of a program with far code (tools/handcode.py): programs of
C files and TASM files, before, between and behind each other, are built by Turbo C++ 1.01, TASM and TLINK and read from their
EXE alone. Where each segment begins is compared with the linker's map, and what is instructions and what is data with TASM's
listing; the program is linked again with nothing copied. As test_link.py, it needs the toolchain.

    .venv/bin/python -m unittest tools.tests.test_handcode
"""
import concurrent.futures as cf, os, re, shutil, struct, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); TOOLS = os.path.dirname(HERE); sys.path[:0] = [HERE, TOOLS]
from test_exeobj import missing
import test_link, test_objasm
from test_link import A

# before the first C file: frameless and framed, data in front of the code, a table of jumps, near helpers
FIRST = '''FIRST_TEXT segment word public 'CODE'
        assume cs:FIRST_TEXT
        public _pick,_sum
names   db      'ONE TWO THREE',0
tab     dw      p0,p1,p2
_pick   proc far
        mov     bx,sp
        mov     bx,ss:[bx+4]
        cmp     bx,2
        ja      p1
        shl     bx,1
        jmp     word ptr cs:tab[bx]
p0:     mov     ax,7
        ret
p1:     mov     ax,1
        call    twice
        ret
p2:     mov     bx,4
        mov     al,cs:names[bx]
        cbw
        ret
_pick   endp
twice   proc near
        add     ax,ax
        ret
twice   endp
_sum    proc far
        push    bp
        mov     bp,sp
        push    si
        mov     cx,[bp+6]
        xor     ax,ax
        mov     si,cx
s1:     add     ax,si
        dec     si
        loop    s1
        pop     si
        pop     bp
        ret
_sum    endp
FIRST_TEXT ends
        end
'''
MAIN = A + '''extern int far pick(int), far sum(int), far blit(int, int), far more(int), far snd(int), far hook(void), far last(int);
int kept = 5; char *title = "the title";
int far shown(int n) { printf("%d %s\\n", n, title); return n + kept; }
int main(void) { int i, k = 0; hook(); for (i = 0; i < 4; i++) k += pick(i) + sum(i + 1); k += blit(k, 3) + more(2) + snd(k) + last(1); return shown(k); }
'''
# between C files: calls C and is called; reads a variable of C by its segment; calls the next hand file with registers; data at its end
BLIT = '''        extrn   _more:far,_kept:word,square:far
BLIT_TEXT segment byte public 'CODE'
        assume cs:BLIT_TEXT
        public _blit,mask_
_blit   proc far
        push    bp
        mov     bp,sp
        push    ds
        push    si
        push    di
        mov     ax,seg _kept
        mov     ds,ax
        mov     ax,ds:_kept
        add     ax,[bp+6]
        push    cs
        pop     ds
        mov     si,offset mask_
        lodsb
        mov     cx,[bp+8]
        rep     lodsb
        cbw
        mov     bx,ax
        pop     di
        pop     si
        pop     ds
        call    square
        push    ax
        push    ax
        call    _more
        pop     cx
        pop     cx
        add     ax,cx
        inc     word ptr cs:times
        pop     bp
        ret
_blit   endp
mask_   db      80h,40h,20h,10h,8,4,2,1
times   dw      0
BLIT_TEXT ends
        end
'''
MATHS = '''MATHS_TEXT segment para public 'CODE'
        assume cs:MATHS_TEXT
        public square,rand_,_seed
seed    dw      1234h
square  proc far
        mov     ax,bx
        imul    bx
        ret
square  endp
rand_   proc far
        mov     ax,cs:seed
        mov     dx,8405h
        mul     dx
        inc     ax
        mov     cs:seed,ax
        ret
rand_   endp
_seed   proc far
        push    ax
        pop     cs:seed
        ret
_seed   endp
MATHS_TEXT ends
        end
'''
MORE = A + '''extern int far shown(int); extern int far rnd(int); int count; static int held[4] = { 1, 2, 3, 4 };
static int own(int n) { return held[n & 3] * n; }
int far more(int n) { count += n; if (n > 100) return shown(n); puts("more"); return own(n) + rnd(n); }
int far rnd(int n) { return n * 3 + count; }
'''
# a resident kind of file: text and state in the code, an interrupt's routine, a self-made return; loads its own segment as data
SOUND = '''        extrn   rand_:far
SOUND_TEXT segment word public 'CODE'
        assume cs:SOUND_TEXT
        public _snd,_hook
        db      'SOUND DRIVER 1.0',0
old     dd      0
ticks   dw      0
_hook   proc far
        push    ds
        mov     ax,SOUND_TEXT
        mov     ds,ax
        assume  ds:SOUND_TEXT
        mov     ax,3560h
        int     21h
        mov     word ptr old,bx
        mov     word ptr old+2,es
        mov     dx,offset tick
        mov     ax,2560h
        int     21h
        pop     ds
        assume  ds:nothing
        ret
_hook   endp
tick    proc far
        push    ax
        inc     cs:ticks
        pop     ax
        iret
tick    endp
_snd    proc far
        int     60h
        call    rand_
        mov     ax,cs:ticks
        jmp     short s2
        db      0EAh,1
s2:     ret
_snd    endp
SOUND_TEXT ends
        end
'''
LAST = A + '''extern int far tail(int); extern int far more(int); typedef int (far *F)(int); F way[2] = { tail, more };
int far last(int n) { int i, k = 0; for (i = 0; i < 2; i++) k += (*way[i])(n + i); puts("last"); return k; }
'''
# only the data name it; and it has a routine that nothing calls
TAIL = '''TAIL_TEXT segment word public 'CODE'
        assume cs:TAIL_TEXT
        public _tail,_never
_never  proc far
        cli
        mov     dx,3D9h
        in      al,dx
        xchg    al,ah
        out     dx,al
        ret
_never  endp
_tail   proc far
        mov     bx,sp
        mov     ax,ss:[bx+4]
        neg     ax
        ret
_tail   endp
TAIL_TEXT ends
        end
'''
KINDS = dict(FIRST=('asm', FIRST), MAIN=('-G -O', MAIN), BLIT=('asm', BLIT), MATHS=('asm', MATHS), MORE=('-G -O', MORE), SOUND=('asm', SOUND), LAST=('-O', LAST), TAIL=('asm', TAIL))
# simplified segments with data in DGROUP, C's names and a parameter; a pascal routine; a far jump; a table of far addresses in the code
SIMPLE = """        .MODEL large
        extrn _count:word,_more:far
        .DATA
        public _shape
_shape  db 1,2,3,4,5,6,7,8,9
kept    dw 77
        .CODE
        public _area,PAINT,_leap,_go
_area   proc far
        push bp
        mov bp,sp
        mov ax,[bp+6]
        mul word ptr [bp+8]
        add ax,kept
        pop bp
        ret
_area   endp
PAINT   proc far
        push bp
        mov bp,sp
        push ds
        push si
        mov si,[bp+6]
        and si,7
        mov al,_shape[si]
        cbw
        add _count,ax
        pop si
        pop ds
        pop bp
        ret 2
PAINT   endp
_leap   proc far
        jmp far ptr _more
_leap   endp
ways    dd _more,_area,near1
_go     proc far
        mov bx,sp
        mov bx,ss:[bx+4]
        and bx,1
        shl bx,1
        shl bx,1
        push bx
        push bx
        call cs:ways[bx]
        pop bx
        pop bx
        ret
_go     endp
near1   proc far
        xor ax,ax
        ret
near1   endp
        end
"""
# two files of one segment; the second calls the first near, and has the name of the segment as data
PARTA = """ENGINE  segment word public 'CODE'
        assume cs:ENGINE
        public _setup,helper,cell
cell    dw 3 dup(0)
helper  proc near
        add ax,cs:cell
        ret
helper  endp
_setup  proc far
        mov cs:cell,7
        mov word ptr cs:patch+1,99
patch:  mov ax,0
        call helper
        ret
_setup  endp
ENGINE  ends
        end
"""
PARTB = """ENGINE  segment word public 'CODE'
        extrn helper:near,cell:word
        assume cs:ENGINE
        public _step
_step   proc far
        push ds
        mov ax,ENGINE
        mov ds,ax
        assume ds:ENGINE
        mov ax,cell
        inc cell
        call helper
        pop ds
        ret
own     dw ENGINE
_step   endp
ENGINE  ends
        end
"""
# nothing but data in a segment of class CODE, of some size, named by its segment alone
FONT = """FONT_SEG segment para public 'CODE'
        public _font
_font   label byte
        rept 200
        db 3Ch,42h,81h,81h,0FFh,81h,81h,0
        endm
        dw 0,0,0
FONT_SEG ends
        end
"""
USER = """        extrn _font:byte
USER_TEXT segment word public 'CODE'
        assume cs:USER_TEXT
        public _glyph
_glyph  proc far
        push bp
        mov bp,sp
        push es
        push di
        mov ax,seg _font
        mov es,ax
        mov di,[bp+6]
        shl di,1
        shl di,1
        shl di,1
        mov al,es:_font[di+4]
        xor ah,ah
        pop di
        pop es
        pop bp
        ret
_glyph  endp
USER_TEXT ends
        end
"""
WM = A + """extern int far area(int, int); extern void far pascal paint(int); extern int far leap(int), far go(int), far setup(void), far step(void), far glyph(int), far more(int);
int count; int main(void) { int k = area(3, 4); paint(k); k += leap(2) + go(1) + setup() + step() + glyph(5); printf("%d %d\\n", k, count); return more(k); }
"""
WN = A + """extern int count; extern char far shape[]; static int seen; int far more(int n) { switch (n) { case 0: return 1; case 1: return seen; case 2: return count; case 3: seen++; case 4: return 9; } return n * 3; }
int far edge(int n) { return shape[n] + more(n); }
"""
WK = "extern int far more(int); int far quiet(void) { return 4; } int far low(void) { return quiet() + more(3); }\n"
HARD = dict(WMAIN=('-G -O', WM), SIMPLE=('asm', SIMPLE), WMORE=('-O', WN), PARTA=('asm', PARTA), PARTB=('asm', PARTB), FONT=('asm', FONT), USER=('asm', USER), WLOW=('-k- -O', WK))
MEDIUM = {**HARD, 'SIMPLE': ('asm', SIMPLE.replace('large', 'medium')), 'WMORE': ('-O', WN.replace('far shape', 'shape'))}
# more than 64 KB of code: a routine's address in another paragraph than its segment's, where the next one's begins
BIG = "BIG{0}_TEXT segment word public 'CODE'\n assume cs:BIG{0}_TEXT\n public _big{0}\ntab label byte\n dw 1500 dup (9A3Ch,1234h,0E8h,55h,8BECh,5DC3h,0CBh,33C0h,7777h,0FFFFh)\n_big{0} proc far\n mov bx,sp\n mov bx,ss:[bx+4]\n mov al,cs:tab[bx]\n cbw\n ret\n_big{0} endp\nBIG{0}_TEXT ends\n end\n"
LARGE = {'MAIN': ('-G -O', A + 'extern int far big1(int), far big2(int), far big3(int), far last(int); int main(void) { return big1(1) + big2(2) + big3(3) + last(4); }\n'), **{f'BIG{n}': ('asm', BIG.format(n)) for n in (1, 2, 3)}, 'LAST': ('-O', 'static int k = 4; int far last(int n) { puts("far away"); k += n; return k; }\n')}
# one segment with hand-written code in front and, behind it, functions with a frame, which read as a C file's; another file names the segment and calls nothing there
DRIVER = """DRV_TEXT segment word public 'CODE'
        assume cs:DRV_TEXT
        public _first,_draw,_wipe,state
state   dw 7,9
_first  proc far
        mov ax,cs:state
        xchg al,ah
        out 42h,al
        ret
_first  endp
_draw   proc far
        push bp
        mov bp,sp
        mov ax,[bp+6]
        add ax,[bp+8]
        pop bp
        ret
_draw   endp
_wipe   proc far
        push bp
        mov bp,sp
        mov ax,[bp+6]
        shl ax,1
        pop bp
        ret
_wipe   endp
DRV_TEXT ends
        end
"""
PEEK = """        extrn state:word
PEEK_TEXT segment word public 'CODE'
        assume cs:PEEK_TEXT
        public _look
_look   proc far
        push ds
        mov ax,seg state
        mov ds,ax
        mov ax,ds:[2]
        pop ds
        ret
_look   endp
PEEK_TEXT ends
        end
"""
SHARED = dict(MAIN=('-G -O', A + 'extern int far first(void), far draw(int, int), far wipe(int), far look(void), far more(int); int kept = 3;\nint main(void) { int k = first() + draw(1, 2) + wipe(3) + look(); printf("%d\\n", k); return more(k); }\n'),
              DRV=('asm', DRIVER), PEEK=('asm', PEEK), MORE=('-O', 'extern int kept; int far more(int n) { return n * kept; }\n'))
# far pointers among the code, and instructions that name the second word of one, or one byte of a word; and the same in a C file's data
POINTERS = """        extrn _more:far
PTR_TEXT segment word public 'CODE'
        assume cs:PTR_TEXT
        public _jump,_where,_both,_high,_low,hold
hold    dd _more
other   dd _more
third   dd _more
fourth  dd _more
_jump   proc far
        mov bx,sp
        push word ptr ss:[bx+4]
        call cs:hold
        pop cx
        ret
_jump   endp
_where  proc far
        mov ax,word ptr cs:hold+2
        ret
_where  endp
_both   proc far
        mov ax,word ptr cs:other
        mov dx,word ptr cs:other+2
        ret
_both   endp
_high   proc far
        mov al,byte ptr cs:third+3
        cbw
        ret
_high   endp
_low    proc far
        mov al,byte ptr cs:fourth+1
        cbw
        ret
_low    endp
PTR_TEXT ends
        end
"""
INSIDE = dict(MAIN=('-G -O', A + 'extern int far jump(int), far where(void), far both(void), far high(void), far low(void), far more(int); int kept = 3; int far *at = &kept; int far *too = &kept;\nint main(void) { int k = jump(4) + where() + both() + high() + low() + ((char *)&at)[3] + ((unsigned *)&too)[1] + *at; printf("%d\\n", k); return more(k); }\n'),
              PTR=('asm', POINTERS), MORE=('-O', 'extern int kept; int far more(int n) { return n * kept; }\n'))
PROGRAMS = {('kinds', 'm'): KINDS, ('kinds', 'l'): KINDS, ('kinds', 'h'): KINDS, ('hard', 'm'): MEDIUM, ('hard', 'l'): HARD, ('big', 'l'): LARGE}


def listing(d, files):
    """{file: {place in its segment: is it an instruction's?}} of TASM's listings"""
    asm = [n for n, v in files.items() if v[0] == 'asm']; cmd = ['node', os.path.join(TOOLS, 'dosrun.mjs'), d, '-t', '120']
    for n in asm: cmd += ['-f', os.path.join(d, n + '.ASM')]
    for n in asm: cmd += ['--stage', os.path.dirname(test_link.TASM), '-c', f'TASM /ml /l {n}.ASM', '-o', n + '.LST']
    subprocess.run(cmd, capture_output=True); out = {}
    for n in asm:
        L = []; code = True
        for l in open(os.path.join(d, n + '.LST'), encoding='latin1'):
            m = re.match(r'\s*\d+\s+([0-9A-F]{4})  (.{20})(.*)', l.expandtabs()); t = m and re.sub(r"^\s*\w+:|;.*", '', m[3]).lower()
            if re.search(r'\.data', l.lower()): code = False
            if re.search(r'\.code', l.lower()): code = True
            if m and code: L.append((int(m[1], 16), None if not m[2].strip() else not re.search(r'(^|\s)(db|dw|dd)\s', t)))
        at = out[n] = {}
        for (a, k), (b, _) in zip(L, L[1:]):
            if k is not None: at.update({x: k for x in range(a, b)})
    return out


def one(job):
    """what the program came to: (the segments that are not where the map has them, the link's comparison, what of it is copied, bytes taken for the other thing, bytes of
    instructions that nothing shows to be ones, bytes of hand-written files)"""
    import codemap, objasm, relink
    name, model = job; files = PROGRAMS[job]; d = tempfile.mkdtemp(prefix='handcode')
    try:
        P, res, (c, rows), _, L = test_objasm.written(d, model, dict(files=files)); true = {}
        for m in re.finditer(r'^ (\w+):(\w+) (\w+) C=CODE   S=(\w+) +G=\S* +M=(\w+)', open(os.path.join(d, 'P.MAP')).read(), re.M):
            if m[1] != '0000' and int(m[3], 16): true.setdefault(m[4], []).append((int(m[1], 16) * 16 + int(m[2], 16), int(m[3], 16), m[5].upper()))
        have = {p: a for a, p in P.segments}; off = [(n, v[0][0], have.get(v[0][0] >> 4)) for n, v in true.items() if have.get(v[0][0] >> 4) != v[0][0]]
        P.source = None; cm = codemap.CodeMap(P, objasm.pieces(P, relink.link(P, L, os.path.join(d, 'copies'))[1], set())); ins = {x for a, n in cm.ins.items() for x in range(a, a + n)}
        T = listing(d, files); wrong = []; unsure = n = 0
        for v in true.values():
            for a, size, f in v:
                for x, code in T.get(f, {}).items():
                    n += 1; unsure += code and a + x not in ins
                    if not code and a + x in ins: wrong.append((f, x))
        return job, off, (c['equal'], c['differ'], c['relocations']), [r for r in rows if r[1] in ('copied', 'between') and r[2] + r[3]], wrong, unsure, n, sorted(P.para(a) * 16 - a for a, h in cm.how.items() if h == 'unseen'), cm.false_alarms()[1]
    except unittest.SkipTest as x: return job, 'skip', str(x)
    except (Exception, SystemExit) as x: import traceback; return job, None, traceback.format_exc()[-600:]
    finally: shutil.rmtree(d, True)


@unittest.skipIf(missing(), missing())
class Handcode(unittest.TestCase):
    def temp(self): d = tempfile.mkdtemp(prefix='handcode'); self.addCleanup(shutil.rmtree, d, True); return d

    def test_programs(self):
        with cf.ProcessPoolExecutor(min(3, os.cpu_count() or 1)) as ex: got = list(ex.map(one, PROGRAMS))
        for job, off, *more in got:
            with self.subTest(job):
                if off == 'skip': self.skipTest(more[0])
                self.assertIsNotNone(off, more); link, copied, wrong, unsure, n, unseen, alarms = more
                self.assertEqual((off, link, copied, wrong), ([], (True, {}, 'the same'), [], [])); self.assertGreater(n, 100); self.assertLess(unsure * 10, n)
                self.assertEqual(alarms, 0); self.assertEqual(len(unseen), 6 * (job[0] == 'kinds'))         # TAIL's _never, and nothing else: MATHS's _seed is too short to say

    def test_without(self):
        """without the rule the hand-written segments have no name that the link knows, and none is made"""
        import exeobj, relink
        d = self.temp(); test_link.make(d, 'l', dict(files=KINDS)); got = {}
        for rules in (exeobj.RULES, tuple(r for r in exeobj.RULES if r != 'handmade')):
            try: P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec'), rules=rules).analyse(); P.write(); c = relink.link(P, [dict(name=m.name, exe='differs') for m in P.mods], os.path.join(d, 'link'))[0]; got['handmade' in rules] = bool(c and c['equal'])
            except (Exception, SystemExit): got['handmade' in rules] = False
        self.assertEqual(got, {True: True, False: False})

    def test_not_the_compilers(self):
        """what its own code or its segment shows to be hand-written is; nothing of the C files is"""
        import exeobj, compiled
        for model, files, hand, unseen in ('l', KINDS, 4, 0), ('l', HARD, 7, 0):
            d = self.temp(); test_link.make(d, model, dict(files=files)); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); C = {n.upper() for n, v in files.items() if v[0] != 'asm'}; true = {}; mixed = P.mixed_paras()
            for m in re.finditer(r'^ (\w+):(\w+) (\w+) C=CODE   S=(\w+) +G=\S* +M=(\w+)', open(os.path.join(d, 'P.MAP')).read(), re.M):
                if m[1] != '0000' and int(m[3], 16): a = int(m[1], 16) * 16 + int(m[2], 16); true[a, a + int(m[3], 16)] = m[5].upper() in C
            got = {True: [0, 0], False: [0, 0]}
            for f in P.fns:
                c = next(c for (a, b), c in true.items() if a <= f.start < b); got[c][bool(compiled.foreign(P, f.fn, P.at) or P.para(f.start) in mixed)] += 1
            self.assertEqual(got[True][1], 0); self.assertGreater(got[True][0], 3); self.assertEqual(got[False], [unseen, hand])

    def test_unseen(self):
        """what routines() takes for routines, and what one thing changed makes it refuse"""
        import codemap, types
        good = 'BAD903 EC A808 75FB C3 55 8BEC 8B4604 E8EEFF 5D CB'; at = bytes.fromhex(good)
        def ask(b, known=(), rel=()): c = codemap.CodeMap.__new__(codemap.CodeMap); c.P = types.SimpleNamespace(rel=dict.fromkeys(rel), fp={}, image=b); c.img = b; c.relocated = sorted(rel); return c.routines(0, len(b), 0, lambda t: t in known)
        self.assertEqual(ask(at), [0, 9]); self.assertEqual(ask(at[:9] + b'\x90' + at[9:-4] + b'\xED\xFF' + at[-2:]), [0, 10])
        for what, b in dict(cut=at[:-1], pop=at[:9] + b'\x59' + at[9:], zeros=at[:8] + b'\0\0' + at[8:], odd=at[:8] + b'\x27' + at[8:], outside=at.replace(b'\x75\xFB', b'\x75\x7B'), inside=at.replace(b'\x75\xFB', b'\x75\xF9'), float=at[:8] + b'\xD9\xE8' + at[8:], tiny=b'\xF8\xC3', ends=b'\xC3' * 5, low=bytes.fromhex('0A060605250A4B0AC3'), words=b'PQRS, WORDS THAT READ AS CODE\0\xB8\1\0\xC3', text=b'the title', ints=bytes(range(1, 9))).items():
            with self.subTest(what): self.assertEqual(ask(b), [])
        far = bytes.fromhex('50 9A34127856 C3'); self.assertEqual((ask(far), ask(far, {0x1234 + 0x56780}, {4})), ([], [0]))

    def assembled(self, model, files):
        """the program linked again, all of it from assembler: equal, nothing copied, and nothing mended"""
        import test_objasm
        P, res, (c, rows), _, _ = test_objasm.written(self.temp(), model, dict(files=files)); self.assertEqual({n: r['why'] for n, r in res.items() if not r['linked']}, {})
        self.assertTrue(c and c['equal']); self.assertEqual([r for r in rows if r[1] in ('copied', 'between') and r[2] + r[3]], []); self.assertEqual(P.mends.say(), []); return P

    def test_shared(self):
        """a segment that has hand-written code and what reads as a C file has one name, which one of the two objects gives"""
        for model in 'lh':
            with self.subTest(model): P = self.assembled(model, SHARED); mine = {p for _, _, p, *_ in P.pieces()}; self.assertTrue(mine & {P.para(m.start) for m in P.mods})

    def test_inside(self):
        """an address of which the code names the second word, or a byte inside a word, is written with its fixups all the same"""
        for model in 'ml':
            with self.subTest(model): self.assembled(model, INSIDE)

    def test_behind_the_image(self):
        """in huge the last file's variables with no value are behind the end of the image: nothing is read there"""
        self.assembled('h', dict(MAIN=('-G -O', A + 'extern int far more(int); int kept = 3; int main(void) { puts("main"); return more(kept); }\n'), DRV=('asm', DRIVER),
                                 MORE=('-O', 'int first; int table[40]; int last; int far more(int n) { table[n] = n; first = n; return last + table[3]; }\n')))

    def rewritten(self, d, name):
        """the program in d as an unpacker leaves it, read, and linked again with copies"""
        import exeobj, relink, unpacked
        z = self.temp(); shutil.copy(os.path.join(d, 'exhume.toml'), z)
        with open(os.path.join(d, 'P.EXE'), 'rb') as f, open(os.path.join(z, 'P.EXE'), 'wb') as g: g.write(unpacked.rewrite(f.read(), name))
        P = exeobj.Program(os.path.join(z, 'exhume.toml'), os.path.join(z, 'rec')).analyse(); P.write(); return P, relink.link(P, [dict(name=m.name, exe='differs') for m in P.mods], os.path.join(z, 'link'))[0]

    def test_table(self):
        """the paragraph that the linker's table of relocations gives a place by is that of its segment. A table that another tool wrote gives others, and is not believed: the program
        has the same segments, files, strings and data as with the linker's, its link is equal, and it is said what is not known"""
        import exeobj, unpacked
        for model, files in ('l', KINDS), ('h', KINDS), ('l', LARGE):
            d = self.temp(); test_link.make(d, model, dict(files=files)); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); P.write()
            self.assertTrue(P.holder); self.assertEqual([(a, p) for a, p in P.holder.items() if P.para(a) != p], []);
            says = lambda P: (P.segments, P.rel, [(m.start, m.end, m.data) for m in P.mods], P.strings, P.pieces(), P.vars)
            for name, (order, form, _) in unpacked.FORMS.items():
                with self.subTest((model, len(files), name)):
                    Q, c = self.rewritten(d, name); self.assertEqual(Q.holder, {}); self.assertEqual(says(Q), says(P)); self.assertTrue(c and c['equal'], c); self.assertFalse(Q.table.frames); self.assertIn('nothing', ' '.join(Q.summary['table']))
                    self.assertEqual(Q.table.order, order in ('linker', 'banks') and not (order == 'banks' and files is LARGE))
            self.assertTrue(P.table.frames and P.table.order and P.table.shown, P.table.why); self.assertEqual(P.table.unknown(P), []); self.assertNotIn('table', P.summary)

    def test_table_near(self):
        """the same in the models with near code, where the linker's paragraphs say little and a table that is only sorted looks like it"""
        import exeobj, relink, unpacked
        for model in 'sc':
            d = self.temp(); test_link.make(d, model, dict(files={'MAIN': ('-G -O', A + 'extern int more(int); int kept = 3; int far *at = &kept; int main(void) { puts("main"); return more(*at); }\n'), 'MORE': ('-O', 'int held; int far *too = &held; char *said = "more"; int more(int n) { puts(said); return n + *too; }\n'), 'LAST': ('-O', 'int far *way(void) { static int k; return &k; }\n')}))
            P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse()
            for name in unpacked.FORMS:
                with self.subTest((model, name)): Q, c = self.rewritten(d, name); self.assertEqual((Q.strings, Q.vars, [m.start for m in Q.mods]), (P.strings, P.vars, [m.start for m in P.mods])); self.assertTrue(c and c['equal'], c)

    def test_table_unread(self):
        """a table that can not be of the image is refused in words, and a header that says too much is no error"""
        import exe2c, exeobj, reltable
        d = self.temp(); test_link.make(d, 'l', dict(files={'MAIN': ('-O', 'int main(void) { return 3; }\n')}))
        with open(os.path.join(d, 'P.EXE'), 'rb') as f: e = f.read()
        def put(*kv):
            b = bytearray(e)
            for a, v in kv: struct.pack_into('<H', b, a, v)
            return bytes(b)
        n, at, pages = (struct.unpack_from('<H', e, k)[0] for k in (6, 24, 4)); self.assertIsNone(exe2c.unfit(e)); self.assertIn('no relocations', exe2c.unfit(put((6, 0)))); self.assertIn('the file ends before', exe2c.unfit(put((24, 0xF000))))
        self.assertIn(f'1 of its {n} relocations', exe2c.unfit(put((at, 0xFFF0), (at + 2, 0xFFF)))); self.assertIsNone(exe2c.unfit(put((0x16, 0xFFF0), (0x14, 0x100))))
        with open(os.path.join(d, 'P.EXE'), 'wb') as f: f.write(put((4, pages + 3)))
        P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse(); self.assertEqual(len(P.fns), 1); self.assertIn('1536 bytes more', ' '.join(P.table.unknown(P)))

    def test_table_unsure(self):
        """a file that nothing outside it names shows in the linker's table alone (WLOW); with another it is part of the one in front, and that is said"""
        import exeobj
        d = self.temp(); test_link.make(d, 'l', dict(files=HARD)); P = exeobj.Program(os.path.join(d, 'exhume.toml'), os.path.join(d, 'rec')).analyse()
        Q, c = self.rewritten(d, 'near'); self.assertEqual(len(P.segments), len(Q.segments) + 1); self.assertTrue(c['equal']); self.assertTrue(any('taken for a part of the one in front' in x for x in Q.summary['table'])); self.assertEqual(P.table.unknown(P), [])


if __name__ == '__main__': unittest.main()

"""Small invented programs for the rules of the stage exe2c (tools/rulebook.py, exeobj.RULES), each written from the
reason a rule rests on and not from a program: `acts`, where the rule has to see something, and `near`, which comes
close and where it has to leave things alone. test_rules.py builds them, and measures each with its rule and without.

P(rule, kind, files, ...): files {name: (switches, C)}, or ('asm', source). model: s, c or l. libs, objs, first: what
else TLINK is given; link: its switches; equal: is the EXE to be linked again, all copied, and compared? wrong: why
the rule gives a wrong result here (an expected failure: the rule's condition is wrong, and nobody has corrected it). alone: other
rules that see the same, off in both measurements: with them on the rule changes nothing here.
kind `still`: the program of a rule that was removed, which the stage has to get as right without it; rule: that one's
name; known: what is wrong there for other reasons, as test_rules.judged counts it.

TWINS: programs whose EXE another source gives too, with another truth: there the condition can not be corrected."""
import re
from collections import namedtuple

Prog = namedtuple('Prog', 'rule kind files model libs objs first link equal wrong alone known')
PROGS = {}
GO, O = '-G -O', '-O'
EMU = ('EMU.LIB', 'MATH{M}.LIB'); FP87 = ('FP87.LIB', 'MATH{M}.LIB')


def P(rule, kind, files, model='s', libs=(), objs=(), first=(), link='/c /m /s', equal=False, wrong=None, name=None, alone=(), known={}):
    n = f'{rule}_{kind}' + (f'_{name}' if name else ''); assert n not in PROGS, n
    PROGS[n] = Prog(rule, kind, files, model, libs, objs, first, link, equal, wrong, alone, known)


def two(a, b, x=GO, y=GO): return {'MAIN': (x, a), 'MORE': (y, b)}


PUTS = 'extern int puts(char *);\n'

# ================================================================ where files begin
# omfwrite.c OBJ_WRITE_MODULE: the pool goes behind the file's variables, so what is no string behind a string is of
# the next file
P('cuts', 'acts', two(PUTS + 'int a = 3; int more(void); int main(void) { puts("first"); puts("second"); return more() + a; }\n',
                      PUTS + 'int b = 7; int c[3] = { 4, 5, 6 }; int more(void) { b++; puts("third"); return c[1]; }\n'))
# two arrays of characters that code only points to look like strings, and a number follows them, all in one file
P('cuts', 'near', {'MAIN': (GO, PUTS + 'char one[] = "first"; char two[] = "second"; int n = 5; int f(void) { return puts(one); } int g(void) { return puts(two); } int h(void) { return n++; } int main(void) { return f() + g() + h() + puts("last"); }\n')})
# cdecl.c:1573: with -d a static array of characters goes into the pool, among the strings
P('cuts', 'near', {'MAIN': ('-G -O -d', PUTS + 'int k = 2; int f(void) { return puts("a string") + puts("one more"); } static const char name[] = "an array"; int g(int n) { return name[n]; } int main(void) { return f() + g(k); }\n')}, name='merged',
  wrong='with -d the compiler puts a static char array into the pool: a variable between strings, and one file (TWINS: another source gives this EXE)')
# storage of a function's own statics is of the file's variables, before the pool, wherever the function is
P('cuts', 'near', {'MAIN': (GO, PUTS + 'int f(void) { return puts("a string") + puts("two"); } int g(void) { static int n = 4; return ++n; } int main(void) { puts("three"); return f() + g(); }\n')}, name='static')

# _DATA is word-aligned (segnames.c, the SEGDEF): a file whose data end at an odd place is followed by a zero
P('pads', 'acts', two(PUTS + 'int more(void); int f(void) { return puts("four"); } int main(void) { return f() + puts("sixsix") + puts("five") + more(); }\n',
                      PUTS + 'int more(void) { puts("another"); return puts("last"); }\n'))
# an empty string that nothing refers to (`while (0) puts("")`) is a zero byte between two strings too
P('pads', 'near', {'MAIN': (GO, PUTS + 'int f(void) { return puts("four"); } int g(void) { while (0) puts(""); return puts("last"); } int main(void) { return f() + g(); }\n')},
  wrong='an empty string in code the compiler leaves out is a zero byte between two strings, as the alignment is (TWINS: another source gives this EXE)')
# an array of characters longer than its text ends in zeros, before the pool
P('pads', 'near', {'MAIN': (GO, PUTS + 'char head[6] = "abcd"; int f(void) { return puts(head); } int g(void) { return puts("last"); } int main(void) { return f() + g(); }\n')}, name='array',
  wrong='a char array one byte longer than its text, before the pool, ends as a pool and its alignment do (TWINS: another source gives this EXE)')
# saveregs.c:307: under -a a floating constant is aligned inside the pool
P('pads', 'near', {'MAIN': ('-G -O -a', '#include <stdio.h>\ndouble x; int f(void) { return puts("four"); } double g(void) { return x * 2.7; } int main(void) { f(); g(); return puts("last"); }\n')}, libs=EMU, name='float')
# the text before the zero byte can be an array longer than its text when nothing shows it is a string: likely, and not shown
P('pads', 'acts', two(PUTS + 'int k = 2; int more(void); int main(void) { return puts("four") + more() + k; }\n', PUTS + 'int more(void) { return puts("last"); }\n'), name='doubted')
P('pads', 'near', {'MAIN': (GO, PUTS + 'int k = 2; char head[6] = "abcd"; int f(void) { return puts(head) + k; } int g(void) { return puts("last"); } int main(void) { return f() + g(); }\n')}, name='longer',
  wrong='a char array longer than its text, before the pool, ends as a pool and its alignment do (TWINS: another source gives this EXE)')

# strings that meet at an odd address are of one file: a file's part begins at an even one
P('joined', 'acts', {'MAIN': (GO, PUTS + 'int f(void) { return puts("four"); } int g(void) { return puts("two"); } int h(int n) { return n; } int main(void) { return f() + g() + h(3); }\n'),
                     'MORE': (O, PUTS + 'int k = 3; int q(int n) { f(n); return puts("some") + k; }\n')})
P('joined', 'near', two(PUTS + 'int more(void); int main(void) { return puts("four4") + more(); }\n', PUTS + 'int more(void) { return puts("two"); }\n'))
# an assembler's module can be byte-aligned
P('joined', 'near', {'MAIN': (GO, PUTS + 'extern int cdecl tell(void); int main(void) { return puts("four") + tell(); }\n'),
                     'TELL': ('asm', "DGROUP group _DATA\n_DATA segment byte public 'DATA'\nwords db 'said',0\n_DATA ends\n_TEXT segment byte public 'CODE'\n assume cs:_TEXT,ds:DGROUP\n extrn _puts:near\n public _tell\n_tell proc near\n push bp\n mov bp,sp\n mov ax,offset DGROUP:words\n push ax\n call _puts\n pop cx\n pop bp\n ret\n_tell endp\n_TEXT ends\n end\n")}, name='asm')

# a switch is a file's; #pragma option changes it inside one
P('switchcut', 'acts', two('int more(int), last(int); int main(void) { return more(2) + last(3); }\n', 'int main(void); int more(int n) { return n + 1; } int last(int n) { more(n); return n; }\n', GO, '-O -N'))
P('switchcut', 'near', {'MAIN': (GO, 'int more(int); int main(void) { return more(2); }\n#pragma option -N\nint more(int n) { return n + 1; }\nint last(int n) { return more(n); }\n')},
  wrong='#pragma option changes a switch inside a file: two functions that show different ones are of one (TWINS: another source gives this EXE)')
P('othercode', 'acts', {'MAIN': (GO, 'extern int cdecl twice(int); extern int more(int); int main(void) { return twice(4) + more(2); }\n'),
                        'TWICE': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _twice\nplace dw 1,2,3,4\n db 90h,90h,0ffh,0ffh\n_twice proc near\n mov bx,sp\n mov ax,ss:[bx+2]\n shl ax,1\n xor cx,cx\n int 3\n ret\n_twice endp\ntail db 0ffh,0ffh,0ffh,0,1,0ffh,0ffh\n_TEXT ends\n end\n"),
                        'MORE': (GO, 'int more(int n) { return n + 1; }\n')})
# a switch's table under -a, and what __emit__ writes, are inside a function
P('othercode', 'near', {'MAIN': (GO, 'int more(int); int main(void) { return more(2); }\nint more(int n) { switch (n) { case 1: return 4; case 2: return 9; case 3: return 1; case 4: return 7; case 5: return 2; } return 0; }\nint last(int n) { return more(n); }\n')})

# the relocations come object by object (TLINK), code before data (omfwrite.c OBJ_WRITE_MODULE)
FARS = 'char *%s[] = { "%s one", "%s two" }; int %s = 5;\n'
P('relocs', 'acts', two('int x; int *here = &x, *also = &x; extern int *there; int more(int); int main(void) { return more(1) + *here + *also + *there; }\n', 'int y; int *there = &y; int more(int n) { return n; } int last(int n) { return more(n); }\n', GO, '-O -N'), model='c')
# one file with more than a kilobyte of pointers: its records are of 1,024 bytes, each from its end to its beginning
P('relocs', 'near', {'MAIN': (GO, PUTS + 'extern char *big[]; int more(int); int main(void) { puts(big[2]); return more(1); }\n'),
                     'BIG': (GO, PUTS + 'char *big[] = { ' + ', '.join(f'"s{k}"' for k in range(600)) + ' }; int last = 4; int more(int n) { puts(big[n]); return last; }\n')}, model='c')
# filedata: a part begins right behind the pool of the file before
P('parts', 'acts', two(PUTS + 'int more(void); int main(void) { return puts("first") + more(); }\n', PUTS + 'int gone = 4; int b = 7; int more(void) { b++; return puts("third"); }\n'))
P('parts', 'near', two('int a = 5; int b = 6; int more(void); int main(void) { return a + b + more(); }\n', 'extern int b; int c = 7; int more(void) { return b + c++; }\n', GO, '-O -N'))
# one copy of a constant serves its whole file (saveregs.c:315)
P('reach', 'still', known={'limits': 1, 'constants': 3}, files=two('double x; double more(void); double f(void) { return x * 2.7; } double g(void) { return x + 1.3; } int main(void) { f(); g(); more(); return 0; }\n',
                       'extern double x; double more(void) { return x * 2.7; }\n'), libs=EMU)

# ================================================================ strings
# the pool is in the order of the source (strlit.c), and without -d each string is written again
P('ordered', 'acts', {'MAIN': (GO, PUTS + 'char late[] = "a later one"; int f(void) { return puts("first"); } int g(void) { return puts("second"); } int h(void) { return puts(late); } int main(void) { return f() + g() + h(); }\n')})
P('ordered', 'near', {'MAIN': ('-G -O -d', PUTS + 'int k = 1; char *p = "the same"; int f(void) { return puts("first"); } int g(void) { return puts("second"); } int h(void) { return puts("the same"); } int main(void) { return f() + g() + h() + k + puts(p); }\n')},
  wrong='with -d a later function has the string of an earlier one: it is out of order, or of two functions, and still a string (TWINS: another source gives this EXE)')
P('oneuser', 'acts', {'MAIN': (GO, PUTS + 'char both[] = "used twice"; int f(void) { return puts(both); } int g(void) { return puts(both); } int main(void) { return f() + g(); }\n')})
P('oneuser', 'near', {'MAIN': ('-G -O -d', PUTS + 'int k = 1; int f(void) { return puts("first") + puts("the same"); } int g(void) { return puts("the same"); } int main(void) { return f() + g() + k; }\n')},
  wrong='with -d (strlit.c:31) equal strings of a file are one: a text that two functions use is still a string (TWINS: another source gives this EXE)')
P('alltext', 'near', two(PUTS + 'int more(void); int main(void) { return puts("first") + more(); }\n', PUTS + 'int gone[3] = { 700, 800, 900 }; int more(void) { return puts("third"); }\n'))
P('pool', 'acts', {'MAIN': (GO, 'extern int memcmp(void *, void *, int), puts(char *); char b[9]; int main(void) { if (!memcmp(b, "\\037\\213", 2)) puts("packed"); if (!memcmp(b, "\\001\\002\\003", 3)) puts("other"); return puts("end"); }\n')})
P('pool', 'near', {'MAIN': (GO, 'extern int memcmp(void *, void *, int), puts(char *); char sign[3] = "\\037\\213"; char b[9]; int main(void) { if (!memcmp(b, sign, 2)) puts("packed"); return puts("end"); }\n')})
LIST = PUTS + 'char *names[] = { %s }; int main(void) { int i; for (i = 0; i < %d; i++) puts(names[i]); return 0; }\n'
P('empty', 'acts', alone=('flow',), files={'MAIN': (GO, LIST % ('"one", "", "three", "", "five"', 5))})
P('empty', 'near', {'MAIN': (GO, PUTS + 'struct s { char *a; int n; char *b; } v[2] = { { "one", 3, "two" }, { "six", 4, "ten" } }; int main(void) { puts(v[0].a); return v[1].n; }\n')})
P('tail', 'acts', alone=('flow',), files={'MAIN': (GO, LIST % ('"one", "two", "three", ""', 4))})
P('tail', 'near', {'MAIN': (GO, PUTS + 'char *names[] = { "one", "two", "three", 0 }; int k = 60; int main(void) { int i; for (i = 0; names[i]; i++) puts(names[i]); return k; }\n')})
P('listed', 'acts', two('extern char *names[]; double more(void); int first(char **p) { return **p; } int main(void) { more(); return first(names); }\n', 'char *names[] = { "one", "two", "three" }; double x; double more(void) { return x * 2.7; }\n'), libs=EMU)
P('listed', 'near', two('extern char *names[]; double more(void); int main(void) { more(); return names[1][0]; }\n', 'char *names[] = { "one", "two", "three" }; double x, k = 2.7; double more(void) { return x * k; }\n'), libs=EMU)
P('nextstring', 'acts', {'MAIN': (GO, 'extern int tell(); int main(void) { return tell("one", "two", "", "four"); }\nint tell(a, b, c, d) { return a; }\n')})

# ================================================================ floating constants
F = 'double x; float y;\n'
P('constants', 'acts', {'MAIN': (GO, PUTS + F + 'double f(void) { puts("four"); puts("nine"); return x * 2.7; } double g(void) { return x + 1.3; } int main(void) { f(); g(); return 0; }\n')}, libs=EMU)
P('constants', 'near', {'MAIN': (GO, 'double x, k = 2.7, m = 1.3; double f(void) { return x * k; } double g(void) { m = x; return x + m; } int main(void) { f(); g(); return 0; }\n')}, libs=EMU)
P('odd', 'acts', two(PUTS + F + 'double more(int); double f(void) { puts("four"); puts("sixes"); return x * 2.7; } int main(void) { f(); more(1); return 0; }\n', 'double w[2] = { 5.5, 6.5 }; double more(int n) { double *p = w; return p[n]; }\n'), libs=EMU)
P('odd', 'near', {'MAIN': (GO, PUTS + 'char head[5] = "four"; double k = 2.7; double x; double f(int n) { return x * k; } int main(void) { f(1); puts(head); return puts("last"); }\n')}, libs=EMU)
P('held', 'acts', {'MAIN': (GO, PUTS + F + 'double v[3] = { 1.1, 2.2, 3.3 }; double f(int n) { puts("sixes"); return v[n] * 2.7; } int main(void) { f(1); return puts("last"); }\n')}, libs=EMU)
P('held', 'near', two(PUTS + 'double x; double more(int); int f(int n) { return puts("sixes") + puts("nine"); } int main(void) { f(1); more(1); return 0; }\n', PUTS + 'extern double x; double k = 5.7; double w[2] = { 5.5, 6.5 }; double more(int n) { return w[n] * k + x; }\n'), libs=EMU)
P('smallest', 'acts', {'MAIN': (GO, 'double x; int n = 3; double k = 2.5, m = 1.0; double f(void) { return x * k; } double g(void) { return x + m; } int main(void) { f(); g(); return ++n; }\n')}, libs=EMU)
P('smallest', 'near', {'MAIN': (GO, F + 'double f(void) { return x * 2.7; } double g(void) { return x + 0.5 + y * 3e300; } int main(void) { f(); g(); return 0; }\n')}, libs=EMU)
P('float', 'acts', {'MAIN': (GO, F + 'double f(int n) { if (n) y = x * 2; return x + y; } int main(void) { return (int)f(3); }\n')}, libs=EMU)
P('float', 'near', {'MAIN': (GO, '#include <dos.h>\nint main(void) { __emit__(0xEB, 2, 0xCD, 0x35); return 0x35CD; }\n')})
SW = F + 'double f(int n) { switch (n) { case 1: return x * 2; case 2: return x + y; case 3: y = x; break; case 4: return x / 3; case 5: x = 4; } return 0; }\nint main(void) { f(3); return 0; }\n'
P('cases', 'acts', {'MAIN': (GO, SW)}, libs=EMU)
P('cases', 'near', {'MAIN': (O, 'int f(int n) { switch (n) { case 1: return 7; case 900: return 0x35CD; case 3000: return 4; case 4000: return 0x3CCD; case 9: return 1; } return 0; }\nint main(void) { return f(3); }\n')})
P('ownfpu', 'near', {'MAIN': (GO, F + 'double f(void) { return x * 2.7; } int main(void) { f(); return 0; }\n')}, libs=FP87, equal=True)

# ================================================================ addresses in near data
P('use', 'acts', alone=('flow',), files={'MAIN': (GO, 'int a[4] = { 1, 2, 3 }; char b[9]; int *p; int sum(int *q, int n) { int t = 0; while (n--) t += *q++; return t; } int main(void) { p = a; *p = 4; b[1] = 3; return sum(a, 3) + b[2]; }\n')})
P('use', 'near', {'MAIN': (GO, 'int a[4] = { 1, 2, 3 }; int cost(int n, int k) { return n * k; } int main(void) { int t = 0xAA; a[0] = cost(0xA8, 3) + t; return cost(0xAC, 2) / 0xB0; }\n')})
P('headers', 'acts', {'MAIN': (GO, '#include <string.h>\n#include <stdlib.h>\nchar b[20], c[20]; int main(void) { memset(b, 0, 20); memcpy(c, b, 9); return atoi(c); }\n')})
P('headers', 'near', {'MAIN': (GO, '#include <stdlib.h>\n#include <io.h>\n#include <conio.h>\nchar b[300]; int main(void) { b[0] = 1; b[200] = 2; srand(0xB0); gotoxy(1, 2); return lseek(1, 0xACL, 0) + toascii(0xB2); }\n')})
CB = '#include <stdlib.h>\n'
P('lonely', 'acts', {'MAIN': (GO, CB + 'extern void keep(); int k; void done(void) { k = 3; } int main(void) { keep(done); return k; }\nvoid keep(p) { k = p; }\n')})
P('lonely', 'near', {'MAIN': (GO, 'int k; int idle(void) { return k; } int main(void) { k = 0x239; return keep(0x239) + keep(0x23A) + keep(0x241) + keep(0x240) + keep(0x23F); }\nint keep(n) { return k; }\nint idle2(void) { return k; }\n')},
  wrong='a function nothing uses is left in the program, and a number equal to its address is not one (here the first function\'s)')
P('letters', 'acts', {'MAIN': (GO, 'char text[] = "9:%8:LETTERS"; char *p = text; int k; int main(void) { return *p; }\n' + ''.join(f'int f{q}(int n) {{ ' + 'k += n; n ^= k; ' * 60 + 'return n; }\n' for q in range(28)) + ''.join(f'int idle{q}(void) {{ return k; }}\n' for q in range(4)))})
P('data', 'acts', {'MAIN': (GO, PUTS + 'int v = 3; int *pv = &v; char *s = "text"; int main(void) { puts(s); return *pv; }\n')})
# cdecl.c:1580: a variable is aligned only under -a
P('data', 'acts', {'MAIN': (GO, PUTS + 'char tag[3] = "ab"; char *list[4] = { "one", "two", "six" }; extern int show(char **); int main(void) { return show(list) + tag[1]; }\nint show(char **p) { return p != 0; }\n')}, name='odd')
P('data', 'near', {'MAIN': (GO, 'int nums[6] = { 0xA8, 0xAA, 0xAC, 0xAE, 0xB0, 0xB2 }; char t[] = "some text here"; extern int see(char *); int main(void) { int i, n = 0; for (i = 0; i < 6; i++) n += nums[i] * 3; return n + see(t); }\nint see(char *p) { return *p; }\n')})
# cdecl.c:1580: with no alignment an even place is no better than an odd one, for the array or for the words beside it
P('data', 'acts', {'MAIN': (GO, PUTS + 'char *even[3] = { "ten", "eleven", "of all" }; char tag[3] = "ab"; char *list[4] = { "one", "two", "six", "" }; int main(void) { int i; for (i = 0; i < 3; i++) puts(even[i]); return list[tag[1] & 3] != 0; }\n')}, name='both')
P('data', 'near', {'MAIN': (GO, PUTS + 'char tag[3] = "ab"; int nums[5] = { 0xB5, 7, 0xB5, 3, 3 }; int main(void) { int i, n = tag[1]; for (i = 0; i < 5; i++) n += nums[i] * 3; return n + puts("one") + puts("four"); }\n')}, name='odd')
P('between', 'acts', {'MAIN': (GO, 'extern int far_off(void);\n' + PUTS + 'char *names[] = { ' + ', '.join(f'"name{k:03d}"' for k in range(100)) + ' }; int main(void) { int i; for (i = 0; i < 100; i++) puts(names[i]); return 0; }\n' + ''.join(f'int i{q}(void) {{ return {q}; }}\n' for q in range(120)))})
P('flow', 'acts', {'MAIN': (GO, 'struct s { int n; int *p; } v; int a[4] = { 1, 2, 3 }, b[4]; extern int use(struct s *); void set(struct s *q, int k) { q->p = k ? a : b; } int main(void) { set(&v, 1); return use(&v); }\n'), 'MORE': (O, 'struct s { int n; int *p; }; int use(struct s *q) { return q->p[1]; }\n')})
P('flow', 'near', {'MAIN': (GO, 'struct s { int n; int w; } v; int a[4] = { 1, 2, 3 }; extern int use(struct s *); void set(struct s *q, int k) { q->w = k ? 0xA8 : 0xAA; } int main(void) { a[0]++; set(&v, 1); return use(&v); }\n'), 'MORE': (O, 'struct s { int n; int w; }; int use(struct s *q) { return q->w / 3; }\n')})
# a union has two types in one place, and a cast makes a number of a pointer
P('flow', 'near', {'MAIN': (GO, 'union u { int n; int *p; } v; int a[4] = { 1, 2, 3 }; int one(union u *q) { return *q->p; } int two(union u *q) { return q->n * 3; } int main(void) { a[0]++; v.n = 0xAC; return two(&v) + (v.p = a, one(&v)); }\n')}, name='union',
  wrong='a place that holds a pointer at one time and a number at another (a union) makes the number an address (TWINS: another source gives this EXE)')
# the start of a variable is a guess until a use shows what the number is
P('flow', 'acts', {'MAIN': (GO, 'int a[4] = { 1, 2, 3 }, b[4]; int *p; void set(int k) { p = k ? a : b; } int main(void) { a[0]++; set(1); return 0; }\n')}, name='guess')
P('words', 'acts', {'MAIN': (GO, 'int b[5]; char c[8]; int *t[] = { b, b + 1, b + 3 }; struct { int k; char *p; } v = { 5, c }; int main(void) { int i, n = 0; for (i = 0; i < 3; i++) n += *t[i]; return n + *v.p; }\n')})
P('words', 'near', {'MAIN': (GO, 'int t[] = { 0xA8, 0xAA, 0xAC }; int *p = t; int nums[3] = { 0xA8, 0xAE, 0xB0 }; int main(void) { int i, n = 0; for (i = 0; i < 3; i++) n += nums[i] * 5; return n + *p; }\n')})
P('elements', 'acts', {'MAIN': (GO, 'int a[3], b[3]; int *tab[3]; int main(void) { int i = 1; tab[0] = a; tab[1] = b; tab[2] = a + 1; return *tab[i]; }\n')})
P('elements', 'near', {'MAIN': (GO, 'int a[3], b[3]; int *tab[2] = { a, b }; int size = 0xA8, wide = 0xAA; extern int keep(int, int); int main(void) { int i = 1; size = 0xAC; wide = 0xAE; return *tab[i] + keep(size, wide); }\nint kept, k2; int keep(int n, int m) { kept = n; k2 = m; return 0; }\n')})
P('compared', 'acts', {'MAIN': (GO, 'int a[9], *p; extern int *next(void); int main(void) { int n = 0, *q; while ((q = next()) != a + 5) n += *q; return n; }\nint *next(void) { return p; }\n')})
P('compared', 'near', {'MAIN': (GO, 'int a[9]; int size, *p; int main(void) { a[1] = 3; p = a; if (size == 0xA8 || size == 0xAA) return 4; return *p; }\n')})
P('signedcmp', 'acts', {'MAIN': (GO, 'int a[9] = { 1, 2 }; int size; int main(void) { int n = 0xAA; a[1] = size; if (a[2]) n = 0xA8; if (size > n) return 3; return 4; }\n')})
P('signedcmp', 'near', {'MAIN': (GO, 'int a[90], *p; int main(void) { for (p = a; p < a + 70; p++) *p = 3; return p >= a + 5; }\n')})
P('sums', 'acts', alone=('use',), files={'MAIN': (GO, 'int a[90]; int *at(int *p, int n) { return p + n; } int main(void) { return *at(a, 4) + *at(a + 3, 0); }\n')})
P('sums', 'near', {'MAIN': (GO, 'int a[90]; int far_apart(int *p, int *q) { return p - q; } int main(void) { a[1] = 3; return far_apart(a + 5, a); }\n')})
P('formats', 'acts', {'MAIN': (GO, '#include <stdio.h>\nchar name[9]; int n; int main(void) { scanf("%s %d", name, &n); printf("%d %s %d\\n", 0xAC, name, 0xAE); return n; }\n')})
P('formats', 'near', {'MAIN': (GO, '#include <stdio.h>\nchar name[9]; int n; int main(void) { printf("%*d %ld %c %s\\n", 5, 0xACL, 0xAA, name); sprintf(name, "%% %5.2s %u", "ab", 0xAC); return n; }\n')})
P('calltable', 'acts', {'MAIN': (GO, 'int a[4]; int one(int *p) { return *p; } int two(int *p) { return p[1]; } int (*tab[])(int *) = { one, two }; int main(void) { int i = a[2]; return (*tab[i])(a + 1); }\n')})
P('calltable', 'near', {'MAIN': (GO, 'int a[4]; int one(int n) { return n * 2; } int two(int n) { return n / 3; } int (*tab[])(int) = { one, two }; int main(void) { int i = a[2]; return (*tab[i])(0xAC); }\n')})
# codepass.c: an address in an instruction has a fixup, so it is written as a word whatever its value (emitinsn.c)
P('wide', 'acts', {'MAIN': (GO, 'int a[4] = { 1, 2, 3 }; int k; int main(void) { int i = 100 + k; return a[i - 100]; }\n')})
P('wide', 'near', {'MAIN': (GO, 'struct s { char pad[126]; int n; int m[4]; }; struct s v; int f(struct s *q, int i) { return q->n + q->m[i] + i * 5 - 128; } int main(void) { return f(&v, 2); }\n')})
P('logic', 'near', {'MAIN': (GO, 'int a[90]; long t; int main(void) { a[1] = a[2] & 0xAC | 0xAE; t += 0xB0; return a[1] ^ 0xB2; }\n')})
P('indexed', 'acts', {'MAIN': (GO, 'char a[20], b[20]; extern int in(void); int main(void) { a[in()] = 3; return b[in()]; }\nint k; int in(void) { return k; }\n')})
P('indexed', 'near', {'MAIN': (GO, 'struct s { char pad[180]; char c, d; }; struct s v, *here; struct s *find(void) { return here; } int main(void) { v.c = 2; return find()->c + find()->d; }\n')},
  wrong='a member 128 bytes on or more in a structure is a word displacement of a register, as an array\'s address is')
# a sum of a scaled index and a constant: an address where its use shows it, and otherwise a number
P('scaled', 'still', {'MAIN': (GO, 'struct s { int a, b, c; } v[9]; extern int use(struct s *); int main(void) { int i = 3; return use(&v[i]); }\nint use(struct s *p) { return p->a; }\n')}, name='used')
P('scaled', 'still', known={'variables': 1}, files={'MAIN': (GO, 'int a[90]; int n; int main(void) { int i = a[3]; n = i * 6 + 0xAC; return keep(i * 12 + 0xB0); }\nint kept; int keep(int v) { kept = v; return 0; }\n')})
P('begins', 'acts', {'MAIN': (GO, 'int kept; void keep(int); int main(void) { keep((int)"a text"); return kept; }\nvoid keep(int p) { kept = p; }\n')})
P('begins', 'near', {'MAIN': (GO, 'int a[90]; int b; int kept; void keep(int); int main(void) { a[0] = b = 3; keep(0xA8); keep(0x15C); keep(0xAA); return kept; }\nvoid keep(int p) { kept = p; }\n')})
P('twice', 'still', known={'variables': 3}, files={'MAIN': (GO, 'int kept; char a[300], b[9]; void keep(int); int see(char *p) { return *p; } int main(void) { b[1] = 2; see(a); see(a + 1); see(a); keep(200); keep(300); keep(400); return a[3]; }\nvoid keep(int p) { kept = p; }\n')})

# ================================================================ addresses in far data
P('before', 'near', {'MAIN': (GO, 'int tab[5] = { 1, 2, 3 }; int main(void) { int i = 3; long n = 4L * i; return tab[i] + (int)(n >> 2); }\nint big(int n) { return n + 7; }\n')}, model='c')
P('withds', 'acts', alone=('flow',), files={'MAIN': (GO, PUTS + 'char b[9]; char *p; int main(void) { p = b; puts("text"); puts(b); return *p; }\n')}, model='c')
P('withds', 'near', {'MAIN': (GO, 'char b[200]; long n; extern int two(int, int); int main(void) { b[1] = 3; n = 0xACL; return two(0xAA, 0xA8); }\nint two(int a, int b) { return a + b; }\n')}, model='c')
P('fardx', 'near', {'MAIN': (GO, 'struct s { char pad[150]; int n; }; struct s v; int f(struct s near *p) { return p->n; } int main(void) { v.n = 3; return f((struct s near *)&v); }\n')}, model='c',
  wrong='through a near pointer a member 128 bytes on or more is a word displacement of DS too, and no address')
P('dxbx', 'near', {'MAIN': (GO, '#include <dos.h>\nint a = 1, b = 2, c; int main(void) { _DX = b; _BX = a; c = _BX + _DX; return c; }\n')}, model='c')
# two words side by side of which one is reached through ES and the other through DS are two variables (exeobj.pairs): in huge every file has them, with
# `extern` before the one definition and not before the other; elsewhere a far variable at DGROUP's own segment would be needed
P('oneway', 'acts', two(PUTS + 'extern int first; int first, second; int other(void); int main(void) { second = first = 1; other(); puts("one"); return first + second; }\n', PUTS + 'extern int first; int other(void) { puts("two"); return first; }\n'), model='h', equal=True)
P('oneway', 'near', two(PUTS + 'extern long first; long first; int second; long other(void); int main(void) { first = other(); second = 4; puts("one"); return (int)(first >> 16) + second; }\n', PUTS + 'extern long first; long other(void) { puts("two"); return first; }\n'), model='h', equal=True)
# four bytes copied to a far place (exeobj.fourbytes): the high word, the low one, ES once, and both stored
for m, far in ('h', ''), ('l', 'far '), ('m', 'far '):
    P('fourbytes', 'acts', two(PUTS + f'extern long {far}there; long here = 7; int more(void); int main(void) {{ there = here; puts("one"); return more(); }}\n', PUTS + f'long {far}there = 3; int more(void) {{ puts("two"); return (int)there; }}\n'), model=m, equal=True, name='long_' + m)
P('fourbytes', 'acts', {'MAIN': (GO, PUTS + 'long far there = 3; long here = 7; int main(void) { there = here; puts("one"); return (int)there; }\n')}, equal=True, name='long_s')
P('fourbytes', 'acts', two(PUTS + 'extern long there[]; int k = 1; long here = 7; int more(void); int main(void) { there[k] = here; puts("one"); return more(); }\n', PUTS + 'long there[4] = { 3 }; int more(void) { puts("two"); return (int)there[1]; }\n'), model='h', equal=True, name='index')
# two variables: ES is set before each
P('fourbytes', 'near', two(PUTS + 'extern int there[]; int low = 7, high = 8; int more(void); int main(void) { there[1] = high; there[0] = low; puts("one"); return more(); }\n', PUTS + 'int there[2] = { 3 }; int more(void) { puts("two"); return there[1]; }\n'), model='h', equal=True)
P('fourbytes', 'near', two('#include <dos.h>\n' + PUTS + 'extern int there[]; int low = 7, high = 8; int more(void); int main(void) { _DX = high; _BX = low; there[0] = _BX; there[1] = _DX; puts("one"); return more(); }\n', PUTS + 'int there[2] = { 3 }; int more(void) { puts("two"); return there[1]; }\n'), model='h', equal=True, name='registers')
# the compiler loads a far pointer into DX:BX to add to its offset (exeobj.dxbx): a sum of a far pointer, stored, passed on, compared, and with equal tails joined by -O
TAKE = 'int take(int *p, int *q) { return *p + *q; }\n'
P('dxbx', 'acts', {'MAIN': (GO, 'int *base; int wide = 2, n = 1; extern int take(int *, int *); int main(void) { int *p, *q; p = base + n * wide; q = p + wide; return take(p, q); }\n' + TAKE)}, model='c', name='stored')
P('dxbx', 'acts', {'MAIN': (GO, 'struct s { int a, b, c; } *base; int n = 1; int main(void) { struct s *p = base + n; return p->a + p->c; }\n')}, model='c', name='member')
P('dxbx', 'acts', {'MAIN': (GO, 'struct s { int a, b, c; } *base; int n = 1; extern int same(struct s *); int main(void) { struct s v; return same(&v); }\nint same(struct s *p) { return p == base + n; }\n')}, model='c', name='compared')
P('dxbx', 'acts', {'MAIN': (GO, 'struct s { int a, b, c; } *base; int k, n = 1; int main(void) { struct s *p; int i; for (i = 0; i < 9; i++) { if (k == i) { n++; p = base + n; } else p = base + n; k += p->b; } return k; }\n')}, model='c', name='joined')
P('dxbx', 'near', {'MAIN': (GO, '#include <dos.h>\nint a = 1, b = 2, c; int main(void) { _DX = b; _BX = a; _BX += 4; c = _BX + _DX; return c; }\n')}, model='c', name='added')
P('dxbx', 'near', {'MAIN': (GO, '#include <dos.h>\nint a = 1, b = 2, c, d; int main(void) { _DX = b; _BX = a; c = _BX; d = _DX; return c + d; }\n')}, model='c', name='apart')
P('inside', 'near', {'MAIN': (GO, 'char *names[2] = { "one", "two" }; int after[3] = { 1, 2, 3 }; int main(void) { int i = 1; return *names[i] + after[i]; }\n')}, model='c')
P('pairs', 'acts', {'MAIN': (GO, 'long a = 5, b; int n; int main(void) { a += n; b = a; if (a == 7) n = 2; return n; }\n')})
P('pairs', 'near', {'MAIN': (GO, 'int a = 5, b = 6, c = 7, d; int main(void) { d = a; c = b; a = d | b; b = c; return a + b; }\n')})
# cgoper.c: a long is compared with 0 by `mov r,lo; or r,hi` and a jump at once; an int's OR leaves its value
P('pairs', 'acts', {'MAIN': (GO, 'long a = 5, b = 6; int n; int main(void) { if (a) n = 2; while (!b) n++; return a && b; }\n')}, name='tests')
P('pairs', 'acts', {'MAIN': (GO, 'long a = 5; int n; int main(void) { int k = 3; if (a) n = 2; n = a ? k : 4; return n; }\n')}, model='c', name='far')
P('pairs', 'near', {'MAIN': (GO, 'int a = 5, b = 6, k; int main(void) { k = !(a | b); a = k; b = a; return a; }\n')}, name='kept')
P('records', 'acts', {'MAIN': (GO, 'struct s { int a, b, c; } v[9]; int main(void) { int i = 3; v[i].b = 4; return v[i].c + v[i].a; }\n')})
P('records', 'near', {'MAIN': (GO, 'int a[2], b[2], c[2]; int main(void) { int i = 1; a[i] = 4; b[i] = 2; return c[i]; }\n')})
P('records', 'near', {'MAIN': (GO, 'struct s { int x, y, z; }; struct s one[1]; struct s many[5]; char k[4]; int main(void) { int i = k[1]; one[i].x = 4; many[i].x = 2; return one[i].z; }\n')}, name='one')

# ================================================================ the functions, and what the library shows
P('gaps', 'acts', {'MAIN': ('-G -O -k-', 'int k; int main(void) { int v[2]; v[1] = k; return v[1]; }\nint none(void) { return k; }\nint more(int n) { return n; }\n')})
P('gaps', 'near', {'MAIN': (GO, 'int k; int main(void) { return more(k); }\nint more(int n) { switch (n) { case 1: return 4; case 2: return 9; case 3: return 1; case 4: return 7; case 5: return 2; } return 0; }\nint last(int n) { return n; }\n')})
P('labels', 'near', {'MAIN': ('-G -O -k-', 'int k; int main(void) { int v[2]; v[1] = one() + two(); return v[1]; }\nint one(void) { return k; }\nint two(void) { return one() + 1; }\nint more(int n) { return n + one(); }\n')})
P('frameless', 'acts', {'MAIN': (GO, 'extern int cdecl half(int); int more(int); int main(void) { return half(4) + more(1); }\n'),
                      'HALF': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _half\n_half proc near\n mov bx,sp\n mov ax,ss:[bx+2]\n shr ax,1\n ret\n_half endp\n db 0,0,0\n_TEXT ends\n end\n"), 'MORE': (GO, 'int more(int n) { return n; }\n')},
  wrong='a limit of the rule: assembler code that does nothing the compiler does not is taken for the compiler\'s')
P('frameless', 'near', {'MAIN': ('-G -O -k-', 'int k; int main(void) { return one() + two(); }\nint one(void) { return k; }\nint two(void) { return one() + 1; }\n')})
# switch.c: a switch has a table in two forms, a dense one (LOWER_SWITCH_JUMP_TABLE) and a search with LOOP
# (LOWER_SWITCH_TABLE_SCAN, of words and of longs); compares alone in the others. What only its cases call has no frame here,
# and nothing else shows it. In l a call to a function behind has a relocated segment, and one to a function before has not
DENSE, SPARSE = (0, 1, 2, 3, 4), (4, 10, 200, 500, 3000)
ARMS = 'int k; long l; char c; int t[9];\n'


def armed(n): return ARMS + ''.join(f'int arm{x}(void) {{ return k + {x}; }}\n' for x in range(n))
def arms(on, values, pad=''): return f'switch ({on}) {{ ' + ' '.join(f'case {v}: t[{n}] = arm{n}(); {pad}break;' for n, v in enumerate(values)) + ' default: k = 9; } return k;'


for m in 'scl':
    for n, src in {'dense': arms('k', DENSE), 'above': arms('c', (65, 66, 67, 69, 70)), 'far': arms('k', DENSE, 't[k] = k * 3 + t[1] * t[2] + t[3]; ' * 4), 'search': arms('k', SPARSE),
                   'register': 'register int r = k * 2; ' + arms('r', SPARSE), 'long': arms('l', SPARSE), 'compares': arms('k', (1, 90, 3000)),
                   'inside': 'switch (k) { case 0: k = 2; break; case 1: k = 5; break; case 2: { ' + arms('l', SPARSE) + ' } case 3: k = 7; break; case 4: k = 1; break; } return 0;'}.items():
        for sw in ('-G -O -k-', '-O -a -k- -Z') if n in ('dense', 'long') else ('-O -k-' if n in ('search', 'register') else '-G -O -k-',):       # -G: no search for a word
            P('switchcalls', 'near' if n == 'compares' else 'acts', {'MAIN': (sw, armed(3 if n == 'compares' else 5) + 'int main(void) { ' + src + ' }\n')}, model=m, name=f'{n}_{m}' + ('_a' if '-a' in sw else ''), alone=('gaps',))
# an indirect jump that is not a switch of the compiler's: a compare before it that is no bound, and behind its table data
# that reads as a call, and what it would call as a function of C
P('switchcalls', 'near', {'MAIN': (GO, 'extern int cdecl pick(int); int more(int); int main(void) { return pick(1) + more(3); }\n'),
                          'PICK': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _pick\n_pick proc near\n push cx\n mov bx,sp\n mov bx,ss:[bx+4]\n cmp bx,3\n je out1\n shl bx,1\n jmp word ptr cs:tab[bx]\none1: mov ax,5\nout1: pop cx\n ret\ntab dw one1, out1, trap, trap\ntrap: call near ptr data1\n ret\ndata1 db 0B8h,5,0,0C3h\n_pick endp\n_TEXT ends\n end\n"),
                          'MORE': (GO, 'int k; int more(int n) { return n + k; }\n')}, name='other', alone=('gaps',))
# Programs that are all C (right since the rule asks a function's code and not its place):
# under -k- (frame.c:180) only parameters, locals in
# memory and floating arguments make a frame. SHAPES has functions of both sorts, BARE only of the sort without a frame
SHAPES = PUTS + 'int k{n}, t{n}[5]; int leaf{n}(void) { return k{n}; }\nvoid sets{n}(void) { k{n} = 3; }\nint args{n}(int n) { return n + k{n}; }\nint here{n}(void) { int v[3]; v[k{n}] = 1; return v[0]; }\n' \
         'int sums{n}(void) { register int i; register int s = 0; for (i = 0; i < 5; i++) s += t{n}[i]; return s; }\nint calls{n}(void) { sets{n}(); return leaf{n}() + args{n}(2) + here{n}() + sums{n}(); }\nint says{n}(void) { return puts("file {n}"); }\n'
BARE = PUTS + 'int k{n}, t{n}[5]; int leaf{n}(void) { return k{n}; }\nvoid sets{n}(void) { k{n} = 3; }\n' \
       'int sums{n}(void) { register int i; register int s = 0; for (i = 0; i < 5; i++) s += t{n}[i]; return s; }\nint calls{n}(void) { sets{n}(); return leaf{n}() + sums{n}(); }\nint says{n}(void) { return puts("file {n}"); }\n'
K = '-G -O -k-'


def three(*files):
    """{file: (switches, C)}: ONE, TWO and THREE, each of (switches, SHAPES or BARE), with main in the last"""
    main = 'int calls1(void), says1(void), calls2(void), says2(void); int main(void) { return calls1() + says1() + calls2() + says2() + calls3() + says3(); }\n'
    return {name: (sw, src.replace('{n}', n) + main * (n == '3')) for name, n, (sw, src) in zip(('ONE', 'TWO', 'THREE'), '123', files)}


for m in 'scl':
    # no function with a frame before the program's first ones, or none at all
    P('frameless', 'near', three((K, SHAPES), (K, SHAPES), (K, SHAPES)), model=m, name=f'all_{m}')
    P('frameless', 'near', three((K, BARE), (K, BARE), (K, BARE)), model=m, name=f'bare_{m}')
    P('frameless', 'near', three((K, BARE), (GO, SHAPES), (GO, SHAPES)), model=m, name=f'first_{m}')
    P('frameless', 'near', {'MAIN': (K, PUTS + 'int main(void) { return puts("alone"); }\n')}, model=m, first=('WILDARGS',), name=f'alone_{m}')
    # a function with a frame lies before them
    P('frameless', 'near', three((GO, SHAPES), (K, SHAPES), (GO, SHAPES)), model=m, name=f'some_{m}')
    P('frameless', 'near', three((GO, SHAPES), (K, BARE), (GO, SHAPES)), model=m, name=f'middle_{m}')
    P('frameless', 'near', three((GO, SHAPES), (GO, SHAPES), (K, BARE)), model=m, name=f'last_{m}')
# what the rule is for: assembler code. It takes its value in AX, saves what the compiler does not and has a loop of its own
P('frameless', 'acts', {'PORT': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _port, _twice\n_port proc near\n push cx\n mov ax,7\n mov cx,3\nmore: call _twice\n loop more\n pop cx\n ret\n_port endp\n_twice proc near\n push dx\n mov dx,ax\n add ax,dx\n pop dx\n ret\n_twice endp\n_TEXT ends\n end\n"),
                      'MAIN': (GO, 'extern int cdecl port(void); int more(int); int main(void) { return port() + more(1); }\n'), 'MORE': (GO, 'int more(int n) { return n; }\n')}, name='front')
# the same behind the compiler's code, where a place could not tell it
P('frameless', 'acts', {'MAIN': (GO, 'extern int cdecl port(void); int more(int); int main(void) { return port() + more(1); }\n'),
                        'PORT': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _port\n_port proc near\n push si\n push cx\n mov ax,7\n mov cx,3\nmore: add ax,cx\n loop more\n pop cx\n pop si\n ret\n_port endp\n_TEXT ends\n end\n"), 'MORE': (GO, 'int more(int n) { return n; }\n')}, name='behind')
# what the compiler does write without a frame though it looks like assembler code: a byte pushed as a word, a variable in SI
# set on one condition and read on another, a switch that is searched with LOOP, DS loaded at the entry, an interrupt
# function, the flags an interrupt leaves, port and interrupt instructions, helpers that take registers, a value never set in SI
for m in 'scl':
    P('frameless', 'near', {'MAIN': (K, '#include <dos.h>\n' + PUTS + r"""int k, w, t[4]; long a = 5, b = 7; char h; struct s { int v[6]; } u, z; int far *fp; int (*fn)(void);
int put(char c) { return c; } int bytes(void) { return put(h); } int some(void) { register int n; if (k) n = 3; if (w) return n + n; return 0; }
int find(void) { switch (k) { case 10: return 4; case 200: return 9; case 3000: return 1; case 4: return 7; case 500: return 2; } return 0; }
int held(void) { register int n = k + 1; switch (n) { case 10: return n; case 200: return 9; case 3000: return 1; case 4: return 7; case 500: return 2; } return 0; }
int _loadds loads(void) { return k; } void interrupt timer(void) { k++; } int key(void) { _AH = 1; geninterrupt(0x16); if (_FLAGS & 0x40) return 1; return 0; }
void ports(void) { outportb(0x61, inportb(0x61) & 0xfc); disable(); k++; enable(); } void longs(void) { a = a * b; b = b / a; a <<= k; } int order(void) { return a < b; }
void copy(void) { u = z; fp[k]++; } int none(void) { register int n; return n + k; } int both(void) { fn = bytes; return fn() + (*fn)(); }
int main(void) { timer(); longs(); copy(); ports(); return bytes() + some() + find() + held() + loads() + key() + order() + none() + both(); }
""")}, model=m, name=f'looks_{m}')
# what the rule cannot know (compiled.py): these are its limits
P('frameless', 'near', {'MAIN': (K, 'int k; int named(void) { return _BX; } int main(void) { k = 2; return named(); }\n')}, name='named', wrong='a limit of the rule: C that reads a register it did not set, by its name, is taken for assembler code')
P('frameless', 'acts', {'COUNT': ('asm', "_TEXT segment byte public 'CODE'\n assume cs:_TEXT,ds:DGROUP\n public _count\n_count proc near\n mov ax,word ptr DGROUP:_k\n add ax,3\n mov word ptr DGROUP:_k,ax\n ret\n_count endp\n_TEXT ends\n_DATA segment word public 'DATA'\n extrn _k:word\n_DATA ends\nDGROUP group _DATA\n end\n"),
                        'MAIN': (GO, 'int k = 2; extern int cdecl count(void); int main(void) { return count(); }\n')}, name='written', wrong='a limit of the rule: assembler code written as the compiler writes is taken for the compiler\'s')

# cgdriver.c:62, frame.c:270: the exit code is written always, once, behind all the code of the function, though nothing comes to it
ENDLESS = 'int k; int t[9]; int one(void) { return k; }\n%s\nint last(void) { return k + 2; }\nint main(void) { if (k) spin(3); return one() + last(); }\n'
for m in 'scl':
    P('exitcode', 'acts', {'MAIN': (GO, ENDLESS % 'void spin(int n) { for (;;) k += n; }')}, model=m, name=f'frame_{m}')
    P('exitcode', 'acts', {'MAIN': (K, ENDLESS % 'void spin(int n) { register int i = 0; int v[3]; for (;;) { i++; v[one()] = n + i; k = i + v[1]; } }')}, model=m, name=f'saves_{m}')
    P('exitcode', 'acts', {'MAIN': ('-k-', ENDLESS % 'void spin() { for (;;) k++; k = 7; if (k) k = 3; }')}, model=m, name=f'dead_{m}')
    # its table lies behind the exit code, and shows where the function ends
    P('exitcode', 'near', {'MAIN': (K, ENDLESS % 'void spin(int n) { for (;;) switch (k) { case 0: k = n; break; case 1: k = 9; break; case 2: k = 4; break; case 3: k = 1; break; case 4: k = 2; } }')}, model=m, name=f'table_{m}')
# a function with nothing in it is an exit code too (RET alone): this one is a function, since the one before has its own
P('exitcode', 'acts', {'MAIN': (K, ENDLESS % 'void spin() { for (;;) k++; } void none(void) { } void more(void) { k = 2; } void empty(void) { }')}, name='empty')
P('exitcode', 'near', {'MAIN': (GO, ENDLESS % 'void spin(int n) { for (;;) { if (one()) break; k = n; } }')})

# TLINK begins each segment at the alignment its SEGDEF asks for: the _DATA of the emulator's first module at a paragraph,
# behind the last file's. saveregs.c: the pool is the last thing of a file's _DATA
FLOATS = PUTS + 'double x; %s int f(void) { x = x * 2.7; %s return x > 1.3; } int main(void) { return f(); }\n'
for m in 'scl':
    P('paragraph', 'acts', {'MAIN': (GO, FLOATS % ('', 'puts("four");'))}, model=m, libs=EMU, name=f'even_{m}')
    P('paragraph', 'acts', {'MAIN': (GO, FLOATS % ('', 'puts("one");'))}, model=m, libs=EMU, name=f'short_{m}')
P('paragraph', 'near', {'MAIN': (GO, FLOATS % ('int t[2] = { 4, 0 }; int u[3] = { 0, 0, 0 };', 't[1] = 3; u[2] = t[0];'))}, libs=EMU, name='zeros')
P('paragraph', 'near', {'MAIN': (GO, FLOATS % ('', 'puts("four"); puts("");'))}, libs=EMU, name='empty')
P('paragraph', 'near', {'MAIN': (GO, PUTS + 'int main(void) { return puts("four"); }\n')}, name='none')
P('paragraph', 'acts', {'MAIN': (GO, FLOATS % ('', ''))}, libs=EMU, name='alone', wrong='a limit: floating constants with no string behind them can be variables that are only read, and nothing says where the file ends')

# A function that nothing calls and that has no frame. The compiler writes a file's functions one behind the other in one
# segment (cgdriver.c:62: the body, the exit code and the tables, and nothing between), and TLINK lays the files' code so
# too, since it is byte-aligned (objsegs.c), the first one behind the start-up's. Q: such a function, unlike its fellows
def Q(n): return f'int none{n}(void) {{ k{n[0]} = {len(n) + 4}; return k{n[0]}; }}\n'
def bare(n, start='', middle='', end=''): return (K, f'int k{n};\n{start}int one{n}(void) {{ return k{n}; }}\n{middle}int two{n}(void) {{ k{n}++; return k{n}; }}\n{end}')
def calling(*files, **more): return {'MAIN': (K, 'int main(void) { return ' + ' + '.join(f'one{n}() + two{n}()' for n in range(1, len(files) + 1)) + '; }\n'), **{f'FILE{n}': f for n, f in enumerate(files, 1)}, **more}


for m in 'scl':
    P('uncalled', 'acts', {'FIRST': bare(1, start=Q('1') + Q('1a')), **calling(bare(1))} | {'FILE1': (K, 'int more;\n')}, model=m, name=f'first_{m}')
    P('uncalled', 'acts', calling(bare(1, middle=Q('1') + Q('1a')), bare(2, middle=Q('2'))), model=m, name=f'middle_{m}')
    P('uncalled', 'acts', calling(bare(1), bare(2, end=Q('2') + Q('2a'))), model=m, name=f'last_{m}')
    P('uncalled', 'acts', calling(bare(1), bare(2, start=Q('2')), bare(3, start=Q('3'))), model=m, name=f'start_{m}')
    # (without the rule such a function is code of another kind to `othercode`, which begins a file there)
    P('uncalled', 'acts', calling(bare(1, end=Q('1')), bare(2, end=Q('2')), bare(3)), model=m, name=f'end_{m}', alone=('othercode',))
# in large, a function in the paragraph where one file ends and the next begins can be of either (TWINS)
def edge(one, two): return calling(bare(1, middle='int more1(int n) { return n * %d + k1; }\n' % 3, end=one), bare(2, start=two))
P('uncalled', 'near', edge('int none(void) { return 7; }\n', ''), model='l', name='edge', wrong='a limit: a function that nothing calls, in the paragraph where two files meet, can be the last of one or the first of the other (TWINS: another source gives this EXE)')
# behind the compiler's function lies what is none: assembler code that nothing calls, and data
ALIEN = "_TEXT segment byte public 'CODE'\n assume cs:_TEXT\n public _alien\n_alien proc near\n push cx\n mov cx,3\nmore: add ax,cx\n loop more\n pop cx\n ret\n_alien endp\n db 'text in the code',0\n_TEXT ends\n end\n"
P('uncalled', 'near', {**calling(bare(1)), 'PORT': ('asm', ALIEN), 'LAST': (GO, 'int last(int n) { return n; }\n')}, name='alien')
P('uncalled', 'acts', {**calling(bare(1)), 'PORT': ('asm', ALIEN), 'LAST': (K, 'int k5;\n' + Q('5'))}, name='behind', wrong='a limit: nothing says that a function begins behind bytes that are not the compiler\'s')

P('after', 'near', {'MAIN': (GO, 'extern int atoi(char *); int more(int); int abs(int n) { return n < 0 ? -n : n; } int main(void) { return more(3) + abs(-2) + atoi("5"); }\n'), 'MORE': (O, 'int more(int n) { return n + 1; }\n')})
P('called', 'acts', {'MAIN': (GO, '#include <math.h>\n#include <stdlib.h>\nextern unsigned _heaplen = 9000; int k; int main(void) { k = _heaplen; return (int)sqrt((double)k); }\nint matherr(struct exception *e) { return e != 0; }\n')}, libs=EMU, equal=True)
P('called', 'near', {'MAIN': (GO, '#include <stdlib.h>\nint heaplen = 9000; int matherr2(int n) { return n; } int main(void) { return matherr2(heaplen); }\n')}, equal=True)
# cdecl.c:1141: with a third parameter main asks for the environment's too
P('argv', 'near', {'MAIN': (GO, PUTS + 'int main(int argc, char **argv, char **envp) { puts(envp[0]); puts(argv[0]); return argc; }\n')}, equal=True, name='env')
P('argv', 'near', {'MAIN': (GO, PUTS + 'int main(void) { puts("none"); return 0; }\n')}, equal=True)
# a module nothing but its name asks for: with the argument set-up there, and a main without parameters
P('argv', 'near', {'MAIN': (GO, PUTS + 'extern int more(void); int main(void) { return more(); }\n'), 'MORE': (O, 'extern int __argc; extern char **__argv; ' + PUTS + 'int more(void) { puts(__argv[0]); return __argc; }\n')}, equal=True, name='reads')
P('stack', 'near', {'MAIN': ('-O -N', 'int top = 5; int more(int n) { return n < top; } int main(void) { return more(3); }\n')}, model='c')
P('checked', 'near', {'MAIN': (GO, 'unsigned low; int main(void) { if (low < _SP) return 3; return 4; }\n')})
P('agree', 'near', {'MAIN': (GO, '#include <stdio.h>\n#include <time.h>\n#include <stdlib.h>\nint k = 3; int main(void) { time_t t; time(&t); printf("%s %d", ctime(&t), rand()); return k; }\n')}, equal=True)
P('blocks', 'near', {'MAIN': (GO, '#include <stdio.h>\nchar room[200]; int k = 3; int main(void) { printf("%d", k); return room[4]; }\n')}, equal=True)
P('emulator', 'acts', {'MAIN': (GO, PUTS + F + 'double k = 2.5; int main(void) { puts("text"); x = y * k; return (int)x; }\n')}, libs=EMU, equal=True)
P('emulator', 'near', {'MAIN': (GO, PUTS + 'int k = 2; int main(void) { puts("text"); return k; }\n')}, libs=EMU, equal=True)
KB = '#include <conio.h>\n#include <alloc.h>\n#include <dos.h>\n'
P('short', 'acts', {'MAIN': (GO, KB + 'int main(void) { while (!kbhit()) ; return coreleft() > 9; }\n')}, equal=True)
P('short', 'near', {'MAIN': (GO, '#include <ctype.h>\nint kbhit(void) { return 3; } int main(void) { return kbhit() + toupper(5); }\n')}, equal=True)
P('dataonly', 'acts', {'MAIN': (GO, '#include <ctype.h>\nint main(void) { int c = 65; return isalpha(c); }\n')}, equal=True)
P('dataonly', 'near', {'MAIN': (GO, 'extern int _fmode = 0x4000; int k = 4; int main(void) { return _fmode + k; }\n')}, equal=True)
P('looseobj', 'acts', {'MAIN': (GO, PUTS + 'int main(int argc, char **argv) { int i; for (i = 1; i < argc; i++) puts(argv[i]); return argc; }\n')}, objs=('WILDARGS',), equal=True)
P('looseobj', 'near', {'MAIN': (GO, PUTS + 'int k; void set(void) { k = 3; }\n#pragma startup set 64\nint main(int argc, char **argv) { puts(argv[1]); return argc + k; }\n')}, equal=True)
# the last bytes of WILD (`jmp [02C8h]`) are not the file's first instruction (the rule within), and WILDARGS.OBJ, which asks for WILD, is named
P('looseobj', 'acts', {'MAIN': ('-G -O -k-', PUTS + 'int main(void) { return puts("alone"); }\n')}, model='l', first=('WILDARGS',), equal=True, name='stray')
P('otherlibs', 'acts', {'MAIN': (GO, '#include <graphics.h>\nint main(void) { int d = 0, m; initgraph(&d, &m, "x"); line(1, 2, 3, 4); closegraph(); return 0; }\n')}, libs=('GRAPHICS.LIB',), equal=True)
P('otherlibs', 'near', {'MAIN': (GO, 'int line(int a, int b) { return a * b; } int main(void) { return line(2, 3); }\n')}, equal=True)
P('gload', 'near', {'MAIN': (GO, '#include <stdlib.h>\nint k = 3; int main(void) { char *p = malloc(9); *p = k; free(p); return abs(k); }\n')}, equal=True)
P('slashi', 'acts', {'MAIN': (GO, 'int big[90]; int k = 3; int main(void) { return big[k]; }\n')}, link='/c /m /s /i', equal=True)
P('slashi', 'near', {'MAIN': (GO, 'int k = 3; int main(void) { return k; }\n')}, equal=True)
# cgexpr.c GENERATE_STRUCT_ASSIGN: SCOPY@ copies an array's first values, and any structure too
P('copies', 'acts', {'MAIN': (GO, 'int main(void) { int v[5] = { 1, 2, 3, 4, 5 }; char s[] = "local"; return v[2] + s[1]; }\n')})
P('copies', 'near', {'MAIN': (GO, 'struct s { int a[6]; } one = { { 1, 2, 3 } }, two; int main(void) { two = one; return two.a[1]; }\nint more(void) { struct s t; t = one; return t.a[2]; }\n')})

# ================================================================ switches
P('signN', 'acts', two('int more(int); int main(void) { return more(2); }\n', 'int more(int n) { return n + 1; }\n', GO, '-O -N'))
P('signN', 'near', {'MAIN': (GO, 'unsigned low; void over(void); int main(void) { if (low >= _SP) over(); return 4; }\nvoid over(void) { low = 1; }\n')})
# cgexpr.c, EMIT_STACK_CHECK: the call behind the comparison is to the library's own routine, N_ or F_OVERFLOW@
P('signN', 'acts', two('int more(int); int main(void) { return more(2); }\n', 'int more(int n) { return n + 1; }\n', GO, '-O -N'), model='l', name='far')
P('signN', 'acts', two('unsigned low; int more(int); void over(void) { low = 1; } int main(void) { if (low >= _SP) over(); return more(2); }\n', 'int more(int n) { return n + 1; }\n', GO, '-O -N'), name='both')
# frame.c:180: a frame for locals, parameters, asm, floating arguments, or without -k-
P('signk', 'acts', two('int more(int); int k; int main(void) { return more(2); }\n', 'extern int k; int more(int n) { return n + one(); } int one(void) { return k; } int two(int n) { return n; }\n', GO, '-G -O -k-'))
P('signk', 'near', {'MAIN': (GO, 'int k; int main(void) { return more(2); }\nvoid interrupt tick(void) { k++; }\nint more(int n) { return n; }\n')})
P('bare', 'acts', two('int k, many(void); int main(void) { register int i; for (i = 0; i < 5; i++) k += i; return many(); }\n', 'extern int k; int many(void) { return k; } int two(void) { register int i; for (i = 0; i < 5; i++) k += i; return many(); }\n', GO, '-G -O -k-'))
P('bare', 'near', {'MAIN': ('-G -O -k-', '#include <stdio.h>\ndouble x; void show(void) { printf("%f", x); } int main(void) { show(); return 0; }\nint more(int n) { return n; }\n')}, libs=EMU)
P('signk', 'near', {'MAIN': ('-G -O -k-', 'int k; void given(int n) { k = 3; } int main(void) { return k; }\nint more(int n) { return n; }\n')}, name='uncalled',
  wrong='a function with a parameter it does not use, that nothing calls directly, has a frame under -k- too (frame.c:180) (TWINS: another source gives this EXE)')
# frame.c: an interrupt function, or one that saves the registers, pushes them before its `mov bp,sp`
P('signk', 'acts', two('int k; int more(int); int main(void) { bare(); return more(2); }\nint bare(void) { k = 3; }\n', 'extern int k; int one(void) { return k; } int more(int n) { return n + one(); }\n', GO, '-G -O -k-'), name='bare')
P('signk', 'acts', two('extern int k; int more(int); int main(void) { bare(); return more(2); }\nint bare(void) { k = 3; }\n', 'int k; void interrupt tick(void) { k++; } int more(int n) { return n; }\n', GO, '-G -O -k-'), name='tick')
P('signG', 'acts', two('int more(int); int k; int main(void) { more(2); return more(3); }\n', 'extern int k; int more(int n) { if (n) more(n - 1); return n; } int last(int n) { more(n); return k; }\n', GO, O))
P('signG', 'near', {'MAIN': (GO, '#include <dos.h>\nint k; int more(int n); int main(void) { more(2); __emit__(0x59); return more(k); }\nint more(int n) { return n; }\n')})
P('signO', 'acts', two('int more(int); int main(void) { return more(2); }\n', 'int more(int n) { while (1) { if (n > 4) break; n++; } return n; }\nint last(int n) { if (n) return 3; else return 4; }\n', GO, '-G'))
P('signO', 'near', {'MAIN': (GO, '#include <dos.h>\nint k; int main(void) { k = 3; __emit__(0xEB, 0x00); return more(k); }\nint more(int n) { return n; }\n')})
# jumpopt.c: without -O a jump to a jump, or over nothing, stays; one the source writes itself stays under -O too
P('signO', 'acts', {'MAIN': ('-G', 'int k; void more(int n) { switch (n) { case 1: k = 2; break; case 5: k = 3; break; } }\nint main(void) { more(5); }\n')}, name='break')
P('signO', 'acts', {'MAIN': ('-G', 'int k; int more(int n) { k = n; return k; }\nvoid main(void) { more(5); }\n')}, name='return')
P('signO', 'acts', {'MAIN': ('-G', 'int k; int main(void) { spin(k); }\nint spin(int n) { if (n > k) { return n; k = 7; } k++; return k; }\n')}, name='dead')
P('signO', 'near', {'MAIN': (GO, 'int k; int main(int n) { if (n > 3) spin(n); return k; }\nint spin(int n) { for (;;) switch (n) { case 1: k = 4; case 2: k++; case 3: k--; case 4: n++; case 5: n = k; } }\n')}, name='forever')
P('signO', 'near', {'MAIN': (GO, '#include <dos.h>\nint k; void main(void) { k = 3; __emit__(0xEB, 2, 0x90, 0x90); k = 4; }\n')}, name='over')

# TLINK lays the modules end to end, and the compiler writes a function in one piece, its tables behind its code (cgdriver.c:62-66): the bytes of
# an entry inside one of them begin nothing. They are in a port, in a value of a switch's table, in `return 200` (large looks for `enter` too)
def front(src, call='last(k)', sw=GO, head='', n=0):
    pad = '__emit__(' + ', '.join(['0x90'] * n) + '); ' if n else ''
    return {'MAIN': (sw, '#include <dos.h>\nint k; int more(int); ' + head + 'int main(void) { ' + pad + 'return more(' + call + '); }\n' + src + '\n'),
            'MORE': (GO, 'extern int k; int none(int n) { return n + k; } int more(int n) { return n + none(k); }\n')}


CASES = ' '.join(f'case {c}: k = {i}; break;' for i, c in enumerate(('(int)0x8B55', '(int)0x90EC', '5', '0x55', '0x300', '0x700', '0x5500', '0x6C8B')))
for m in 'scl':
    P('within', 'acts', front('int last(int n) { return inportb(0x8B55) + n; }'), model=m, name='port_' + m)
    P('within', 'acts', front('int idle(void) { return inportb(0x8B55); } int last(int n) { return n; }', sw='-G -O -k-'), model=m, name='uncalled_' + m)
    P('within', 'acts', front('int last(int n) { return n; k = inportb(0x8B55); }', sw='-G'), model=m, name='dead_' + m)
    P('within', 'acts', front('int last(int n) { switch (n) { ' + CASES + ' } return k; }', sw='-O'), model=m, name='values_' + m)
for n in (0, 5, 10): P('within', 'acts', front('int last(void) { return 200; }', 'last()', '-G -O -k-', n=n), model='l', name=f'enter_{n}')
# where a function does begin: right behind those bytes, called or only pointed to, with `enter` or without
for n in (0, 5, 10):
    P('within', 'near', {**front('int last(void) { return 200; }', 'last()', '-O -k- -1', n=n), 'MORE': ('-O -1', 'extern int k; int none(int n) { int v[3]; v[k] = n; return v[n]; } int more(int n) { int v[4]; v[k] = none(n); return v[n]; }\n')}, model='l', name=f'enter_{n}')
    P('within', 'near', {'MAIN': front('int last(void) { return 200; }', 'last()', '-G -O -k-', 'extern int (*p)(int); ', n)['MAIN'][:1] + (front('int last(void) { return 200; }', 'last()', '-G -O -k-', 'extern int (*p)(int); ', n)['MAIN'][1].replace('more(last', 'p(last'),),
        'MORE': (GO, 'extern int k; int more(int n) { return n + k; } int (*p)(int) = more;\n')}, model='l', name=f'pointer_{n}')
# assembler that never comes back, and bytes behind it that make a port of the next function's entry
QUIT = "{t} segment byte public 'CODE'\n assume cs:{t}\n public _quit\n_quit proc {d}\n push bp\n mov bp,sp\n mov ax,4C00h\n int 21h\n db 0B8h\n_quit endp\n{t} ends\nend\n"
for m in 'scl':
    P('within', 'near', {'MAIN': (GO, 'int k; extern int (*p)(int); void quit(void); int main(void) { if (k) quit(); return p(k); }\n'), 'QUIT': ('asm', QUIT.format(t='QUIT_TEXT' if m == 'l' else '_TEXT', d='far' if m == 'l' else 'near')),
        'MORE': (GO, 'extern int k; int more(int n) { return n + k; } int (*p)(int) = more;\n')}, model=m, name='quit_' + m, wrong=None if m == 'l' else 'assembler that never comes back, and a byte that makes a constant of the entry behind it: one function of C has those bytes too (TWINS)')
# the same bytes in a far variable: its paragraph is taken for a segment of code
P('within', 'acts', {'MAIN': (GO, 'int far tab[40] = { 0x8B55, 0xEC, 7 }; int k; int main(void) { return tab[k]; }\n')}, model='l', name='far', wrong='in large a far variable whose first 16 bytes hold those of an entry is taken for a segment of code: data, and no code in front of a function (not corrected)')

# ================================================================ common variables
# cpp/classdef.c:792 marks a class's static data member that the file declares and does not define, and output/objpubs.c:94-141
# writes it as a COMDEF (62h near, 61h far) and not as a public: no file has its bytes. TLINK lays the near ones end to end
# in _COMDEF_ (class BSS, word-aligned, behind every _BSS and before _BSSEND) and each far one in a segment of its own
# of class ENDBSS, in whole paragraphs, between DGROUP and the stack
CPP = '-P -G -O'; XPUTS = 'extern "C" int puts(char *); '
def members(h, use, more): return {'MAIN': (CPP, h + XPUTS + 'int a; int b = 3; int more(int); int main(void) { ' + use + ' puts("one"); return more(a + b); }\n'), 'MORE': (CPP, h + XPUTS + 'int c; int d[3] = { 1, 2, 3 }; int more(int x) { ' + more + ' puts("two"); return c + x; }\n')}
S3 = 'struct S { static int n; static char buf[40]; static long w; };\n'
for m in 'scl':
    P('common', 'acts', members(S3, 'S::n = a + b;', 'S::buf[x] = c; S::w += d[1]; c = S::n;'), model=m, equal=True, name=m)
    # sizes that are odd: the linker does not align one common variable to the next
    P('common', 'acts', members('struct S { static char t[3]; static int n; static char u; static long w; };\n', 'S::n = a + b; S::t[1] = 2;', 'S::u = c; S::w += d[1]; c = S::n;'), model=m, equal=True, name='odd_' + m)
    # members that nothing uses, declared between, before and behind those used: they have their places too
    P('common', 'acts', members('struct S { static int none; static int n; static char skip[6]; static long w; static int last; };\n', 'S::n = a + b;', 'S::w += d[1]; c = S::n;'), model=m, equal=True, name='unused_' + m)
    # no common variable: variables of the files and of the library only, in C and in C++ with the members defined.
    # (defined, in compact and large, the files reach the member by its segment, which is DGROUP's: the rule farnear)
    P('common', 'near', two('int a, t[5]; int b = 3; int more(int); int main(void) { t[b] = a; return more(a + b); }\n', PUTS + 'extern int t[]; int c; int more(int x) { puts("two"); return c + t[x]; }\n'), model=m, equal=True, name='c_' + m)
    P('common', 'near', members(S3, 'S::n = a + b;', 'S::buf[x] = c; S::w += d[1]; c = S::n;') | {'LAST': (CPP, S3 + 'int S::n; char S::buf[40]; long S::w = 4;\n')}, model=m, equal=True, name='defined_' + m)
# a member that is far in a model of near data: a segment of its own there too
P('common', 'acts', members('struct S { static int n; static int far f[30]; static long far w; };\n', 'S::n = a + b; S::f[a] = b;', 'S::w += d[1]; c = S::n + S::f[x];'), equal=True, name='far')
# the assembler's COMM writes the same record
P('common', 'acts', {'MAIN': (GO, 'extern int cv; extern char cb[]; int getcv(void); int a; int main(void) { cv = a + 2; cb[a] = 3; return getcv(); }\n'),
    'COMM': ('asm', "DGROUP group _DATA\n_DATA segment word public 'DATA'\n_DATA ends\n comm near _cv:word, near _cb:byte:10\n_TEXT segment byte public 'CODE'\n assume cs:_TEXT, ds:DGROUP\n public _getcv\n_getcv proc near\n mov ax, _cv\n add al, _cb+3\n ret\n_getcv endp\n_TEXT ends\nend\n")}, equal=True, name='asm')
# the library's modules declare common variables too (iostream's): the link must not lay them a second time
for m in 'sl': P('common', 'acts', {'MAIN': ('-P -O', '#include <iostream.h>\nstruct S { static int n; static long w; };\nint a; int main(void) { S::n = a; S::w += a; cout << S::n << "one"; return 0; }\n')}, model=m, equal=True, name='library_' + m)

# ================================================================ far references into DGROUP
# where data is far a class's static member is reached by its segment (`mov ax,seg @S@n; mov es,ax; es:[@S@n]`), also by the file that
# defines it, and it lies in DGROUP like any variable of _DATA or _BSS: the paragraph is DGROUP's (cpp/classdef.c:792 gives it a far type)
for m in 'cl':
    P('farnear', 'acts', members(S3, 'S::n = a + b;', 'S::buf[x] = c; S::w += d[1]; c = S::n;') | {'LAST': (CPP, S3 + 'int S::n; char S::buf[40]; long S::w = 4;\n')}, model=m, equal=True, name='other_' + m, known={'variables': 1})
    # the file that defines them uses them, and takes their addresses, as the two halves of a far one
    P('farnear', 'acts', {'MAIN': (CPP, S3 + XPUTS + 'int a; int S::n = 2; char S::buf[40]; long S::w = 4; int *where(void) { return &S::n; } void put(char *p, int n) { *p = n; } int main(void) { S::n += a; put(S::buf, 3); S::w++; puts("one"); return *where() + S::buf[a]; }\n')}, model=m, equal=True, name='own_' + m)
    # a far address in the data, which has a relocation there, is seen without the rule; the word beside it in the code is not
    P('farnear', 'acts', two('extern int puts(char *); extern int far fn; int k = 1; int main(void) { fn += k; puts("one"); return fn; }\n', 'int fn = 3; int more(void) { return fn; }\n'), model=m, equal=True, name='extern_' + m)
# must leave alone: a far variable in a segment of its own, a function's address in two halves, and a member in a model of near data, by DS
P('farnear', 'near', two(PUTS + 'int far fv = 5; int k; int more(int); int main(void) { fv += k; puts("one"); return more(k) + fv; }\n', PUTS + 'extern int far fv; int more(int n) { puts("two"); return fv * n; }\n'), model='l', equal=True, name='own_segment')
P('farnear', 'near', two(PUTS + 'int (*p)(int); int more(int); int main(void) { p = more; puts("one"); return p(300) + 0x90; }\n', PUTS + 'int more(int n) { puts("two"); return n; }\n'), model='l', equal=True, name='function')
P('farnear', 'near', members(S3, 'S::n = a + b;', 'S::buf[x] = c; S::w += d[1]; c = S::n;') | {'LAST': (CPP, S3 + 'int S::n; char S::buf[40]; long S::w = 4;\n')}, equal=True, name='small')
# a number beside DGROUP's paragraph that is no offset of anything: `MK_FP(_DS, 0)` takes DS from the register, and not from a relocated word
P('farnear', 'near', {'MAIN': (GO, PUTS + '#include <dos.h>\nint k; int peeked(int far *p, int n) { return *p + n; } int main(void) { puts("one"); return peeked((int far *)MK_FP(_DS, 0x90), 0x92) + k; }\n')}, model='l', equal=True, name='number')

# ================================================================ overlays
# TLINK /o with OVERLAY.LIB (profiles/borland-tc101/linker.md, docs/link.md): an overlaid file's code is behind the image, in
# the FBOV block; in the image it has a stub of class STUBSEG between the code and DGROUP, with an entry (`int 3Fh`, offset) for
# each public function, and far calls go to the entry. The code of an overlay names other segments by their place in the
# linker's table of segments, and not by a paragraph. The stage sees the block and says that it does not handle it
OVL = {'MAIN': ('-O -Y', PUTS + 'int k = 2; int more(int); int other(int); int last(int); int main(void) { puts("root"); return more(k) + last(k) + other(1); }\n'),
       'MORE': ('-O -Yo', PUTS + 'extern int k; int last(int); static int own(int n) { return n * k; } int more(int n) { puts("first overlay"); return own(n) + last(n + 1); } int other(int n) { return more(n) + k; }\n'),
       'LAST': ('-O -Yo', PUTS + 'extern int k; int (*p)(int); int more(int); int last(int n) { puts("second overlay"); p = more; return n > 5 ? n : p(n + 3) + k; }\n')}
# the overlaid files too (rule overlaid): their code is read from the block, and the link with /o gives the whole EXE.
# Two overlays that call each other and the root, a function's address kept in a variable
KNOWN = {'addresses': 1, 'functions': 1}
ONE = {'MORE': ('-O -Yo', PUTS + 'extern int k; int more(int n) { puts("overlay"); return n * k; }\n'), 'MAIN': ('-O -Y', PUTS + 'int k = 2; int more(int); int main(void) { puts("root"); return more(k); }\n')}
for m in 'lm':
    # (the test's truth, the linker's map, has no static function, and takes the two words of a function's address for one far pointer: KNOWN,
    # which the same program without overlays shows too, none_)
    P('overlaid', 'acts', OVL, model=m, libs=('OVERLAY.LIB',), equal=True, name='two_' + m, known=KNOWN)
    # a far call to a function further down in the same overlay, which the linker rewrites; a static one, with no entry in the stub
    P('overlaid', 'acts', {'MAIN': OVL['MAIN'], 'LAST': OVL['LAST'], 'MORE': ('-O -Yo', PUTS + 'extern int k; int last(int); int other(int); static int own(int); int more(int n) { puts("first overlay"); return own(n) + last(n + 1) + (n > 9 ? other(n - 1) : 0); } int other(int n) { return n > 3 ? more(n - 4) + k : k; } static int own(int n) { return n * k; }\n')}, model=m, libs=('OVERLAY.LIB',), equal=True, name='forward_' + m, known=KNOWN)
    # a file of the root's with no code: its segment has a row in the linker's table, which the link must have too
    P('overlaid', 'acts', dict(list(OVL.items())[:1] + [('NONE', ('-O -Y', 'typedef int nothing;\n'))] + list(OVL.items())[1:]), model=m, libs=('OVERLAY.LIB',), equal=True, name='empty_' + m, known=KNOWN)
    # no overlay: the rule sees nothing
    P('overlaid', 'near', {n: ('-O -Y', c) for n, (_, c) in OVL.items()}, model=m, equal=True, name='none_' + m)
# the root alone, in large and in medium: the manager's modules are library, a call to a stub's entry is a call to a function of
# another file, and the root's file is what it is in the program without overlays
for m in 'lm':
    P('overlays', 'acts', OVL, model=m, libs=('OVERLAY.LIB',), name='root_' + m)
    P('overlays', 'acts', {**OVL, 'ROOT2': ('-G -O -Y', PUTS + 'extern int k; int more(int); int twice(int n) { puts("root too"); return more(n) + k; }\n'), 'MAIN': (OVL['MAIN'][0], OVL['MAIN'][1].replace('other(1);', 'other(1) + twice(k);').replace('int last(int);', 'int last(int); int twice(int);'))}, model=m, libs=('OVERLAY.LIB',), name='roots_' + m)
    P('overlays', 'near', {n: ('-O -Y', c) for n, (_, c) in OVL.items()}, model=m, equal=True, name='none_' + m)
# the same files with no /o for any of them: the manager is not linked, and there is no block
# something else behind the image: the linker's debugging information (/v)
P('overlays', 'near', {n: ('-O -Y -v', c) for n, (_, c) in OVL.items()}, model='l', link='/c /m /s /v', name='debug')
# the block's four letters, and the stub's first bytes, in the program's own data
P('overlays', 'near', {'MAIN': (O, PUTS + 'char sign[] = "FBOV"; unsigned char stub[8] = { 0xCD, 0x3F, 0, 0, 0, 0, 0, 0 }; int k; int main(void) { puts(sign); return stub[k]; }\n')}, model='l', equal=True, name='letters')

# With no `acts` here: rules that see nothing another does not see first (alltext, logic, before, fardx, inside, stack,
# argv), and those that need the decompiler's trials or a whole program (Bumpy's RULES.tsv has the measures)

# ================================================================ the model
# the start-up module says the model (test_rules.Models tells the stage another, and none). Told the right one the rule changes
# nothing, in medium as elsewhere
THREE = {'MAIN': (GO, PUTS + 'int k = 2; int t[6]; char *name = "a name"; int more(int); long sum(int *, int); int main(void) { puts("first"); t[k] = more(k); return (int)sum(t, 6) + puts(name); }\n'),
         'MORE': (O, PUTS + 'extern int k; static int own(int n) { return n * k; } int more(int n) { puts("second"); switch (n) { case 1: return 4; case 2: return own(n); case 3: return 9; case 4: return k; case 5: return 77; } return n; }\n'),
         'LAST': (GO, PUTS + 'long total; int (*fp)(int); int more(int); long sum(int *p, int n) { long s = 0; fp = more; while (n--) s += *p++; total += s; puts("third"); return s + fp(1); }\n')}
for m in 'ml': P('model', 'near', THREE, model=m, equal=True, name=m)
# ================================================================ huge
# a file's data is a segment of its own, FILE_DATA, in no group (driver/segnames.c:233-241), with what would be its _BSS inside it and so in
# the image; every function loads DS with it (codegen/frame.c:203, 308: push ds, mov ax,SEG, mov ds,ax, and pop ds), and reaches another file's
# or the library's data as far data (parser/extdecl.c:677). Without the rule the stage says that it does not handle the model, and stops
HUGE = lambda name, files, **more: P('huge', 'acts', files, model='h', equal=True, name=name, **more)
# (known: the test's truth is the linker's map, which has no static thing and no place inside an array, `a + 1`: large has the same counts)
HUGE('three', THREE, known={'functions': 1})
HUGE('one', {'MAIN': (GO, PUTS + 'int k = 2; int t[6]; static int own; char name[] = "a name"; int f(int n) { own += n; return t[n] + own; } int main(void) { puts("one file"); return f(k) + puts(name); }\n')}, known={'variables': 1})
# a variable declared `extern` before the file defines it, as with a header, is reached by its segment though it is the file's own
HUGE('header', two(PUTS + 'extern int k; extern char *p; int k = 2; char *p = "text"; int more(int); int main(void) { k++; puts(p); return more(k) + *p; }\n', PUTS + 'extern int k; extern char *p; int own; int more(int n) { own = k; p++; puts("more"); return own + *p + n; }\n'))
# pointers in the data: into the file's own segment, into another's, and to functions
HUGE('pointers', two(PUTS + 'extern int b[]; int a[4] = { 1, 2 }; int *t[] = { a + 1, b + 2, a }; char *s[] = { "one", "two" }; int more(int); int (*f)(int) = more; int main(void) { int i; for (i = 0; i < 2; i++) puts(s[i]); return *t[a[0]] + f(3); }\n',
                     PUTS + 'extern int *t[]; int b[4] = { 7, 8, 9 }; int more(int n) { puts("more"); return *t[n - 1] + b[n]; }\n'), known={'variables': 3})
# more than 64K of data: an address in the one space of the analysis has five digits
HUGE('big', two(PUTS + 'char a[40000]; int k = 3; int more(int); int main(void) { a[k] = 1; puts("first"); return more(k) + a[39999]; }\n', PUTS + 'char b[40000]; int m = 4; extern int k; static int last; int more(int n) { last = n; b[n] = k; m++; puts("second"); return b[39999] + last + m; }\n'), known={'variables': 3})
# the last file has no string: its data end in zeros, up to where the image does
HUGE('zeros', two(PUTS + 'int k = 3; int more(int); int main(void) { puts("first"); return more(k); }\n', 'int own[5]; int last; int more(int n) { own[n] = n; last += n; return own[1] + last; }\n'), known={'variables': 1})
# no frame, no variable of its own, and a file with no data at all: the entry loads DS all the same
HUGE('bare', {'MAIN': ('-k- -O -N', PUTS + 'int more(int); int main(void) { puts("first"); return more(3); }\n'), 'MORE': ('-k- -O', 'int more(int n) { return n * 3; } int none(void) { return 1; }\n')})
# `p > &x` compares the offsets alone, and a `near` pointer has no segment: only where the value goes tells them from numbers
HUGE('near', {'MAIN': (GO, PUTS + 'int k = 2; int t[6] = { 1 }; int z = 4; int near *q; int sum(int near *p) { int n = z; while (p < &t[5]) n += *p++; return n; } int f(int n) { q = t; q[n] = n; return sum(t); } int main(void) { puts("near"); return f(k) + 6; }\n')}, known={'variables': 1})
# floating constants stand among the strings of the file's segment
HUGE('float', {'MAIN': (GO, PUTS + 'double x; int k = 3; int f(void) { x = k * 2.7; return x > 1.3; } int main(void) { puts("a number"); return f(); }\n')}, libs=EMU)
# a variable of another file declared `near` (parser/extdecl.c: no far fixup for it) is reached through DS, which has this file's segment: the linker writes
# the offset it has in its own file's (tools/hugedata.py, near_others). Here behind the data of the file that reaches it
NEARLY = lambda name, files, kind='acts', **more: P('nearextern', kind, files, model='h', equal=True, name=name, **more)
OWNER = PUTS + 'int pad[40] = { 1 }; int count = 3; char far *near text = "a text"; int near room[8]; int more(int); int main(void) { count++; room[1] = 2; puts(text); return more(count) + pad[2] + room[1]; }\n'
NEARLY('int', two(OWNER, PUTS + 'extern int near count; int own = 2; int more(int n) { puts("more"); count += n; return own + count; }\n'))
NEARLY('pointer', two(OWNER, PUTS + 'extern char far *near text; int own = 2; int more(int n) { puts(text); return text[n] + own; }\n'))
NEARLY('array', two(OWNER, PUTS + 'extern int near room[8]; int own = 2; int more(int n) { puts("more"); room[n] = own; return room[2]; }\n'), known={'variables': 3})
# two files have a variable at one offset: the one that has the more of such offsets is taken, and doubts.tsv says so
NEARLY('several', {'MAIN': (GO, OWNER), 'MORE': (GO, PUTS + 'extern int near count; extern char far *near text; int own[20] = { 2 }; int third(int); int more(int n) { puts(text); count += n; return own[n] + third(n); }\n'),
                   'THIRD': (GO, PUTS + 'int pad3[40] = { 2 }; int here = 4; int third(int n) { puts("third"); here += n; return pad3[n] + here; }\n')})
# must leave alone: an index that takes an array's address beyond the file's data, or before it; the file's own variables, declared near too; and another file's by its segment
NEARLY('beyond', two(OWNER, PUTS + 'int own[4] = { 1, 2 }; extern int count; int more(int n) { puts("more"); return own[n + 60] + own[n - 2] + count; }\n'), kind='near')
NEARLY('own', two(OWNER, PUTS + 'int near own = 2; extern int near last; int near last; extern int count; int more(int n) { puts("more"); last = n; own += count; return own + last; }\n'), kind='near')
# must leave alone: the same in large and in compact; a function of large that loads DS as huge's do (_loadds), and far variables of its own
for m in 'lc': P('huge', 'near', THREE, model=m, equal=True, name='three_' + m)
P('huge', 'near', two(PUTS + 'int k = 2; int far fv = 5; int more(int); int main(void) { puts("first"); fv += k; return more(k) + fv; }\n', PUTS + 'extern int k; extern int far fv; int _loadds more(int n) { puts("loads"); return n * k + fv; }\n'), model='l', equal=True, name='loadds')

# ================================================================ medium
# far code as in large, near data as in small (the compiler's OPTION_MEMORY_MODEL, the linker's C0M and CM.LIB). For each rule the
# first program where it acts and the first it must leave alone, built in medium, where the stage does there what it does in the
# program's own model. Not here: rules with nothing to correct in medium. Where files share _TEXT a file's limit is read from its
# data (cuts, pads, joined, lonely, letters, between, switchcut, relocs, calltable), and in medium each file is a segment of its
# own; withds and dxbx see a far pointer to data, which medium has only where the source says `far`
MEDIUM = """cuts_near pads_near_float joined_near othercode_near relocs_near parts_acts parts_near reach_still
ordered_acts oneuser_acts alltext_near pool_acts pool_near empty_acts empty_near tail_acts
tail_near listed_acts listed_near nextstring_acts constants_acts constants_near odd_acts odd_near
held_acts held_near smallest_acts smallest_near float_acts float_near cases_acts cases_near
ownfpu_near use_acts use_near headers_acts headers_near data_acts data_near flow_acts
flow_near words_acts words_near elements_acts elements_near compared_acts compared_near signedcmp_acts
signedcmp_near sums_acts sums_near formats_acts formats_near calltable_near wide_acts wide_near
logic_near indexed_acts scaled_still_used begins_acts begins_near twice_still before_near withds_near
dxbx_near inside_near pairs_acts pairs_near records_acts records_near gaps_acts gaps_near
labels_near frameless_near switchcalls_acts_dense_s switchcalls_near_compares_s exitcode_acts_frame_s exitcode_near_table_s paragraph_acts_even_s paragraph_near_zeros
uncalled_acts_first_s after_near called_acts called_near argv_near_env stack_near checked_near agree_near
blocks_near emulator_acts emulator_near short_acts short_near dataonly_acts dataonly_near looseobj_acts
looseobj_near otherlibs_acts otherlibs_near gload_near slashi_acts slashi_near copies_acts copies_near
signN_acts signN_near signk_acts signk_near bare_acts bare_near signG_acts signG_near
signO_acts signO_near within_acts_port_s within_near_enter_0 common_acts_s common_near_c_s""".split()
for _n in MEDIUM: PROGS[_n + '_medium'] = PROGS[_n]._replace(model='m')

# ================================================================ what no condition can decide
# another source, with another truth, that gives the same EXE to the byte: what is right for one is wrong for the other,
# so the rule follows the likelier of the two. The names are of programs above (their `wrong` says what is taken)
TWINS = {
    'cuts_near_merged': {'MAIN': (GO, PUTS + 'int k = 2; int f(void) { return puts("a string") + puts("one more"); }\n'), 'MORE': (GO, 'extern int k; int f(void); char name[] = "an array"; int g(int n) { return name[n]; } int main(void) { return f() + g(k); }\n')},
    'pads_near': {'MAIN': (GO, PUTS + 'int f(void) { return puts("four"); }\n'), 'MORE': (GO, PUTS + 'int f(void); int g(void) { return puts("last"); } int main(void) { return f() + g(); }\n')},
    'pads_near_array': {'MAIN': (GO, PUTS + 'int f(void) { return puts("abcd"); }\n'), 'MORE': (GO, PUTS + 'int f(void); int g(void) { return puts("last"); } int main(void) { return f() + g(); }\n')},
    'pads_near_longer': {'MAIN': (GO, PUTS + 'int k = 2; int f(void) { return puts("abcd") + k; }\n'), 'MORE': (GO, PUTS + 'int f(void); int g(void) { return puts("last"); } int main(void) { return f() + g(); }\n')},
    'switchcut_near': {'MAIN': (GO, 'int more(int); int main(void) { return more(2); }\n'), 'MORE': ('-G -O -N', 'int more(int n) { return n + 1; }\nint last(int n) { return more(n); }\n')},
    'ordered_near': {'MAIN': (GO, PUTS + 'extern char same[]; int k = 1; char *p = same; char same[] = "the same"; int f(void) { return puts("first"); } int g(void) { return puts("second"); } int h(void) { return puts(same); } int main(void) { return f() + g() + h() + k + puts(p); }\n')},
    'oneuser_near': {'MAIN': (GO, PUTS + 'int k = 1; char first[] = "first"; char same[] = "the same"; int f(void) { return puts(first) + puts(same); } int g(void) { return puts(same); } int main(void) { return f() + g() + k; }\n')},
    'signk_near_uncalled': {'MAIN': (GO, 'int k; void given(void) { k = 3; }\n'), 'MORE': ('-G -O -k-', 'extern int k; int main(void) { return k; }\nint more(int n) { return n; }\n')},
    'flow_near_union': {'MAIN': (GO, 'union u { int n; int *p; } v; int a[4] = { 1, 2, 3 }; int one(union u *q) { return *q->p; } int two(union u *q) { return q->n * 3; } int main(void) { a[0]++; v.p = a + 2; return two(&v) + (v.p = a, one(&v)); }\n')},
}
for m in 'sc': TWINS['within_near_quit_' + m] = {'MAIN': PROGS['within_near_quit_' + m].files['MAIN'], 'MORE': (GO, '#include <dos.h>\nextern int k; int quit(int n) { _AX = 0x4C00; geninterrupt(0x21); _AX = 0x8B55; __emit__(0xEC); return n + k; } char near *p = (char near *)quit + 9;\n')}
TWINS['uncalled_near_edge'] = edge('', 'int none(void) { return 7; }\n')

# the order of the link (rule interleaved): the _DATA of the root's and the overlaid files lie in it, and the overlays' code does not.
# One overlay linked before the root's file; overlaid and root files in turn; with all the overlays last the rule changes nothing
TURN = {'A': ('-O -Y', PUTS + 'int k = 2; int b(int); int c(int); int d(int); int main(void) { puts("root a"); return b(k) + c(k) + d(1); }\n'),
        'B': ('-O -Yo', PUTS + 'extern int k; int tb[] = {3, 4}; int d(int); int b(int n) { puts("overlay b"); return n > 4 ? n : d(n + 3) + tb[n & 1]; }\n'),
        'C': ('-O -Y', PUTS + 'extern int k; int tc[] = {5, 6, 7}; int c(int n) { puts("root c"); puts("again c"); return tc[n % 3] + k; }\n'),
        'D': ('-O -Yo', PUTS + 'extern int k; int c(int); int d(int n) { puts("overlay d"); return c(n) * k; }\n')}
# an overlaid file with data and no string between two of the root
MUTE = dict(TURN, B=('-O -Yo', 'extern int k; int tb[] = {3, 4}; int d(int); int b(int n) { return n > 4 ? n : d(n + 3) + tb[n & 1]; }\n'), D=('-O -Y', TURN['D'][1]))
# a file of the root with no string that code points to, only a table of them in its data (ROOTDATA['own']): the order of the overlaid files
# beside it is not in the EXE, which is the same with the table in the overlaid file behind it ('lent'). Where that one has a variable
# too ('two'), two files begin between its string and the one before, and the first is the root's. A file with no code can have data
# ('nocode': its variable, or 'without': the next one's). In 'sure' the first thing of the file behind the limit is a string of its own
def rootdata(b='', text='overlay b', s='', n=None, d='', x='n', e='return tab[n]'):
    return {'A': ('-O -Y', PUTS + 'int k = 2; int b(int); int s(int); int d(int); char *e(int); int main(void) { puts("root a"); return b(k) + s(k) + d(1) + *e(2); }\n'),
            'B': ('-O -Yo', PUTS + b + f'int b(int n) {{ puts("{text}"); return n; }}\n'), 'S': ('-O -Y', s + 'extern int k; int s(int n) { n += k; n *= 3; n -= k; return n * k; }\n'),
            **({'N': ('-O -Y', n)} if n else {}), 'D': ('-O -Yo', PUTS + d + f'int d(int n) {{ puts("overlay d"); return {x}; }}\n'),
            'E': ('-O -Y', PUTS + f'extern char *tab[]; char *e(int n) {{ puts("root e"); {e}; }}\n')}
TAB, TD = 'char *tab[] = { "one", "two", "three" };\n', 'int td[] = { 3, 4 };\n'
ROOTDATA = {'own': rootdata(s=TAB), 'lent': rootdata(d=TAB), 'two': rootdata(s=TAB, d=TD, x='td[n]'), 'sure': rootdata(b=TAB, text='overlay bb'),
            'nocode': rootdata(b=TAB, n=TD, d='extern int td[];\n', x='td[n]'), 'without': rootdata(b=TAB, n='typedef int nothing;\n', d=TD, x='td[n]')}
for m in 'lm': P('interleaved', 'acts', ROOTDATA['two'], model=m, libs=('OVERLAY.LIB',), equal=True, name='rootdata_' + m)
# a text that is an array of the root's, and that only the overlaid file names: it is no string of the overlay's
LENT = {'B': ('-O -Yo', PUTS + 'extern char msg[]; extern int k; int b(int n) { puts(msg); return n * k; }\n'),
        'A': ('-O -Y', PUTS + 'char msg[] = "of the root"; int k = 2; int b(int); int main(void) { puts("root a"); puts("more a"); return b(k); }\n')}
for m in 'lm':
    P('interleaved', 'acts', ONE, model=m, libs=('OVERLAY.LIB',), equal=True, name='first_' + m)
    P('interleaved', 'acts', TURN, model=m, libs=('OVERLAY.LIB',), equal=True, name='turn_' + m)
    P('interleaved', 'near', OVL, model=m, libs=('OVERLAY.LIB',), equal=True, name='last_' + m)
    P('interleaved', 'near', {n: ('-O -Y', c) for n, (_, c) in TURN.items()}, model=m, equal=True, name='none_' + m)
# it goes where the variables lie that only it uses (rule ownvars), when the files around have theirs apart from them
for m in 'lm': P('ownvars', 'acts', MUTE, model=m, libs=('OVERLAY.LIB',), equal=True, name='mute_' + m)
P('ownvars', 'acts', dict(MUTE, C=(TURN['C'][0], TURN['C'][1].replace('puts("root c"); puts("again c"); ', ''))), model='l', libs=('OVERLAY.LIB',), equal=True, name='quiet')          # the root's file behind it has no string either
# its variables on both sides of another file's string, or among another's: nothing is said
APART = {'A': ('-O -Y', PUTS + 'int k = 2; int one = 7; int b(int); int c(int); int main(void) { puts("root a"); return b(k) + c(k); }\n'), 'B': ('-O -Yo', 'extern int k, one; int two = 8; int b(int n) { return n * k + one + two; }\n'),
         'C': ('-O -Y', PUTS + 'extern int k; int tc[] = {5, 6, 7}; int c(int n) { puts("root c"); return tc[n % 3] + k; }\n')}
P('ownvars', 'near', APART, model='l', libs=('OVERLAY.LIB',), equal=True, name='both')
P('ownvars', 'near', dict(MUTE, B=('-O -Yo', 'extern int k; extern int tb[]; int d(int); int b(int n) { return n > 4 ? n : d(n + 3) + tb[n & 1]; }\n'), C=(TURN['C'][0], TURN['C'][1].replace('int tc[]', 'int tb[] = {3, 4}; int tc[]'))), model='l', libs=('OVERLAY.LIB',), equal=True, name='lent')          # a variable of the root's file behind it, that only the overlaid one uses: the EXE is MUTE's, and the limit is said as a range
P('interleaved', 'acts', LENT, model='l', libs=('OVERLAY.LIB',), equal=True, name='lent',
  wrong='a char array of a root file that only the overlaid file names reads as a string of the overlay\'s: the overlay is read in front of that file, with the array as its _DATA (TWINS: another source gives this EXE)')
TWINS['interleaved_acts_lent'] = {'B': ('-O -Yo', PUTS + 'extern int k; int b(int n) { puts("of the root"); return n * k; }\n'), 'A': ('-O -Y', PUTS + 'int k = 2; int b(int); int main(void) { puts("root a"); puts("more a"); return b(k); }\n')}

# the order of a stub's entries (rule stuborder): the linker numbers them from the last public the object lists, and the compiler
# lists a file's publics by their names. The same overlaid file with its three functions' names in two orders: test_rules.Overlays
# compiles each again with the stage's names and links it (STUBS: the names, first and last exchanged in the second)
STUBS = ('alpha', 'middle', 'zeta'), ('zeta', 'middle', 'alpha')
def stubs(a, b, c):
    return {'MAIN': ('-O -Y', PUTS + f'int k = 2; int {a}(int); int {b}(int); int {c}(int); int main(void) {{ puts("root"); return {a}(k) + {b}(k) + {c}(1); }}\n'),
            'OVER': ('-O -Yo', PUTS + f'extern int k; int {a}(int n) {{ puts("first"); return n + k; }} int {b}(int n) {{ puts("second"); return n * k; }} int {c}(int n) {{ puts("third"); return n - k; }}\n')}
for m in 'lm':
    for k, names in enumerate(STUBS): P('stuborder', 'near', stubs(*names), model=m, libs=('OVERLAY.LIB',), equal=True, name=f'names{k}_{m}')

# the address of an overlaid function (rule overlaid, ovlflat.pair): the compiler has it as two words, the offset and the segment,
# and does the same to both. In the root and in another overlay: through a pointer, in an array's member, on the stack, compared,
# in two registers, in one, pushed as constants (-1), returned by a conversion
FAR = 'typedef int (*F)(int); int more(int); int two(int); extern int k; struct S { int n; F f; }; '
FORMS = {'memory': 'struct S v[4]; F a[3]; int set(struct S *s) { s->f = more; return s->f(1); } int g(int n) { a[n] = more; v[n].f = two; v[1].f = more; return a[n](n) + v[n].f(n) + set(v); }',
         'local': 'int use(F *f) { return (*f)(1); } int g(int n) { F f; f = two; return use(&f) + n; }',
         'compare': 'F q; int g(int n) { while (q != two) { q = two; n++; } return q == more ? n : k; }',
         'registers': 'F p, q; long g(int n) { p = q = two; n = p(n); return (long)more + n; }',
         'pushed': 'int ap(F f, int n) { return f(n); } int g(int n) { return ap(more, n) + ap(two, n); }'}
OVER = ('-O -Yo', PUTS + 'extern int k; int more(int n) { puts("overlay"); return n * k; } int two(int n) { return n - k; }\n')
def forms(n, where, more=''):
    g = 'long g(int);' if n == 'registers' else 'int g(int);'
    return {'MAIN': ('-O -Y', PUTS + 'int k = 2; ' + g + ' int main(void) { puts("root"); return (int)g(k); }\n'), 'USER': (f'-O {more}{where}', FAR + FORMS[n] + '\n'), 'OVER': OVER}
# (the test counts the offset half of each such address as of another kind, and the members of an array as variables: the same with no overlays)
SEEN = {'memory': {'addresses': 4, 'variables': 3}, 'compare': {'addresses': 3, 'variables': 1}}
for m in 'lm':
    for n in FORMS:
        P('overlaid', 'acts', forms(n, '-Y'), model=m, libs=('OVERLAY.LIB',), equal=True, name=f'form_{n}_{m}', known=SEEN.get(n, {'addresses': 2}))
        P('overlaid', 'acts', forms(n, '-Yo'), model=m, libs=('OVERLAY.LIB',), equal=True, name=f'form_{n}_over_{m}', known=SEEN.get(n, {'addresses': 2}))
    P('overlaid', 'acts', forms('pushed', '-Y', '-1 '), model=m, libs=('OVERLAY.LIB',), equal=True, name=f'form_pushed_186_{m}', known={'addresses': 2})

# what an overlaid file can have, each with its own trace in the image or in the linker's table
def one(over, main='', g='int g(int);', **more): return {'MAIN': ('-O -Y', PUTS + main + 'int k = 2; ' + g + ' int main(void) { puts("root"); return g(k); }\n'), **more, 'OVER': ('-O -Yo', PUTS + 'extern int k; ' + over + '\n')}
HOLDS = {'static': one('typedef int (*F)(int); F p; static int own(int n) { return n * k; } int g(int n) { puts("ov"); p = own; return p(n); }'),      # a static function whose address is taken has an entry too
         'table': one('typedef int (*F)(int); static int own(int n) { return n * k; } static int own2(int n) { return n - k; } F t[] = { own, own2 }; int g(int n) { puts("ov"); return t[n & 1](n); }'),
         'nocode': one('extern int dt[]; extern char *dn; int g(int n) { puts(dn); return n * k + dt[n]; }', DATA=('-O -Yo', 'int dt[] = { 1, 2, 3 }; char *dn = "a name";\n')),      # an overlaid file with only data: a stub with no entry
         'far': one('int far big[50]; int g(int n) { big[n] = k; puts("ov"); return big[n + 1]; }'),                 # the linker's table has the exact end of its far variables
         'switch': one('int g(int n) { switch (n) { case 0: puts("a"); return 1; case 1: return k; case 2: puts("b"); break; case 3: return k * n; case 4: puts("c"); return 7; case 5: k = n; break; } return n; }'),
         'buffer': one('int g(int n) { puts("ov"); return n * k; }', main='extern unsigned _ovrbuffer = 0x800; ')}          # the program sets the manager's variable itself
FLOAT = one('double d = 1.5; int g(int n) { d = d * n + k; puts("ov"); return d > 3.5; }')                       # the emulator's segments of code and data, and its stack
for m in 'lm':
    for n, f in HOLDS.items(): P('overlaid', 'acts', f, model=m, libs=('OVERLAY.LIB',), equal=True, name=f'holds_{n}_{m}', known={'addresses': 1, 'limits': 1, 'functions': 2})
    P('overlaid', 'acts', FLOAT, model=m, libs=('OVERLAY.LIB', *EMU), equal=True, name=f'holds_float_{m}')
    P('overlaid', 'acts', FLOAT, model=m, libs=(EMU[0], 'OVERLAY.LIB', EMU[1]), equal=True, name=f'holds_floatfirst_{m}')
    P('overlaid', 'acts', one('static int near nf(int n) { return n * k; } int g(int n) { puts("ov"); return nf(n) + nf(k); }'), model=m, libs=('OVERLAY.LIB',), equal=True, name=f'near_{m}', known={'functions': 1})
P('overlaid', 'acts', dict(forms('compare', '-Y'), USER=('-O -Y', FAR + 'F q; int z[40]; int g(int n) { if (q == more) { ' + ' '.join(f'z[{i}] = n * k + z[{i + 1}];' for i in range(20)) + ' } return n; }\n')), model='l', libs=('OVERLAY.LIB',), equal=True, name='comparefar',
  wrong='a function\'s far address compared with a jump between that needs a near one over it: the stage reads the offset half as data. It is so with no overlays too')
P('overlaid', 'acts', dict(forms('compare', '-Y'), USER=('-O -Y', FAR + 'F pick(int n) { if (n) return more; return two; } int g(int n) { return pick(n)(n); }\n')), model='l', libs=('OVERLAY.LIB',), equal=True, name='returned',
  wrong='a call through a pointer that a function returned: the compiler pushes a return address of its own and does a retf, and the stage takes that for the end of the function. It is so with no overlays too')

# ================================================================ other rules' programs in huge
# what each has that is another thing in huge, told apart by the rule alone (without it the stage stops, so every number here counts):
# DS stored or pushed beside an offset, and an array's sum with its index (flow, scaled); an offset below the file's segment (wide); no _BSS
# to say where DGROUP or the image ends (dataonly, slashi, after); what lies behind a string and can be of the pool too (tail, data, pads, cuts);
# C0H names no class ENDBSS, so the far common variables lie behind the stack, and the last one's end is in the header (common); the overlay
# manager's own functions load DGROUP, the image holds the stack, and the program sets a variable of the manager's (overlaid, interleaved); and a
# file with no function, whose segment nothing loads into DS (common_near_defined). A variable of zeros that is only pointed to reads as an empty string (relocs: known)
IN_HUGE = """flow_acts scaled_still_used wide_acts dataonly_acts slashi_acts after_near relocs_acts tail_acts data_acts_both pads_near_float held_acts
otherlibs_acts common_acts_s common_acts_unused_l common_acts_far common_acts_library_l interleaved_acts_first_l overlaid_acts_holds_buffer_l
overlaid_acts_holds_float_l common_near_defined_l""".split()
for _n in IN_HUGE: PROGS['huge_acts_with_' + _n] = PROGS[_n]._replace(rule='huge', kind='acts', model='h', equal=True, alone=(), known={'variables': 1, 'limits': int(_n == 'common_near_defined_l'), 'strings': 2 * (_n == 'relocs_acts')})
# a function's own address, pushed as CS and an offset: the judge takes the offset alone, as in large (verify.py)
HUGE('own_function', {'MAIN': (GO, PUTS + 'int k = 2; int run(int (*)(int), int); int twice(int n) { return n * k; } int main(void) { puts("one"); return run(twice, 3); }\n'), 'MORE': (O, 'int run(int (*f)(int), int n) { return f(n) + 1; }\n')})

# ================================================================ huge with overlays (rule filerows)
# the linker's table of segments has a row for each file's data, in the order of the link
ROWS = lambda name, files, kind='acts', **more: P('filerows', kind, files, model='h', libs=('OVERLAY.LIB',), equal=True, name=name, **more)
NOTHING = 'typedef int nothing;\n'; SEEN_THREE = {'addresses': 4, 'limits': 3, 'functions': 3, 'variables': 3}          # (what a file with no code has in the map is no function; the rest as in large: SEEN)
ROWS('empty', dict(list(OVL.items())[:1] + [('NONE', ('-O -Y', NOTHING))] + list(OVL.items())[1:]), known=SEEN_THREE)                       # a file of the root with nothing
ROWS('emptyover', dict(list(OVL.items())[:1] + [('NONE', ('-O -Yo', NOTHING))] + list(OVL.items())[1:]), known=SEEN_THREE)                  # an overlaid one
ROWS('onlydata', HOLDS['nocode'], known=SEEN_THREE)                      # an overlaid file with data and no function
ROWS('onlydata_root', dict(HOLDS['nocode'], DATA=('-O -Y', HOLDS['nocode']['DATA'][1])), known=SEEN_THREE)
ROWS('mute', MUTE)                                                       # an overlaid file with data and no string between two of the root
ROWS('quiet', {n: (o, re.sub(r'puts\("[^"]*"\);', '', c)) for n, (o, c) in TURN.items()})       # none has a string
ROWS('memory', forms('memory', '-Y'), known=SEEN_THREE)                  # two files whose data begin in the same sixteen bytes
# two files with only data beside each other, the root's and an overlaid one, between two with functions (which of them was linked first is not in the EXE:
# test_rules.Overlays.test_two_with_no_code); and a file of the assembler, with no data segment
DATA2 = {'MAIN': ('-O -Y', PUTS + 'extern int da, db[]; int k = 2; int g(int); int main(void) { puts("root"); return g(k) + da + db[k]; }\n'), 'DA': ('-O -Y', 'int da = 7;\n'), 'DB': ('-O -Yo', 'int db[] = { 1, 2, 3 };\n'),
         'OVER': ('-O -Yo', PUTS + 'extern int k, db[]; int own = 4; int g(int n) { puts("overlay"); return n * k + db[n] + own; }\n')}
ROWS('twodata', DATA2, known=SEEN_THREE)
ROWS('asm', {'MAIN': OVL['MAIN'], 'AID': ('asm', 'AID_TEXT segment byte public \'CODE\'\nassume cs:AID_TEXT\npublic _aid\n_aid proc far\npush bp\nmov bp,sp\nmov ax,[bp+6]\nadd ax,ax\npop bp\nret\n_aid endp\nAID_TEXT ends\nend\n'), 'MORE': (OVL['MORE'][0], OVL['MORE'][1].replace('int other(int n) {', 'int aid(int); int other(int n) { n = aid(n);')), 'LAST': OVL['LAST']}, known=SEEN_THREE)
ROWS('first', {'DATA': HOLDS['nocode']['DATA'], **{n: x for n, x in HOLDS['nocode'].items() if n != 'DATA'}}, known=SEEN_THREE)      # the first file of the link has only data
# neither uses its variable, and both lie in the same sixteen bytes: the overlay's code names its row
def swapped(a, b): return {'MAIN': ('-O -Y', PUTS + 'extern int x, y; int f(int); int g(int); int main(void) { puts("sixteen bytes on"); return f(x) + g(y); }\n'), **{n: {'F': ('-O -Y', f'int {a}; int f(int n) {{ return n + 1; }}\n'), 'G': ('-O -Yo', f'int {b}; int g(int n) {{ return n + 2; }}\n')}[n] for n in ('FG' if a[0] == 'x' else 'GF')}}
ROWS('either', swapped('x = 1', 'y = 2')); ROWS('other', swapped('y = 2', 'x = 1'))
# must leave alone: with no overlays there is no table
P('filerows', 'near', {n: ('-O -Y', c) for n, (_, c) in OVL.items()}, model='h', equal=True, name='none')
P('filerows', 'near', TURN, model='l', libs=('OVERLAY.LIB',), equal=True, name='large')

# ================================================================ near functions under -Y (rule marked)
# codegen/frame.c, overlay_marker: `inc bp` in front of the frame of a near function, `dec bp` behind it
NEARS = 'static int near one(int n) { return n * k; } static int near pascal pas(int a, int b) { return a - b * k; } '
MARK = {'over': one(NEARS + 'int g(int n) { puts("ov"); return one(n) + pas(n, k); }'),
        'first': one('int near deep(int n) { int t[4]; t[n & 3] = n; if (n > 3) return deep(n - 1) + t[1]; return t[n & 3]; } int g(int n) { puts("ov"); return deep(n); }'),               # the file's first function
        'switch': one('static int near nf(int n) { switch (n) { case 0: puts("a"); return 1; case 1: return k; case 2: puts("b"); break; case 3: return k * n; case 4: puts("c"); return 7; case 5: k = n; break; } return n; } int g(int n) { return nf(n) + 1; }'),
        'registers': one('static char *near find(char *p, int c) { while (*p && *p != c) p++; return p; } static long near sum(int *p, int n) { long t = 0; while (n--) t += *p++; return t; } int t[4] = { 1, 2 }; int g(int n) { return *find("some text", n) + (int)sum(t, k); }'),
        'noend': one('static void near spin(int *p) { int i = k; for (;;) { *p += i++; puts("round"); } } int g(int n) { if (n) spin(&n); return n; }'),              # its exit is there, and nothing comes to it
        'root': {'MAIN': ('-O -Y', PUTS + 'int k = 2; int g(int); int h(int); int main(void) { puts("root"); return g(k) + h(k); }\n'), 'USER': ('-O -Y', 'extern int k; ' + NEARS + 'int h(int n) { return one(n) + pas(n, 1); }\n'), 'OVER': ('-O -Yo', PUTS + 'extern int k; int g(int n) { puts("ov"); return n * k; }\n')}}
MARK['check'] = dict(MARK['over'], OVER=('-O -Yo -N', 'extern int k; static int near nf(int n) { int t[4]; t[n & 3] = k; return t[n & 3] + n; } int g(int n) { return nf(n) - k; }\n'))
for m in 'lmh':
    for n, f in MARK.items(): P('marked', 'acts', f, model=m, libs=('OVERLAY.LIB',), equal=True, name=f'{n}_{m}')
    P('marked', 'near', {n: (o.replace('-Yo', '-Y'), c) for n, (o, c) in MARK['over'].items()}, model=m, equal=True, name=f'nooverlay_{m}')         # -Y and no overlay
    P('marked', 'near', {n: (o.replace(' -Yo', '').replace(' -Y', ''), c) for n, (o, c) in MARK['over'].items()}, model=m, equal=True, name=f'without_{m}')
P('marked', 'acts', one('static double near nf(double n) { return n * k + 2.5; } int g(int n) { puts("ov"); return nf(n) > 3.5; }'), model='l', libs=('OVERLAY.LIB', *EMU), equal=True, name='float')
P('marked', 'acts', {n: ('-1 ' + o + ' -Z', c) for n, (o, c) in MARK['registers'].items()}, model='l', libs=('OVERLAY.LIB',), equal=True, name='186')

# the byte alone is no mark: an assembler file that ends in 45h, and behind it a file compiled without -Y, whose first function is near
P('marked', 'near', {'MAIN': (O, PUTS + 'int k = 2; int g(int); int aid(int); int main(void) { puts("byte"); return g(k) + aid(k); }\n'),
                     'AID': ('asm', 'AID_TEXT segment byte public \'CODE\'\nassume cs:AID_TEXT\npublic _aid\n_aid proc far\npush bp\nmov bp,sp\nmov ax,[bp+6]\npop bp\nret\n_aid endp\ndb 45h\nAID_TEXT ends\nend\n'),
                     'MORE': (O, 'extern int k; int near one(int n) { return n * k; } int g(int n) { return one(n) + 1; }\n')}, model='l', equal=True, name='byte')

# ================================================================ the parameters of a near function in a model with far code (rule nearargs)
# the number stands beside the pointer: a word further on it would be the pointer's offset
BESIDE = PUTS + 'int k = 2; int t[60] = { 1, 2 }; static int WHICH f(int n, int *p) { return n + *p; } int main(void) { puts("beside"); return f(200, t) + f(210, t + k); }\n'
for m in 'lm':
    P('nearargs', 'acts', {'MAIN': (O, BESIDE.replace('WHICH', 'near'))}, model=m, equal=True, name='near_' + m)
    P('nearargs', 'near', {'MAIN': (O, BESIDE.replace('WHICH', 'far'))}, model=m, equal=True, name='far_' + m)
P('nearargs', 'acts', {'MAIN': ('-O -Y', BESIDE.replace('WHICH', 'near pascal').replace('int n, int *p', 'int *p, int n').replace('f(200, t)', 'f(t, 200)').replace('f(210, t + k)', 'f(t + k, 210)'))}, model='l', equal=True, name='pascal')
P('nearargs', 'near', {'MAIN': (O, BESIDE.replace('WHICH', 'near'))}, model='h', equal=True, name='near_h')         # in huge a small number is no address by itself

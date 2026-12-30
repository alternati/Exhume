"""The step `source` of tools/exe2c.py: a directory of the program's sources that is the user's, to read, change and build
(tools/srcbuild.py). It needs nothing of the analysis: what the link takes is in it, each piece as the source it has.

    README.txt      what is there, how to build it, which piece has which form
    build.sh        builds the program: calls srcbuild.py, and says where the tools are
    parts.toml      the pieces in the linker's order, with their sources and switches: the user's to change
    M1234.C         a file that is right as a whole in C
    M1234.ASM       a file, or code between files, in assembler. If some of its functions are right in C there is a M1234.C
                    beside it with these, and room for them in the assembler; the variables of such a file are in the assembler
    other/F1234.C   the C of a function that the assembler has, since what it compiles to is not what the EXE has there, or since the directory did not build with the C of its file
    original/       what the comparison with the original needs, and the objects that have no source

The C of a file with functions from both is written again here (reduced()): the file's own has definitions of the variables that the
assembler defines too. The compiler says whether that went well (strange()). A piece that can not be written so, or that does not build (culprits()), goes in as
assembler alone, and at the last as its object: the step `source` of exe2c.py goes through that, and one piece does not cost the others. Which string of the assembler's is which of the C's is read from the EXE, where the two meet."""
import base64, hashlib, json, os, re, shutil, struct
import ctext, exediff, fixups as omffix, objasm, objwrite, ovlflat, relink, wholefile

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
sha = lambda b: hashlib.sha1(b).hexdigest()
MARK = '/* ' + wholefile.STANDS + ' */'
OURS = 'README.txt', 'build.sh', 'parts.toml'


# ---------------------------------------------------------------- C
cname = lambda n: n[1:] if n[:1] == '_' else n                    # (a pascal function's symbol has no underscore)
same = lambda a, b: a.lower() == b.lower()                       # (and is in capitals)


def reduced(P, m, text, take, where):
    """the C of the functions `take` alone, of the text of the file m: what the assembler has is declared, and in a model where the call of
    a function of the file is another than that of any, an empty one stands for each that is not taken. where: {function: the file of its C, or ''}"""
    k = re.search(r'^/\* FUNCTION ', text, re.M).start(); I = ctext.items(re.sub(r'(?m)^/\* (FILE|DATA|WHY) [^\n]*\n', '', text[:k])); out = []
    seen = {x.name for i in I if i.kind == 'declaration' and 'extern' in i.storage for x in i.names if x.kind != 'function'}
    told = lambda i: ctext.external(i, seen, P.huge) if i.kind == 'declaration' else i.without('static') if i.kind == 'function' else i.text
    out += [told(i) for i in I]
    for b in re.findall(r'(?ms)^/\* FUNCTION .*?(?=^/\* FUNCTION |\Z)', text[k:]):
        name = re.match(r'/\* FUNCTION (\S+)', b)[1]; I = [i for i in ctext.items(b.split('\n', 1)[1]) if i.kind != 'out']
        if name in take: out += [told(i) for i in I]; continue
        out.append(f"/* {cname(name)}: in {m.name}.ASM" + (f"; its C, which is not the same, in {where[name]}" if where.get(name) else '') + ' */\n')
        if P.far_code: out += [' '.join(i.without('static')[:i.body - len(i.text)].split()) + f' {{ }}      {MARK}\n' for i in I if i.kind == 'function' and same(i.name, cname(name))][:1]
        out.append('\n')
    return re.sub(r'\n{3,}', '\n\n', ''.join(out)).strip() + '\n'


def strange(b, c, take):
    """what the object b of the C c has and should not, or has not and should, in words: a function or a variable that the assembler defines too makes a program of neither. It asks the
    compiler, and so it sees what a wrong reading of the C lets through. take: the functions that the C is for"""
    o = omffix.fixups(b); stand = [x.name for l in c.split('\n') if MARK in l for x in ctext.items(l[:l.index(MARK)]) if x.kind == 'function']; have = {cname(n).lower(): cname(n) for n in o['pubs']}; want = {cname(n).lower(): cname(n) for n in [*take, *stand]}
    more, less = ([a[n] for n in a if n not in b] for a, b in ((have, want), (want, have))); room = sum(g[2] for g in o['segs'] if g and g[1] not in ('CODE', 'DATA'))
    return ' and '.join(filter(None, [more and f'its C defines {", ".join(more[:4])}, which the assembler has', less and f'its C does not give {", ".join(less[:4])}', not more and room and f'its C has {room} bytes of variables without a name']))


class Unmet(Exception):
    """why something can not be written. pieces: {piece: why}, where it is about whole pieces"""
    def __init__(s, why='', pieces={}): super().__init__(why); s.pieces = dict(pieces)


class Open:
    """what objasm.Source writes for this directory: a line for each room, which srcbuild.py finds again"""
    def __init__(s, stem, rooms): s.stem = stem; s.rooms = rooms; s.head = [f'; The functions that are in {stem}.C have a line here that keeps their place, `from {stem}.C`: the build gives it the size it needs.', '; Do not change those lines. The variables of the file are here, and not in the C.']
    def room(s, n, what): return f'        db      {objasm.hx(n)} dup (?)           ; from {s.stem}.C: {what}'


def mixed(P, m, u, text, comp, where):
    """(the C, the assembler) of a file with functions from both, for the user. u: its objasm.Source; comp: exe2c.Stage.compiler's"""
    take = [c[3] for c in u.C]; c = reduced(P, m, text, take, where); b = comp(m.name, m.sw, c)
    if not b: raise Unmet('the C of its functions does not compile alone')
    no = strange(b, c, take)
    if no: raise Unmet(no)
    kind = lambda o, w: next((k for k, g in enumerate(o['segs']) if g and (P.cfg.is_code_class(g[1]) if w == 'CODE' else g[1] == w)), None)
    data, bss = kind(u.o, 'DATA'), kind(u.o, 'BSS'); names = {}; calls = {}; met = {}; pool = b''; fns = {f.name: f for f in m.fns}; para = P.dpara.get(P.para(m.start), P.r.dgroup)
    for n in take:
        o = omffix.fixups(objwrite.alone(b, n)); mine = kind(o, 'CODE'); d = kind(o, 'DATA'); pool = bytes(o['data'][d]) if d else b''
        for f in o['fixups']:
            if f['seg'] != mine or f['loc'] not in (1, 3, 5): continue
            held = objasm.held(o, f); how, i = f['target']
            # (a function that the assembler has and that has no name there: one that was static in an overlaid file, of which the EXE's table of entries says nothing)
            if how == 2 and o['ext'][i] in fns and o['ext'][i] not in u.o['pubs'] and o['ext'][i] not in take: calls[o['ext'][i]] = fns[o['ext'][i]].start - m.start
            if how == 2 and (o['ext'][i] in u.o['pubs'] or not f['rel']) or how == 0 and i != d or how == 1: continue
            e = W(P.image, fns[n].start + f['off']); e = P.virtual(para, e) if P.huge else e
            if how == 0:
                if not m.data[0] <= e < m.data[1] or met.setdefault(held, e - m.data[0]) != e - m.data[0]: raise Unmet(f'a string of {n} is not where the file has its own')
                continue
            v = e - held & 0xFFFF
            for k, (lo, hi) in (data, m.data), (bss, m.bss):
                if k and lo <= v < hi and P.given.get(o['ext'][i], f'DS:{v:04X}') == f'DS:{v:04X}': names[o['ext'][i]] = k, v - lo
    S = sorted(met); rooms = {}
    if S and S[0]: S[0], met[0] = 0, met[S[0]] - S[0]
    for k, v in enumerate(S):
        n = (S[k + 1] if k + 1 < len(S) else len(pool)) - v; a = met[v]
        if P.ds[m.data[0] + a:m.data[0] + a + n] != pool[v:v + n] or a < 0: raise Unmet('its strings are others')
        rooms[a] = n, f'string or constant {k + 1}'
    L = sorted(rooms)
    if any(a + rooms[a][0] > e for a, e in zip(L, L[1:])): raise Unmet('its strings lie one over the other')
    was = u.publics, u.open; code, g = next(((k, g) for k, g in u.gens.items() if g.at == m.start), (None, None)); called = dict(g.names) if g else {}
    try:
        u.publics = {k: {a: list(x) for a, x in v.items()} for k, v in was[0].items()}; u.publics = type(was[0])(was[0].default_factory, {k: type(was[0][k])(list, v) for k, v in u.publics.items()})
        for n, (k, a) in names.items():
            have = u.publics[k].get(a) or ([u.wanted[k][a]] if a in u.wanted.get(k, {}) else [])
            if n not in have: u.publics[k][a] = have + [n]
        for n, a in calls.items() if g else (): u.publics[code][a].insert(0, n); g.names[a + g.lo] = n
        u.open = Open(m.name, {data: rooms} if rooms else {}); return c, u.text(), [sha(pool[v:v + rooms[met[v]][0]]) for v in S]
    finally:
        u.publics, u.open = was
        if g: g.names = called


def own(s, P, out):
    """asm/own: the sources of the files with functions from both, as the user gets them. Called by the step `assembler`, where the sources are at hand"""
    d = os.path.join(out, 'own'); os.makedirs(d, exist_ok=True); mods = {m.name: m for m in P.mods}; comp = s.compiler(); bad = {}
    for n, u in P.source.units.items():
        if not u.C: continue
        left = {f.name: f'other/F{f.start:04X}.C' for f in mods[n].fns if f.name not in {c[3] for c in u.C} and os.path.exists(os.path.join(s.out, 'src', f'F{f.start:04X}.C'))}
        try: c, a, strings = mixed(P, mods[n], u, open(os.path.join(s.out, 'files', n + '.C'), encoding='latin1').read(), comp, left)
        except Exception as x: bad[n] = str(x) if isinstance(x, (Unmet, ctext.Unread)) else f'{type(x).__name__}: {x}'; continue
        json.dump(strings, open(os.path.join(d, n + '.json'), 'w')); open(os.path.join(d, n + '.C'), 'w', encoding='latin1').write(c); open(os.path.join(d, n + '.ASM'), 'w', encoding='latin1', newline='').write(a.replace('\n', '\r\n'))
    json.dump(bad, open(os.path.join(d, 'not.json'), 'w'), indent=1); return bad


# ---------------------------------------------------------------- the directory
def written(d):
    """what is in the directory d: 'none', 'ours' (as the step wrote it, and nothing more), or the names of what is the user's"""
    if not os.path.isdir(d) or not os.listdir(d): return 'none'
    p = os.path.join(d, 'original', 'facts.json')
    try: was = json.load(open(p))['files']
    except (OSError, ValueError, KeyError): return sorted(os.listdir(d))[:4]
    out = [os.path.relpath(os.path.join(w, f), d) for w, dirs, fs in os.walk(d) for f in fs if os.path.relpath(w, d).split(os.sep)[0] != 'build']
    mine = sorted(f for f in out if f != os.path.join('original', 'facts.json') and (f not in was or sha(open(os.path.join(d, f), 'rb').read()) != was[f])) + sorted(f'{f} (gone)' for f in was if f not in out)
    return mine or 'ours'


def aliases(P, m, b, was, named):
    """{name: how the build finds the place} of the names that the link gives places of a file from its C: by the variable, or by the text"""
    o = omffix.fixups(b); q = omffix.fixups(was)['pubs']; x = omffix.fixups(named); out = {}
    for n, (k, a) in o['pubs'].items():
        if n in q: continue
        L = sorted((z, v) for v, (g, z) in x['pubs'].items() if g == k and z <= a); d = bytes(o['data'][k]) if o['segs'][k][1] == 'DATA' else b''; at = None
        # (behind the last variable are the strings: one is found by its text)
        if d and a in {objasm.held(o, f) for f in o['fixups'] if f['target'] == (0, k)} and (not L or L[-1][0] != a):
            e = d.find(b'\0', a) + 1 or len(d); t = d[a:e]
            if len(t) > 1: at = dict(text=t.hex(), nth=len([1 for z in re.finditer(re.escape(t), d[:a])]), **{'in': 0})
        if at is None and L: at = {'name': L[-1][1], 'in': a - L[-1][0], 'static': L[-1][1] not in q}
        if at is None: raise Unmet(f'nothing says what {n} is, which another piece uses')
        out[n] = at
    return out


README = '''The sources of {exe}, recovered from the program by Exhume.
They are yours: change them. No later run of Exhume writes over them.

Build:

    sh build.sh

The program is then build/{exe}. The last line says whether it is the original, byte for byte, or a changed one,
and which files made it so. An error comes with its file and line, and then there is no program.
Run it without a screen of its own (a program that only writes text):

    {emu2} build/{exe}

or copy it to where the game or the program has its other files, and start it in DOSBox.

What is what
{table}

  C          the whole file is the C. Change what you want.
  C and asm  the .C has the functions named below; the .ASM has the others, and all the variables of the file.
  asm        there is no C that gives the same program, or what is said beside it. The .ASM can be changed as well.
  object     its source did not build here: it is in other/, to read, and the build takes the object in original/.
{short}
A function that is only in the assembler has often C all the same, in other/: it was found by the same search, and
the compiler makes something a little different of it. It is good to read. To use it, look for its line in parts.toml, or
write a function of that name into the .C yourself: what the C has is taken, and not the assembler's.

A new file: write NEW.C, and add to parts.toml, where it is to be linked,

    [[part]]
    name = "NEW"
    c = "NEW.C"
    switches = "{model}"

What to know
- Names are made up: sub_1234 is the function at 1234h, g_1234 the variable there. Change a name in all the files.
- A variable that another file uses is declared there with `extern`. Change its type or its size in every file.
- If you make an array longer, look for its old length as a number in the code that uses it.
- Code and data can grow: everything is linked again. What can go wrong is an address that is in the sources as a number,
  since a number does not move. {doubt}
- original/ is what the build compares with. Do not change it.
'''


def letters(t):
    """the labels of a `switch` over characters, as characters. It is one when all its labels can be, and half of them or more are letters. Codes of keys look
    like capitals (H, K, M, P are the arrows): a switch with no other letters than those stays as it is"""
    L = t.split('\n'); label = re.compile(r'( *)case (\d+):'); names = {0: '\\0', 7: '\\a', 8: '\\b', 9: '\\t', 10: '\\n', 13: '\\r', 39: "\\'", 92: '\\\\'}
    for k, l in enumerate(L):
        m = re.match(r'( *)(?:\} else )?switch \(.*\{$', l)
        if not m: continue
        end = next((j for j in range(k + 1, len(L)) if L[j].startswith(m[1] + '}')), len(L)); at = {j: int(x[2]) for j in range(k + 1, end) for x in [label.match(L[j])] if x and x[1] == m[1]}; v = set(at.values())
        if any(re.match(rf'{m[1]}case (?!\d+:)', L[j]) for j in range(k + 1, end)) or not all(x in names or 32 <= x < 127 for x in v): continue
        alpha = {x for x in v if chr(x).isalpha()}
        if len(alpha) < 2 or 2 * len(alpha) < len(v) or all(59 <= x <= 83 for x in alpha): continue
        for j, x in at.items(): L[j] = label.sub(lambda q: f"{q[1]}case '{names.get(x) or chr(x)}':", L[j], count=1)
    return '\n'.join(L)


def streams(t, far):
    """the library's three files by their names, where the C has them as places in the array that they are in. far: far data"""
    n = 20 if far else 16; name = {0: 'stdin', n: 'stdout', 2 * n: 'stderr'}; to = lambda x: name.get(int(x[1]), x[0])
    t = re.sub(r'\(char \*\)&\(\*\(\(struct \w+ \*\)_streams\)\) \+ (\d+)(?=[,)])', to, t); t = re.sub(r'&_streams\[(\d+)\](?=[,)])', to, t) if re.search(r'^extern char _streams\[\];', t, re.M) else re.sub(r'&_streams\[([0-2])\](?=[,)])', lambda x: name[int(x[1]) * n], t)
    t = re.sub(r'(?<![&*.\w])_streams\[([01])\]\.fd\b', lambda x: f'fileno({name[int(x[1]) * n]})', t); return re.sub(r'\(\(struct \w+ \*\)_streams\)->c_([0-9a-fA-F]+)\b', lambda x: f'fileno({name[int(x[1], 16) - 4]})' if int(x[1], 16) - 4 in name else x[0], t)


def included(t, far):
    """streams() for a C that has the array as bytes, and not <stdio.h>"""
    if not re.search(r'^extern char _streams\[\];\n', t, re.M): return t
    t = re.sub(r'^extern char _streams\[\];\n', '', streams(t, far), flags=re.M); return t if '<stdio.h>' in t else '#include <stdio.h>\n' + t


def readable(t, far, comp):
    """the C with what is easier to read and is the same to the compiler: each change is kept only if the object is the same with it. comp(text): the object, or None"""
    content = lambda x: (lambda b: relink.content(b) if b else None)(comp(x)); was = None
    for f in letters, lambda x: streams(x, far), lambda x: included(x, far):
        n = f(t)
        if n == t: continue
        was = was or content(t)
        if was and content(n) == was: t = n
    return t


def dated(P, b):
    """the EXE b with the original's day, if it is one with overlays: the linker writes the day of the link into it"""
    if not P.flat or not ovlflat.rows_at(b): return b
    a, w = ovlflat.stamp(b)[0] + 12, P.cfg.whole; k = ovlflat.stamp(w)[0] + 12; return b[:a] + w[k:k + 4] + b[a + 4:]


def short_of(c):
    """what the link does not have of the original, in words, from relink's comparison; '' where they are equal"""
    if c['equal']: return ''
    n = sum(c['differ'].values()); out = [f'{n} byte{"s" if n != 1 else ""} of its image differ{"s" if n == 1 else ""}'] if n else []
    if c['linked'] != c['image'] and c['linked']: out.append(f"its image has {c['linked']} bytes and not {c['image']}")
    if c['header']: out.append('its header is another')
    if c['relocations'] not in ('the same', 'not compared'): out.append({'another order': 'its relocations have another order'}.get(c['relocations'], f"of its relocations, {c['relocations']}"))
    if c.get('whole') and not out: out.append(f"{c['whole'][2]} bytes of the whole file differ")
    if c['behind']: out.append(f"it has {c['behind']} bytes behind the program that are not linked again")
    return ', and '.join([', '.join(out[:-1]), out[-1]] if len(out) > 1 else out) or 'the file is another'


def linked(P, base):
    """the EXE of the link in base/link/all"""
    d = os.path.join(base, 'link', 'all', 'run'); return dated(P, open(next(os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith('.EXE')), 'rb').read())


def gives(P, new, want, equal):
    """did the build of the directory give the original, or, where the link does not (not `equal`), the link's EXE `want`"""
    d = os.path.join(new, 'build'); b = open(next(os.path.join(d, f) for f in sorted(os.listdir(d)) if f.upper().endswith('.EXE')), 'rb').read()
    return b == (P.cfg.whole if P.flat else P.cfg.exe) if equal else dated(P, b) == want


def culprits(new, base, rows, said):
    """{piece: why} of the pieces of the directory `new` for which its build did not give the link in `base`; said: the lines that the build wrote. The names of files in them say it when the
    compiler or the assembler stopped. When all the objects are there, they do: each is compared with the link's"""
    has = {r[0]: open(os.path.join(base, 'link', 'all', r[0] + '.OBJ'), 'rb').read() for r in rows if r[0] != 'NAMES'}; d = os.path.join(new, 'build', 'link'); out = {}
    if not os.path.exists(os.path.join(d, 'LINK.RSP')):
        for l in said:
            m = re.search(r'\b([^\s/:.]{1,8})\.(?:C|ASM)\b', l)
            if m and m[1] in has: out.setdefault(m[1], l.strip())
        return out
    now = {n: open(os.path.join(d, n + '.OBJ'), 'rb').read() for n in has}; O = {n: (omffix.fixups(has[n]), omffix.fixups(now[n])) for n in has}; near = json.load(open(os.path.join(new, 'original', 'facts.json')))['near']; give = {}
    for n, (_, o) in O.items():
        for x in o['pubs']: give.setdefault(x, []).append(n)
    want = {o['ext'][f['target'][1]] for _, o in O.values() for f in o['fixups'] if f['target'][0] == 2}; short = lambda L: ', '.join(cname(x) for x in sorted(L)[:4])
    for n, (a, b) in O.items():
        gone = {x for x in a['pubs'] if x not in b['pubs'] and x in want and x not in give}; twice = {x for x in b['pubs'] if x not in a['pubs'] and len(give[x]) > 1}
        if gone or twice: out[n] = f'built here, it does not give {short(gone)}, which another piece uses' if gone else f'built here, it defines {short(twice)}, which another piece has'
    if out: return out
    for n in has:
        try: x, y = ({**objasm.effect(b, set(near.get(n, ()))), 'publics': {}, 'groups': []} for b in (has[n], now[n])); no = objasm.unlike(x, y)
        except objasm.Unwritten as z: no = str(z)
        if no: out[n] = f'built here, its object is not the one that was linked: {no}'
    return out


def alone(t, name):
    """the C of a function that is to stand beside an assembler: the empty functions in it, which only say how another is called, are marked as such"""
    out = []; L = ctext.items(t); k = 0
    while k < len(L):
        i = L[k]; k += 1; empty = i.kind == 'function' and not same(i.name, cname(name)) and re.fullmatch(r'\{\s*(?:/\*.*?\*/\s*)?(?:return[^;{}]*;\s*)?\}', i.text[i.body:], re.S)
        if not empty: out.append(i.text); continue
        out.append(' '.join(i.head().split()) + f' {{ }}      {MARK}\n')
        if k < len(L) and L[k].kind == 'line': out.append(L[k].text.partition('\n')[2]); k += 1
    return ''.join(out)


def write(s, c, rows, P, files, d, yo, base=None, apart={}, objects={}):
    """the directory d. c, rows: relink.link's, of the link in link/all; yo: exe2c's overlaid(). base: where `asm` and `link` are, if it is not the output's own; apart: {piece: why} of those that
    are in assembler alone, though some of the C or all of it is right; objects: the same of those that are given as their object, with the source in other/ to read"""
    base = base or s.out; all_ = os.path.join(base, 'link', 'all'); mods = {m.name: m for m in P.mods}; comp = s.compiler(); fact = dict(files={}, aliases={}, publics={}, near={}, strings={}, numbers=[], ask=[]); parts = []; table = []
    A = json.load(open(os.path.join(base, 'asm', 'assembler.json'))) if os.path.exists(os.path.join(base, 'asm', 'assembler.json')) else {}; far = P.model in 'clh'; read = lambda *p: open(os.path.join(base if p[0] == 'asm' else s.out, *p), 'rb').read(); fns = {f['name']: f for f in s.load()}
    new = d + '.new'; shutil.rmtree(new, ignore_errors=True); os.makedirs(os.path.join(new, 'original')); names = s.renamed(); given = P.given
    def put(n, b): p = os.path.join(new, n); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'wb').write(b); fact['files'][n] = sha(b)
    notc = lambda m, took: [fns[f.name] for f in m.fns if f.name not in took]
    over = {q for _, q, _, _, _ in P.flat['overlays']} if P.flat else set(); overlaid = {m.name for m in P.mods if m.start >> 4 in over and not m.start & 15} | set(P.hollow)
    def other(m, took):
        """the C of the functions that the assembler has, each in a file of its own: [(file, function, why)]"""
        out = []
        for f in notc(m, took):
            p = os.path.join(s.out, 'src', f['stem'] + '.C')
            if not os.path.exists(p): continue
            t = open(p, encoding='latin1').read(); t = re.sub(r'\A(/\* [^\n]*\*/\n)+', '', t); t = re.sub(r"\n/\* the file's data between.*\Z", '\n', t, flags=re.S)
            for a, b in names.items(): t = re.sub(rf'\b{re.escape(a[1:])}\b', b[1:], t)
            if P.far_code: t = alone(t, f['name'])
            why = 'right, but not in the file as it was built' if m.name in apart and f.get('match') else 'matches alone, and not in its file' if f.get('match') else 'exact for the decompiler, and not for the EXE' if f['verdict'] == 'EXACT' else (f"{f['score']} of its {f['end'] - f['start']} bytes come out different" if f['score'] else 'not the same')
            n = f"other/{f['stem']}.C"; put(n, f"/* {f['name'].lstrip('_')}, of {m.name}: {why}. The program has the assembler's, in {m.name}.ASM */\n{t}".encode('latin1')); out.append((n, f['name'].lstrip('_'), why))
        return out
    def piece(st, kind, code, data):
        """writes one piece of the link, and its lines in parts.toml and the table"""
        b = open(os.path.join(all_, st + '.OBJ'), 'rb').read(); m = mods.get(st); p = dict(name=st); note = ''
        if st == 'NAMES': return
        if st in overlaid: p['overlay'] = True
        if st in objects:
            put(f'original/{st}.OBJ', b); p['object'] = f'original/{st}.OBJ'; note = 'its source did not build here'
            if os.path.exists(os.path.join(base, 'asm', st + '.ASM')): put(f'other/{st}.ASM', read('asm', st + '.ASM'))
            if m: other(m, set())
            table.append((st, 'object', f'{code + data} bytes. Its source, in other/ to read, did not build: {objects[st]}'))
        elif kind == 'C':
            t = read('files', st + '.C').decode('latin1'); n = len(m.fns); t = re.sub(r'(?m)^/\* (FILE|DATA|WHY) [^\n]*\n', '', t); sw = {**m.sw, 'Yo': st in yo}
            t = re.sub(r'(?m)^/\* FUNCTION _?(\S+) (\d+) [^\n]*\*/$', r'/* \1, \2 bytes */', t); t = readable(t, far, lambda x: comp(st, sw, x)); put(st + '.C', t.lstrip('\n').encode('latin1')); p.update(c=st + '.C', switches=' '.join(s.opts(sw)))
            was = yo.get(st) or read('files', st + '.OBJ'); al = aliases(P, m, b, was, comp(st, sw, re.sub(r'(?m)^static ', '', t)))
            if al: fact['aliases'][st] = al
            if st in overlaid: have, got = (list(omffix.fixups(x)['pubs']) for x in (was, b)); fact['publics'][st] = [n for n in got if n not in al], [n for n in have if n not in got]
            table.append((st, 'C', f'{n} functions, {code} bytes'))
        elif kind == 'assembled':
            C = [x[3] for x in A[st]['C']]; own_ = C and os.path.exists(os.path.join(base, 'asm', 'own', st + '.ASM')); a = read('asm', *(('own',) if own_ else ()), st + '.ASM')
            if C and not own_: no = os.path.join(base, 'asm', 'own', 'not.json'); raise Unmet((json.load(open(no)).get(st) if os.path.exists(no) else None) or 'the step `assembler` left no source for it')
            put(st + '.ASM', a); p['asm'] = st + '.ASM'; put(f'original/{st}.OBJ', b); fact['near'][st] = sorted(objasm.in_dgroup(P, omffix.fixups(b)) & set(omffix.fixups(b)['ext'][1:]))
            if m: p['near'] = other(m, set(C)); p['switches'] = ' '.join(s.opts({**m.sw, 'Yo': st in overlaid}))
            if own_:
                put(st + '.C', readable(read('asm', 'own', st + '.C').decode('latin1'), far, lambda x: comp(st, {**m.sw, 'Yo': st in overlaid}, x)).encode('latin1')); p['c'] = [st + '.C']; fact['strings'][st] = json.load(open(os.path.join(base, 'asm', 'own', st + '.json')))
                table.append((st, 'C and asm', f"in C: {' '.join(x.lstrip('_') for x in C)}"))
            else: table.append((st, 'asm', f'{len(m.fns)} functions, {code} bytes' + (f'. Not with its C, which is in other/ to read: {apart[st]}' if st in apart else '') if m else 'segments of its own' if st == 'SEGMENTS' else f'{code + data} bytes that belong to no C file'))
        else:
            put(f'original/{st}.OBJ', b); p['object'] = f'original/{st}.OBJ'; note = "a copy of the program's own bytes: there is no source" if code + data else 'no code and no data: the linker needs it for its order or its names'
            if m and st in apart: other(m, set())
            if code + data: table.append((st, 'copy', f'{code + data} bytes. There is no source: ' + (A.get(st, {}).get('why') or 'no assembler was given (EXHUME_TASM)')))
        p['note'] = note; parts.append(p)
    bad = {}
    for r in rows:
        try: piece(*r)
        except Exception as x: bad[r[0]] = str(x) if isinstance(x, (Unmet, ctext.Unread)) else f'{type(x).__name__}: {x}'
    if bad: raise Unmet('; '.join(f'{k}: {v}' for k, v in bad.items()), bad)
    q = os.path.join(all_, 'NAMES.OBJ')
    if os.path.exists(q): fact['numbers'], fact['ask'] = named(open(q, 'rb').read())
    whole = P.cfg.whole if P.flat else P.cfg.exe; path = P.cfg.whole_path; exe = (ovlflat.stamp(whole)[1].upper() if P.flat else re.sub(r'[^A-Z0-9_$~-]', '', os.path.basename(path).upper().rsplit('.', 1)[0])[:8] + '.EXE') or 'PROG.EXE'
    x = exediff.parse(P.cfg.exe) if not P.flat else None; link = linked(P, base)
    fact.update(name=os.path.basename(path), size=len(whole), sha1=sha(whole), equal=c['equal'], linked=sha(link), header=base64.b64encode(whole[:W(whole, 8) * 16]).decode(), short=short_of(c))
    if P.flat: a = ovlflat.stamp(whole)[0] + 12; fact['day'] = [a, whole[a:a + 4].hex()]
    base = [os.path.basename(p).upper() for p in __import__('linkparts').around(P, ['*'])]; k = base.index('*')
    put('parts.toml', partstoml(exe, __import__('linkparts').options(P), P.r.startup(), base[:k], base[k + 1:], relink.libraries(P), parts).encode())
    doubt = [f for f in fns.values() if f.get('doubtful')]; w = max((len(r[0]) for r in table), default=0)
    emu = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'emu2', 'emu2')
    put('README.txt', README.format(exe=exe, emu2=emu, model=' '.join(s.base_opts()), table='\n'.join(f'  {a:<{w}}  {k:<9}  {t}' for a, k, t in table), short='' if c['equal'] else f"\nThe link of these sources is not the original: {fact['short']}.\n",
        doubt=f'In {len(doubt)} functions a value could be\n  an address or a number, and nothing in the program says which: ' + ', '.join(f['name'].lstrip('_') for f in doubt[:12]) + (f' and others (doubtful.tsv, in {os.path.basename(s.out)}, has them all)' if len(doubt) > 12 else '') + '.' if doubt else 'None was found in the C.').encode())
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); tasm = os.environ.get('EXHUME_TASM') or next((os.path.dirname(p) for p in s.cfg.stage if os.path.basename(p).upper() == 'TASM.EXE'), '')
    put('build.sh', BUILD.format(exe=exe, exhume=quoted(here), tc=quoted(os.path.abspath(s.cfg.home)), tasm=quoted(os.path.abspath(tasm) if tasm else '')).encode())
    json.dump(fact, open(os.path.join(new, 'original', 'facts.json'), 'w'), indent=1, sort_keys=True); return new, table


quoted = lambda p: re.sub(r'(["$`\\])', r'\\\1', p)
BUILD = '''#!/bin/sh
# Builds {exe} from the sources in this directory: sh build.sh        (sh build.sh --help says what else it takes)
# Where Exhume, Turbo C++ 1.01 and TASM 2.0 are. If one has moved, change it here, or give it in the environment.
: "${{EXHUME:={exhume}}}"
: "${{EXHUME_TC:={tc}}}"
: "${{EXHUME_TASM:={tasm}}}"
export EXHUME EXHUME_TC EXHUME_TASM
here=$(cd "$(dirname "$0")" && pwd)
PY=$EXHUME/.venv/bin/python; [ -x "$PY" ] || PY=python3
if [ "$1" = --help ]; then exec "$PY" "$EXHUME/tools/srcbuild.py" --help; fi
# (whatever stops the build from here on, the program of the last one is not left to be taken for a new one)
rm -f "$here/build/{exe}"
if [ -f "$here/build/last" ]; then rm -f "$here/build/$(cat "$here/build/last")"; fi
if [ ! -f "$EXHUME/tools/srcbuild.py" ]; then echo "Exhume is not in $EXHUME: change it in build.sh, or set EXHUME"; echo "build: FAILED: there is no EXE"; exit 1; fi
if ! command -v "$PY" >/dev/null; then echo "there is no $PY to run the build with"; echo "build: FAILED: there is no EXE"; exit 1; fi
exec "$PY" "$EXHUME/tools/srcbuild.py" "$here" "$@"
'''


def named(b):
    """([(name, paragraph, offset)], [externals]) of relink.names_object's object"""
    out = []; ext = []; p = 0
    while p < len(b):
        n = W(b, p + 1); x = b[p + 3:p + 2 + n]
        if b[p] == 0x90: k = x[4]; out.append((x[5:5 + k].decode('latin1'), W(x, 2), W(x, 5 + k)))
        if b[p] == 0x8C:
            q = 0
            while q < len(x): ext.append(x[q + 1:q + 1 + x[q]].decode('latin1')); q += x[q] + 2
        p += 3 + n
    return out, ext


def partstoml(exe, options, startup, before, after, libraries, parts):
    j = json.dumps; L = [f'# What {exe} is linked from, in the linker\'s order. A new source gets a [[part]] of its own, where it is to be linked.', '', f'exe = {j(exe)}', f'options = {j(options)}          # the linker\'s', f'startup = {j(startup)}', f'libraries = {j(libraries)}', *([f'before = {j(before)}'] if before else []), *([f'after = {j(after)}'] if after else [])]
    for p in parts:
        L += ['', '[[part]]', f"name = {j(p['name'])}"]
        if 'c' in p: L.append(f"c = {j(p['c'])}")
        if 'asm' in p: L.append(f"asm = {j(p['asm'])}")
        if p.get('near'): L += ['# These functions are taken from the assembler. To take one from its C, put the file into `c`: c = ' + j([*p.get('c', []), p['near'][0][0]])] + [f'#   {f}: {n}, {w}' for f, n, w in p['near']]
        if 'switches' in p and ('c' in p or p.get('near')): L.append(f"switches = {j(p['switches'])}")
        if 'object' in p: L.append(f"object = {j(p['object'])}          # {p['note']}")
        if p.get('overlay'): L.append('overlay = true')
    return '\n'.join(L) + '\n'

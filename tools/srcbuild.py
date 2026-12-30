"""Builds a program from the directory of its sources that the step `source` of tools/exe2c.py writes, as they are now.

    python3 tools/srcbuild.py DIR [--warnings] [--again]        (DIR/build.sh calls it, with the paths of the tools)

    --warnings   what the compiler warns of in the C, which is much in recovered C
    --again      compile and assemble all of it, and not only what has changed

Each source goes through Borland's own TCC, TASM and TLINK (EXHUME_TC and EXHUME_TASM name their directories) in the DOS of
tools/dosrun.mjs. The EXE is DIR/build/NAME.EXE. When the sources say the same program as the original it is the original, byte for byte, and
that is said; else it is said that it is not, and which sources are others. An error of the compiler, the assembler or the linker
is printed with its file and line, there is no EXE, and the exit code is 1. The EXE of the build before is taken away first, whatever stops this one.

A piece with a .C and a .ASM is one object: merge() puts the functions that the C has into the places that the assembler keeps for them, or in the place
of the assembler's own function of that name, or behind the last. Nothing of the C has to be as long as it was: the assembler is given the lengths of now.

Of the original only this is used: which object says the same to the linker as one of its own (objasm.effect) has its relocations in the original's order; and an EXE with
the original's image and relocations gets its header."""
import base64, difflib, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile, tomllib, traceback
from concurrent.futures import ThreadPoolExecutor
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import ctext, fixups as omffix, objasm, objwrite, ovlflat, wholefile
from context_omf import make_record

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
sha = lambda b: hashlib.sha1(b).hexdigest()
ROOM = re.compile(r'^(\s*db\s+)(\S+)(\s+dup\s*\(\?\)\s*;\s*from [\w.]+: )(.*?)\s*$', re.I)
LIMIT = 8                                                       # sources to a session of DOS


class Bad(Exception):
    """what stops the build: lines for the user"""


# ---------------------------------------------------------------- the tools
def tool(names, d, what):
    """the file of that name in the directory d, or below it in LIB"""
    for q in (os.path.join(d, 'LIB'), d):
        if os.path.isdir(q):
            for f in os.listdir(q):
                if f.upper() == names.upper(): return os.path.join(q, f)
    raise Bad(f'{names} is not in {d or "(nothing)"}: {what}')


def dos(out, stage, files, lines, want, maybe=()):
    """one session: the outputs in out, the log"""
    cmd = ['node', os.path.join(here, 'dosrun.mjs'), out, '-t', '300']
    for p in stage: cmd += ['--stage', p]
    for f, n in files: cmd += ['-f', f'{f}={n}']
    for l in lines: cmd += ['-c', l]
    for n in want: cmd += ['-o', n]
    for n in maybe: cmd += ['-O', n]
    r = subprocess.run(cmd, capture_output=True, text=True); return r.returncode, r.stdout + r.stderr


def headers(tc, made):
    """the directory with the compiler's headers as C:\\ has them, SYS below it"""
    import includes
    root = tc if includes.installed(tc) else made
    if root == made and not os.path.isdir(os.path.join(made, 'INCLUDE')): includes.root(tc, made)
    return os.path.join(root, 'INCLUDE')


def said(log, name):
    """the errors and the warnings of one source in the compiler's or the assembler's own words, as FILE:LINE: what"""
    out = []
    for l in log.replace('\r', '').split('\n'):
        m = re.match(r'\s*(Error|Fatal|Warning)\s+(\S+?)\s+(\d+):\s*(.*)', l) or re.match(r'\s*\*+(Error|Fatal|Warning)\*+\s+(\S+?)\((\d+)\)\s*(.*)', l)
        if m: out.append((m[1] != 'Warning', f'{os.path.basename(m[2].replace(chr(92), "/"))}:{m[3]}: {m[1].lower()}: {m[4].strip()}'))
        elif re.search(r'\b(Error|Fatal)\b|Unable to|not enough memory|Out of memory', l, re.I) and not re.match(r'\s*(Error messages|\*\*\* \d+ errors|Warning messages)', l): out.append((True, f'{name}: {l.strip()}'))
    return out


def drop(d, name):
    """takes away the EXE of that name from the build of the directory d"""
    p = os.path.join(d, 'build', name)
    if os.path.isfile(p): os.unlink(p)


def forget(d):
    """takes away the EXE that the last build of the directory d made, whatever its name was: build/last has it. This comes before all that can fail, so that an old program is never
    taken for a new one"""
    p = os.path.join(d, 'build', 'last')
    if not os.path.isfile(p): return
    with open(p) as f: name = os.path.basename(f.read().strip())
    if name: drop(d, name)
    os.unlink(p)


class Build:
    def __init__(s, d, warnings=False, again=False):
        s.dir = os.path.abspath(d); s.out = os.path.join(s.dir, 'build'); s.obj = os.path.join(s.out, 'obj'); s.warnings = warnings
        forget(s.dir); p = os.path.join(s.dir, 'parts.toml')
        if not os.path.exists(p): raise Bad(f'{s.dir} has no parts.toml: it is not a directory of sources that the step `source` of exe2c.py wrote')
        try: s.conf = tomllib.load(open(p, 'rb'))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as x: raise Bad(f'parts.toml: {x}')
        s.exe = s.conf.get('exe', 'PROG.EXE')
        if not isinstance(s.exe, str) or not re.fullmatch(r"[A-Za-z0-9_$~!#%&'()@^{}-]{1,8}\.[Ee][Xx][Ee]", s.exe): raise Bad(f'parts.toml: exe: `{s.exe}` is no name for an EXE of DOS: eight letters or digits at most, and .EXE')
        drop(s.dir, s.exe); q = os.path.join(s.dir, 'original', 'facts.json')
        try: s.facts = json.load(open(q))
        except (OSError, ValueError) as x: raise Bad(f'original/facts.json can not be read ({x}): the build compares with it. Get `original` back as the step `source` wrote it')
        s.tc = os.environ.get('EXHUME_TC', ''); s.tasm = os.environ.get('EXHUME_TASM', ''); s.state = {}; q = os.path.join(s.obj, 'state.json')
        if again: shutil.rmtree(s.obj, ignore_errors=True)
        try: s.state = json.load(open(q))
        except (OSError, ValueError): pass                      # (without it everything is compiled again)
        s.warned = []; s.read = {}; os.makedirs(s.obj, exist_ok=True)

    def give(s, e):
        """writes the EXE e; its path"""
        p = os.path.join(s.out, s.exe)
        with open(os.path.join(s.out, 'last'), 'w') as f: f.write(s.exe + '\n')
        with open(p, 'wb') as f: f.write(e)
        return p

    # ------------------------------------------------------------ what there is to build
    def parts(s):
        L = s.conf.get('part', []); names = {}
        for p in L:
            bad = p.keys() - {'name', 'c', 'asm', 'switches', 'overlay', 'object', 'near'}; n = p.get('name', '')
            if bad: raise Bad(f'parts.toml: {n}: nothing is called {", ".join(sorted(bad))}')
            if not re.fullmatch(r"[A-Za-z0-9_$~!#%&'()@^{}-]{1,8}", n): raise Bad(f'parts.toml: `{n}` is no name for a file of DOS: eight letters or digits at most')
            if n.upper() in names: raise Bad(f'parts.toml: two parts are called {n}')
            names[n.upper()] = p; p['c'] = [p['c']] if isinstance(p.get('c'), str) else p.get('c') or []
            if len(p['c']) > 1 and not p.get('asm'): raise Bad(f'parts.toml: {n} has two C files and no assembler: give each a part of its own')
            if sum(map(bool, (p['c'], p.get('object')))) + bool(p.get('asm') and p.get('object')) != 1 and not p.get('asm'): raise Bad(f'parts.toml: {n} needs a `c`, an `asm` or an `object`')
            for f in [*p['c'], p.get('asm'), p.get('object')]:
                if f and not os.path.exists(os.path.join(s.dir, f)): raise Bad(f'parts.toml: {n}: there is no {f}')
        stems = {}
        for p in L:
            for f in p['c'] + ([p['asm']] if p.get('asm') else []):
                k = os.path.basename(f).upper()
                if stems.setdefault(k, f) != f or not re.fullmatch(r'[^.]{1,8}\.(C|ASM)', k): raise Bad(f'parts.toml: {f}: ' + ('two files of that name' if stems[k] != f else 'a source is called NAME.C or NAME.ASM, with eight letters at most'))
        if not L: raise Bad('parts.toml has no part')
        return L

    def source(s, f):
        if f not in s.read: s.read[f] = open(os.path.join(s.dir, f), 'rb').read()
        return s.read[f]

    def mine(s):
        """the headers of the directory: the sources can include them"""
        return sorted(f for f in os.listdir(s.dir) if f.upper().endswith(('.H', '.INC')))

    # ------------------------------------------------------------ the compiler and the assembler
    def make(s, jobs):
        """{key: the object} of jobs [(key, FILE, its bytes, the command line)]: those whose text, switches or headers are others than
        the last time are made; every error of them all is told at once"""
        inc = sha(b''.join(f.encode() + s.source(f) for f in s.mine())); todo = []; out = {}; errs = []
        for key, f, b, line in jobs:
            h = sha(b + line.encode() + inc.encode()); p = os.path.join(s.obj, key + '.OBJ')
            if s.state.get(key) == h and os.path.exists(p) and not s.warnings: out[key] = open(p, 'rb').read()
            else: todo.append((key, f, b, line, h, p)); s.state.pop(key, None)
        if any(not x[1].upper().endswith('.ASM') for x in todo): s.inc = headers(s.tc, os.path.join(s.out, 'headers'))         # (once, before the sessions begin)
        groups = [todo[k:k + LIMIT] for k in range(0, len(todo), LIMIT)]
        def run(g):
            t = tempfile.mkdtemp(prefix='exhume-src-'); files = []; lines = []; maybe = []; asm = g[0][1].upper().endswith('.ASM'); got = {}
            try:
                for n, (key, f, b, line, h, p) in enumerate(g):
                    d = os.path.join(t, str(n)); os.makedirs(d); n = os.path.basename(f).upper(); open(os.path.join(d, n), 'wb').write(b); files.append((os.path.join(d, n), n)); st = n.rsplit('.', 1)[0]; lines.append(f'{line} > {st}.LOG'); maybe += [st + '.OBJ', st + '.LOG']
                files += [(os.path.join(s.dir, x), x.upper()) for x in s.mine()]
                stage = [tool('TASM.EXE', s.tasm, 'EXHUME_TASM names the directory of TASM 2.0')] if asm else [tool('TCC.EXE', s.tc, 'EXHUME_TC names the directory of Turbo C++ 1.01'), s.inc]
                rc, text = dos(os.path.join(t, 'out'), stage, files, lines, (), maybe)
                for key, f, b, line, h, p in g:
                    st = os.path.join(t, 'out', os.path.basename(f).upper().rsplit('.', 1)[0]); log = open(st + '.LOG', encoding='latin1').read() if os.path.exists(st + '.LOG') else ''
                    got[key] = log, open(st + '.OBJ', 'rb').read() if os.path.exists(st + '.OBJ') else None, text
            finally: shutil.rmtree(t, ignore_errors=True)
            return got
        # (a source of each kind to a session: the compiler and the assembler are staged apart)
        groups = [x for g in groups for x in ([j for j in g if j[1].upper().endswith('.ASM')], [j for j in g if not j[1].upper().endswith('.ASM')]) if x]
        with ThreadPoolExecutor(max(1, min(int(os.environ.get('TCC101_WORKERS') or 4), len(groups) or 1))) as ex: done = {k: v for g in ex.map(run, groups) for k, v in g.items()}
        for key, f, b, line, h, p in todo:
            log, o, text = done[key]; L = said(log, f); bad = [x for e, x in L if e]; s.warned += [x for e, x in L if not e]; name = os.path.basename(f).upper()
            L = [f + x[len(name):] if x.upper().startswith(name + ':') else x for x in bad]
            if L or not o: errs += L or [f'{f}: no object, and no word of why: ' + ' '.join((log or text).split()[-20:])]; continue
            open(p, 'wb').write(o); s.state[key] = h; out[key] = o
        json.dump(s.state, open(os.path.join(s.obj, 'state.json'), 'w'), indent=0)
        if errs: raise Bad('\n'.join(errs))
        return out

    def c_job(s, key, f, switches, text=None):
        b = text if text is not None else s.source(f); n = os.path.basename(f).upper()
        w = '' if s.warnings else '-w- '
        return key, f, b, f'TCC -c {w}{switches} -IC:\\;C:\\INCLUDE {n}'

    # ------------------------------------------------------------ a file with functions from both
    def functions(s, f, objb, text):
        """{public function: (its bytes, its fixups [(place, loc, rel, frame, target, held)])} of an object of the C, but for the empty ones that stand for another, and the object's parts"""
        stand = stands(f, text); o = omffix.fixups(objb); code = [k for k, g in enumerate(o['segs']) if g and g[1] == 'CODE' and g[2]]; out = {}
        for n, (k, a) in sorted(o['pubs'].items(), key=lambda x: x[1]):
            if k not in code or n.lstrip('_').lower() in stand: continue
            b = objwrite.alone(objb, n); q = omffix.fixups(b); c = next(i for i, g in enumerate(q['segs']) if g and g[1] == 'CODE')
            out[n] = bytes(q['data'][c]), [(f['off'], f['loc'], f['rel'], f['frame'], f['target'], objasm.held(q, f)) for f in q['fixups'] if f['seg'] == c], q, c
        return out, o

    # ------------------------------------------------------------ all of it
    def run(s):
        """builds the EXE; (its bytes, what to say)"""
        F = s.facts; L = s.parts(); shutil.rmtree(os.path.join(s.out, 'link'), ignore_errors=True)
        sw = lambda p: p.get('switches', '-ml'); stem = lambda f: os.path.basename(f).upper().rsplit('.', 1)[0]
        named = lambda p: any(x.get('static') for x in F['aliases'].get(p['name'], {}).values())
        jobs = [s.c_job(stem(f) + '_C', f, sw(p)) for p in L for f in p['c']] + [s.c_job(stem(p['c'][0]) + '_N', p['c'][0], sw(p), without_static(s.source(p['c'][0]))) for p in L if p['c'] and not p.get('asm') and named(p)]
        # (the assembler alone does not wait for the C: errors of both are told at once)
        line = lambda p, t: (f'TASM {(m := re.search(rb"/[*] opts: (.*?) [*]/", t)) and m[1].decode() or "/ml"} {stem(p["asm"])}.ASM')
        jobs += [(p['name'] + '_A', p['asm'], s.source(p['asm']), line(p, s.source(p['asm']))) for p in L if p.get('asm') and not p['c']]; got = s.make(jobs); plans = {}; jobs = []
        for p in L:
            if p.get('asm') and p['c']: t, plans[p['name']] = joined(s, p, [got[stem(f) + '_C'] for f in p['c']]); jobs.append((p['name'] + '_A', p['asm'], t, line(p, t)))
        got.update(s.make(jobs)); objs = []
        for p in L:
            n = p['name']; over = bool(p.get('overlay'))
            if p.get('object'): b = s.source(p['object'])
            elif not p.get('asm'): b = got[stem(p['c'][0]) + '_C']
            else:
                b = merge(p, got[n + '_A'], plans.get(n) or dict(fns={}, chunks=[], rooms={}, asked=[], own=[], new=[]), over); ref = os.path.join(s.dir, 'original', n + '.OBJ')
                if os.path.exists(ref):
                    ref = open(ref, 'rb').read(); near = set(F['near'].get(n, ()))
                    try: same = objasm.effect(b, near) == objasm.effect(ref, near)
                    except objasm.Unwritten: same = False
                    if same: b = objasm.lay(b, ref)
            objs.append([p, b])
        ext = [{o['ext'][f['target'][1]] for f in o['fixups'] if f['target'][0] == 2} for _, b in objs for o in [omffix.fixups(b)]]
        for k, x in enumerate(objs):
            p, b = x; n = p['name']; needed = set().union(*(e for j, e in enumerate(ext) if j != k)); A = {a: v for a, v in F['aliases'].get(n, {}).items() if a in needed}
            if A and not p.get('object') and not p.get('asm'): b = s.aliased(p, b, got.get(stem(p['c'][0]) + '_N') or b, A)
            if p.get('overlay') and n in F['publics']: b = publics(b, *F['publics'][n], needed)
            x[1] = renamed(b, n) if not p.get('object') else b
        return s.link(objs)

    def aliased(s, p, b, named, A):
        """the object of a C file with other names for places in it, that another piece uses: each by the variable that it was found in"""
        o = omffix.fixups(named); f = p['c'][0]; by = {}; grouped = {k: n for n, g in enumerate(o['groups'][1:], 1) for k in g[1]}
        for a, v in A.items():
            if v.get('text') is not None:
                d = next(k for k, g in enumerate(o['segs']) if g and g[1] == 'DATA'); t = bytes.fromhex(v['text']); L = [m.start() for m in re.finditer(re.escape(t), bytes(o['data'][d]))]
                if len(L) <= v['nth']: raise Bad(f'{f}: another piece of the program uses the string or constant {t.split(bytes(1))[0]!r} of this file by its place, as {a}, and it is not here any more')
                by.setdefault(d, []).append((a, L[v['nth']] + v['in'])); continue
            if v['name'] not in o['pubs']: raise Bad(f'{f}: another piece of the program uses {v["name"].lstrip("_")} of this file, as {a}, and it is not here any more')
            k, z = o['pubs'][v['name']]; by.setdefault(k, []).append((a, z + v['in']))
        end = make_record(0x8A, b'\0'); have = omffix.fixups(b)['pubs']; nm = lambda n: bytes([len(n)]) + n.encode('latin1'); x = b''.join(make_record(0x90, bytes([grouped.get(k, 0), k]) + b''.join(nm(n) + struct.pack('<HB', a, 0) for n, a in L if n not in have)) for k, L in by.items() if any(n not in have for n, _ in L))
        return b[:-len(end)] + x + end if b.endswith(end) else b

    def link(s, objs):
        F = s.facts; c = s.conf; t = os.path.join(s.out, 'link'); shutil.rmtree(t, ignore_errors=True); os.makedirs(t); files = []; stems = []
        why = 'EXHUME_TC names the directory of Turbo C++ 1.01'; lib = lambda n: tool(n, s.tc, why)
        for n in [c['startup'], *c.get('before', [])]: files.append((lib(n), n)); stems.append((n.rsplit('.', 1)[0], False))
        for p, b in objs: q = os.path.join(t, p['name'] + '.OBJ'); open(q, 'wb').write(b); files.append((q, p['name'] + '.OBJ')); stems.append((p['name'], bool(p.get('overlay'))))
        names = numbers(s, objs)
        if names: import relink; q = os.path.join(t, 'NAMES.OBJ'); open(q, 'wb').write(relink.names_object(*names)); files.append((q, 'NAMES.OBJ')); stems.append(('NAMES', False))
        for n in c.get('after', []): files.append((lib(n), n)); stems.append((n.rsplit('.', 1)[0], False))
        files += [(lib(n), n) for n in c['libraries']]; name = s.exe.rsplit('.', 1)[0]
        on = [o for _, o in stems]; W_ = [('/o ' if on[k] and not (k and on[k - 1]) else '/o- ' if k and on[k - 1] and not on[k] else '') + x + (' /o-' if on[k] and k == len(on) - 1 else '') for k, (x, _) in enumerate(stems)]
        open(os.path.join(t, 'LINK.RSP'), 'w', newline='').write(f"{c['options']} " + '\r\n'.join(' '.join(W_[k:k + 8]) + (' +' if k + 8 < len(W_) else '') for k in range(0, len(W_), 8)) + f"\r\n{name}.EXE\r\n{name}.MAP\r\n{' '.join(c['libraries'])}\r\n")
        rc, text = dos(t, [tool('TLINK.EXE', s.tc, why)], files + [(os.path.join(t, 'LINK.RSP'), 'LINK.RSP')], ['TLINK @LINK.RSP'], (), [name + '.EXE', name + '.MAP'])
        log = open(os.path.join(t, 'RUN.LOG'), encoding='latin1').read() if os.path.exists(os.path.join(t, 'RUN.LOG')) else ''; errs = [l.strip() for l in log.splitlines() if re.search(r'Error|Fatal|Undefined|Warning|exceeds|overflow', l, re.I)]; q = os.path.join(t, name + '.EXE')
        if errs or not os.path.exists(q):
            of = {p['name'].upper(): ' and '.join([*p['c'], *([p['asm']] if p.get('asm') else [])]) or p.get('object') for p, _ in objs}; out = []
            for e in errs: M = [x for x in re.findall(r'module (\S+)', e) if x.upper() in of]; out.append(f'{" / ".join(of[x.upper()] for x in M)}: {e}' if M else f'the linker: {e}')
            out = list(dict.fromkeys(out))                       # (it says one thing once for each object)
            if any('exceeds 64K' in x for x in out): out.append('One segment can have 64 KB: DGROUP is the variables and texts of all the files (_DATA and _BSS), and the stack beside them in the small and medium models; _TEXT is the code of all the files in small and compact, NAME_TEXT that of one in the others')
            if os.path.exists(q): os.unlink(q)
            raise Bad('\n'.join(out) or 'the linker gave no EXE: ' + ' '.join((log or text).split()[-30:]))
        with open(q, 'rb') as f: e = f.read()
        os.unlink(q); return s.judge(e)

    def judge(s, e):
        """(the EXE, is it the original, is it what these sources gave when they were written) of what the linker gave: with the original's header and day where the program is the same"""
        x, same = s.compared(e); F = s.facts; a, d = F['day'] if F.get('day') and not F['equal'] else (0, '')
        # (the day of the link is no part of the program. Where an EXE with overlays is not the original, its place in it is another)
        if d:
            try: a = ovlflat.stamp(e)[0] + 12; e = e[:a] + bytes.fromhex(d) + e[a + 4:]
            except (IndexError, TypeError, ValueError, struct.error): pass
        return x, same, same or sha(e) == F.get('linked')

    def compared(s, e):
        F = s.facts; h = base64.b64decode(F['header']); hdr = W(e, 8) * 16; rels = lambda b: sorted(W(b, W(b, 0x18) + 4 * k) + 16 * W(b, W(b, 0x18) + 4 * k + 2) for k in range(W(b, 6)))
        if sha(e) == F['sha1']: return e, True
        if F.get('day') and len(e) == F['size']: a, d = F['day']; x = e[:a] + bytes.fromhex(d) + e[a + 4:]; return (x, True) if sha(x) == F['sha1'] else (e, False)
        x = h + e[hdr:] + bytes(max(0, F['size'] - len(h) - len(e) + hdr))
        return (x, True) if sha(x) == F['sha1'] and rels(x) == rels(e) else (e, False)


MARK = '/* ' + wholefile.STANDS + ' */'


def stands(f, text):
    """the functions, in small letters and with no underscore in front, that a C has only to say how they are called: each is a line with MARK"""
    out = set()
    for l in text.split('\n'):
        if MARK not in l: continue
        try: out |= {i.name.lstrip('_').lower() for i in ctext.items(l[:l.index(MARK)]) if i.kind == 'function'}
        except ctext.Unread as x: raise Bad(f'{f}: the line of a function that only stands for another can not be read: {x}')
    return out


def joined(s, p, objs):
    """the assembler of a part as TASM gets it, and what merge() does with what TASM makes of it: (text, plan). objs: the objects of its C files, in their order"""
    raw = s.source(p['asm']).decode('latin1').replace('\r', ''); L = raw.split('\n'); plan = dict(fns={}, chunks=[], rooms={}, asked=set(), own=[], new=[]); where = {}
    for f, b in zip(p['c'], objs):
        try: fns, o = s.functions(f, b, s.source(f).decode('latin1'))
        except ValueError as x: raise Bad(f'{f}: {x} (a function in the C beside an assembler can not be static)')
        for n, x in fns.items():
            if n in where: raise Bad(f'{f}: {n.lstrip("_")} is in {where[n]} too')
            where[n] = f; plan['fns'][n] = (*x, f)
        far = [g[0] for k, g in enumerate(o['segs']) if g and g[2] and g[1] not in ('CODE', 'DATA', 'BSS')]
        if far: raise Bad(f'{f}: it has a far variable ({far[0]}), and stands beside an assembler: give the variable a C file and a part of its own')
        d, z = (next((k for k, g in enumerate(o['segs']) if g and g[1] == w), None) for w in ('DATA', 'BSS')); pubs = {n: a for n, a in o['pubs'].items() if a[0] in (d, z) and a[0]}
        # the strings, constants and variables that the C has itself: cut where something names a place
        inner = [(x['off'], x['loc'], x['rel'], x['frame'], x['target'], objasm.held(o, x)) for x in o['fixups'] if x['seg'] == d] if d else []
        size = o['segs'][d][2] if d else 0; cuts = {0, *(a for k, a in pubs.values() if k == d), *(x[5] for F in (inner, *(y[1] for y in fns.values())) for x in F if x[4] == (0, d) and x[1] != 2)}; cuts = sorted(x for x in cuts if 0 <= x < size)
        for a, e in zip(cuts, cuts[1:] + [size]): plan['chunks'].append(dict(file=f, at=a, body=bytes(o['data'][d][a:e]), fx=[x for x in inner if a <= x[0] < e]))
        plan['own'].append(dict(file=f, data=d, bss=z, room=o['segs'][z][2] if z else 0, pubs=pubs, o=o))
    # which of the assembler's rooms has which string: by the text, and what is new or another by its place among the others
    was = s.facts['strings'].get(p['name'], []); now = [sha(c['body']) for c in plan['chunks']]; room = {}
    for tag, a, e, x, y in difflib.SequenceMatcher(None, was, now, False).get_opcodes():
        if tag in ('equal', 'replace'): room.update({k + 1: x + k - a for k in range(a, min(e, a + y - x))})
    plan['kept'] = set(room.values()); lab = 0
    for j, l in enumerate(L):
        m = ROOM.match(l)
        if not m: continue
        what = m[4]; k = re.fullmatch(r'string or constant (\d+)', what)
        if k: body = room.get(int(k[1])); n = len(plan['chunks'][body]['body']) if body is not None else 0; key = 'chunk', body
        else:
            if what not in plan['fns']: raise Bad(f'{p["asm"]}:{j + 1}: error: this is the place of {what.lstrip("_")}, which is from the C, and {" and ".join(p["c"]) or "the part"} does not have it')
            n = len(plan['fns'][what][0]); key = 'fn', what
        if key[1] is not None: plan['rooms'][f'C${lab}'] = key
        L[j] = f'C${lab}  ' + (f'db {n} dup (?)' if n else 'label byte'); lab += 1
    placed = {k[1] for k in plan['rooms'].values() if k[0] == 'fn'}; more = []; code = next((m[1] for l in L for m in [re.match(r"(\w+)\s+segment\b.*'\w*CODE'", l)] if m), '_TEXT')
    for n in plan['fns']:
        if n in placed: continue
        a = next((j for j, l in enumerate(L) if re.match(rf'{re.escape(n)}\s+proc\b', l)), None); e = next((j for j, l in enumerate(L) if a is not None and j > a and re.match(rf'{re.escape(n)}\s+endp\b', l)), None); size = len(plan['fns'][n][0]); t = f'C${lab}  db {size} dup (?)'; plan['rooms'][f'C${lab}'] = 'fn', n; lab += 1
        if e is not None and e > a + 1: L[a + 1:e] = [t] + [''] * (e - a - 2); plan['new'].append((n, 'instead'))
        else: more += [f'{code} segment', f'        public  {n}', f'{n} label byte', t, f'{code} ends']; plan['new'].append((n, 'more'))
    # the labels that only the C asks for are public as long as the two are joined
    said = {x for l in L for m in [re.match(r'\s*(?:public|extrn)\s+(.*)', l)] if m for x in re.findall(r'([\w$@?]+)(?::\w+)?', m[1])}
    names = {q['ext'][x[4][1]] for _, F, q, _, _ in plan['fns'].values() for x in F if x[4][0] == 2} | {o['o']['ext'][x[4][1]] for o in plan['own'] for c in plan['chunks'] if c['file'] == o['file'] for x in c['fx'] if x[4][0] == 2}
    here = {m[1] for l in L for m in [re.match(r'([\w$@?]+)\s+(?:label|proc|equ|d[bwdqt])\b', l)] if m}; plan['asked'] = sorted((names - said) & here); every = sorted(plan['rooms']) + plan['asked'] + [f'C${k}' for k in range(lab) if f'C${k}' not in plan['rooms']][:0]
    more += [f'        public  {",".join(every[k:k + 6])}' for k in range(0, len(every), 6)]
    end = max((j for j, l in enumerate(L) if re.match(r'\s*end\b(?!\s*[psm])', l, re.I)), default=len(L)); L[end:end] = more
    return '\r\n'.join(L).encode('latin1'), plan


def merge(p, b, plan, overlay=False):
    """the object b of the assembler with the functions, the strings and the variables of the C in it"""
    o = omffix.fixups(b); segs, body, fx = objasm.parts(o, b); ext = o['ext'][1:]; pubs = dict(o['pubs']); groups = o['groups'][1:]; length = {k: o['segs'][k][2] for k in fx}; cls = lambda w: next((k for k, g in enumerate(o['segs']) if g and g[1] == w), None); at = {}; files = {}
    def end(k, n, even=False):
        """the place of n bytes more behind segment k"""
        a = length[k] + (length[k] & 1 if even else 0); length[k] = a + n
        if length[k] > 0xFFFF: raise Bad(f'{p["name"]}: more than 64K in {o["segs"][k][0]}')
        return a
    for l, (kind, x) in plan['rooms'].items(): at[kind, x] = pubs.pop(l)
    for v in plan['own']:
        for k, w in (v['data'], 'DATA'), (v['bss'], 'BSS'):
            if k and v['o']['segs'][k][2] and not cls(w): raise Bad(f'{v["file"]}: {p["asm"]} has no segment for its {"initialised " if w == "DATA" else ""}variables: define them in another file, and declare them here')
        files[v['file']] = dict(v, bssat=end(cls('BSS'), v['room'], True) if v['room'] else 0)
    for j, c in enumerate(plan['chunks']):
        if ('chunk', j) not in at and c['body']: at['chunk', j] = cls('DATA'), end(cls('DATA'), len(c['body']), c['file'] not in {q['file'] for q in plan['chunks'][:j]})
    def place(f, v):
        """(segment, place) of the place v of the data of a C file"""
        L = [(c['at'], j) for j, c in enumerate(plan['chunks']) if c['file'] == f and c['at'] <= v]
        if not L: raise Bad(f'{f}: an address in front of its data')
        a, j = max(L); k, z = at['chunk', j]; return k, z + v - a
    own = {}
    for f, v in files.items():
        for n, (k, a) in v['pubs'].items():
            own[n] = place(f, a) if k == v['data'] else (cls('BSS'), v['bssat'] + a)
            if n in pubs: raise Bad(f'{f}: {n.lstrip("_")} is defined here and in {p["asm"]} too: declare it here (`extern`), or give it another name')
    pubs.update(own)
    def put(k, lo, data, F, q, f, code):
        """data at lo of segment k, with its fixups F, which are of the object q of the file f"""
        body[k] += bytes(max(0, lo + len(data) - len(body[k]))); body[k][lo:lo + len(data)] = data; v = files[f]
        def of(t):
            """(what the fixup names in b, how far in it)"""
            m, i = t
            if m == 1:
                n = q['groups'][i][0]
                if n not in [g[0] for g in groups]: groups.append((n, [x for x in fx if o['segs'][x][1] in ('DATA', 'BSS')]))
                return (1, [g[0] for g in groups].index(n) + 1), 0
            if m == 2:
                n = q['ext'][i]
                # (a function from the C has its place, whether the assembler makes its name public or not: it does not for one that was static)
                to = pubs.get(n) or at.get(('fn', n))
                if to: return (0, to[0]), to[1]
                if n not in ext: ext.append(n)
                return (2, ext.index(n) + 1), 0
            if m != 0: return t, 0
            return ((0, k) if i == code else (0, cls('DATA')) if i == v['data'] else (0, cls('BSS'))), None
        for x, loc, rel, frame, target, held in F:
            a = lo + x; t, off = of(target)
            if off is None:
                if target[1] == code: off = lo
                elif target[1] == v['data'] and loc != 2: z = place(f, held)[1]; off = z - held
                else: off = v['bssat'] if target[1] == v['bss'] else 0
            fr = of(frame)[0] if frame[0] in (0, 1, 2) else frame
            if not rel and loc == 1 and t == (0, k): struct.pack_into('<H', body[k], a, held + off - a - 2 & 0xFFFF); continue
            if loc in (1, 3, 5): struct.pack_into('<H', body[k], a, held + off & 0xFFFF)
            fx[k][a] = loc, rel, fr, t
    for n, (data, F, q, code, f) in plan['fns'].items(): put(*at['fn', n], data, F, q, f, code)
    for j, c in enumerate(plan['chunks']):
        if c['body']: v = files[c['file']]; put(*at['chunk', j], c['body'], [(x[0] - c['at'], *x[1:]) for x in c['fx']], v['o'], c['file'], None)
    for n in plan['asked']: pubs.pop(n, None)
    if overlay: stubbed(o, fx, next(k for k, g in enumerate(o['segs']) if g and g[1] == 'CODE'))
    segs = [(al, n, c, length[k] if not body[k] and length[k] else objwrite.Short(bytes(body[k]), length[k]) if len(body[k]) < length[k] else bytes(body[k])) for k, (al, n, c, _) in enumerate(segs, 1)]
    by = {}; grouped = {k: n for n, g in enumerate(groups, 1) for k in g[1]}
    for n, (k, a) in pubs.items(): by.setdefault(k, []).append((n, a))
    return objwrite.write(p['name'], segs, groups, ext, [(grouped.get(k, 0), k, L) for k, L in by.items()], fx, None, borland=overlay)


def stubbed(o, fx, code):
    """an overlaid file's far address of a function of its own, as the compiler says it: the linker takes it to the function's entry in the stub"""
    for k, F in fx.items():
        for a, (loc, rel, frame, target) in list(F.items()):
            if loc == 1 and rel and target == (0, code) and any(x != a and abs(x - a) < 16 and y[0] == 2 and y[3] == (0, code) for x, y in F.items()): F[a] = 5, rel, frame, target


def without_static(b): return re.sub(rb'(?m)^static ', b'', b)


def publics(b, order, dropped, needed):
    """the object b of an overlaid file with the publics of its code in this order: the linker gives them their entries in the overlay's stub by it. New ones come before;
    the ones that were static in the original (dropped) are none, but where another object asks for them (needed)"""
    o = omffix.fixups(b); code = next((k for k, g in enumerate(o['segs']) if g and g[1] == 'CODE'), None); recs = []; p = 0; items = []; first = None
    while p < len(b):
        n = W(b, p + 1); x = b[p + 3:p + 2 + n]
        if b[p] == 0x90 and x[0] < 0x80 and x[1] == code:
            q = 2; first = len(recs) if first is None else first
            while q < len(x): k = x[q]; w = 2 if x[q + 3 + k] & 0x80 else 1; items.append((x[q + 1:q + 1 + k].decode('latin1'), x[q:q + 3 + k + w], x[0])); q += 3 + k + w
        else: recs.append(b[p:p + 3 + n])
        p += 3 + n
    if not items: return b
    by = {n: r for n, r, _ in items}; L = [n for n, _, _ in items if n not in order and (n not in dropped or n in needed)] + [n for n in order if n in by]
    return b''.join(recs[:first] + [make_record(0x90, bytes([items[0][2], code]) + b''.join(by[n] for n in L[k:k + 20])) for k in range(0, len(L), 20)] + recs[first:])


def renamed(b, name):
    """the object with this name in the linker's messages"""
    return make_record(0x80, bytes([len(name)]) + name.encode('latin1')) + b[3 + W(b, 1):]


def numbers(s, objs):
    """what NAMES.OBJ has: ([(name, paragraph, offset)], [names to ask the library for]), or None"""
    F = s.facts; return ([tuple(x) for x in F['numbers']], F['ask']) if F['numbers'] or F['ask'] else None


def changed(d, facts):
    """(the sources that are others than they were written, those that are new, those that are gone)"""
    was = facts['files']; now = {}
    for f in was:
        p = os.path.join(d, f)
        if os.path.exists(p): now[f] = sha(open(p, 'rb').read())
    new = [f for f in sorted(os.listdir(d)) if f not in was and f.upper().endswith(('.C', '.ASM', '.H', '.INC'))]
    return [f for f in was if f in now and now[f] != was[f]], new, [f for f in was if f not in now]


def main(argv):
    a = list(argv); warn = '--warnings' in a; again = '--again' in a; a = [x for x in a if x not in ('--warnings', '--again')]
    if a in (['-h'], ['--help']): print(__doc__); return 0
    no = lambda x: print(f'{x}\nbuild: FAILED: there is no EXE') or 1
    if len(a) != 1 or a[0][:1] == '-':
        d = next((x for x in a if x[:1] != '-'), None)
        if d: forget(d)
        return no(f'nothing is done with `{" ".join(x for x in a if x != d)}`: build.sh --help says what there is' if d else __doc__)
    try: b = Build(a[0], warn, again); e, same, as_it_was = b.run(); p = b.give(e)
    except Bad as x: return no(x)
    except Exception as x:
        # (not foreseen: a tool that is not there, a wrong value in parts.toml. There is no EXE then either)
        f = traceback.extract_tb(x.__traceback__)[-1]; return no(f'{type(x).__name__}: {x} ({os.path.basename(f.filename)}:{f.lineno})')
    F = b.facts; diff, new, gone = changed(b.dir, F); show = min(os.path.relpath(p), p, key=len)
    for w in b.warned: print(w)
    much = [f for f in diff if f not in ('README.txt', 'build.sh')]; names = ', '.join([*much, *(f'{f} (new)' for f in new), *(f'{f} (gone)' for f in gone)])
    if same: print(f'build: {show} is the original {F["name"]}, byte for byte' + (f'. Changed, and it makes no difference to the program: {names}' if names else '')); return 0
    if as_it_was: print(f'build: {show}, {len(e)} bytes: ' + ('nothing was changed' if not names else f'as it was before the changes, which make no difference to the program: {names}') + f'. These sources never gave the original {F["name"]}: {F["short"]}'); return 0
    if not names: print(f'build: {show}: nothing was changed, and it is NOT {"the original " + F["name"] if F["equal"] else "what these sources gave when they were written"}: other tools (EXHUME_TC, EXHUME_TASM) than the ones it was recovered with, or a fault of Exhume'); return 1
    print(f'build: {show}, {len(e)} bytes: not the original {F["name"]} ({F["size"]} bytes), as it should be, since these are changed: {names}'); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]))

"""Reads a C source at its top level, as the compiler does: which text is a function, which a declaration, and which names each has. For tools/srcdir.py, which writes the C
of a file again without its variables, and tools/srcbuild.py.

It follows the grammar and not the look of the text. What a declaration declares is known from its first declarator: only a function's can have a body or old
declarations of parameters behind it, so `a = (struct s *)b;` never has, whatever comes next. What cannot be read raises Unread, with the text: nothing is guessed."""
import re


class Unread(Exception): pass


TYPES = set('void char short int long float double signed unsigned'.split())
STORAGE = set('extern static typedef auto register'.split())
MODS = {*'near far huge cdecl pascal interrupt _near _far _huge _cdecl _pascal _interrupt _Cdecl _Near _Far _Huge _seg _cs _ds _es _ss _export _loadds _saveregs _fastcall'.split(), *'const volatile'.split()}
FAR = {'near', 'far', 'huge', '_near', '_far', '_huge', '_Near', '_Far', '_Huge'}
SPACE = re.compile(r'(?:\s+|/\*.*?\*/|//[^\n]*)+', re.S)
LINE = re.compile(r'#(?:[^\n]*\\\r?\n)*[^\n]*\n?')
OUT = re.compile(r'#[ \t]*if[ \t]+0\b')
DIRECTIVE = re.compile(r'^[ \t]*#[ \t]*(if|endif|else|elif)[^\n]*\n?', re.M)
TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_$]\w*|\.?\d[\w.]*|.', re.S)
OPEN = {'(': ')', '[': ']', '{': '}'}


class Name:
    """one name of a declaration. at, end: the declarator's place in the text; name_at: where the name begins, with the modifiers that are its own (`near`, `pascal`); mods: those;
    kind: 'function', 'array', 'pointer' or ''; value: where its initial value begins (the `=`), or None"""
    __slots__ = 'name', 'at', 'end', 'name_at', 'mods', 'kind', 'value'


class Item:
    """kind: 'line' (a preprocessor's line, a comment, space), 'out' (what stands in `#if 0`), 'function' (a definition, with its body) or 'declaration'.
    names: [Name]; storage: `static`, `extern`, `typedef` as they stand; type_at, type_end: the type in front of the names; body: where the `{` of a function is;
    tag: the item defines a structure, a union or an enum"""
    def __init__(s, kind, text): s.kind = kind; s.text = text; s.names = []; s.storage = set(); s.type_end = 0; s.body = None; s.tag = False; s.drop = []
    @property
    def name(s): return s.names[0].name if s.kind == 'function' else None
    def head(s): return s.text[:s.body].rstrip()

    def without(s, *storage):
        """the text without these words in front of the type"""
        t = s.text
        for w, a, e in reversed(s.drop):
            if w in storage: t = t[:a] + t[e:].lstrip(' \t')
        return t


def _tokens(t, p):
    """[(token, its place, its end)] of one item that begins at p, to its `;` or to the `}` of a function's body, and what the item is"""
    toks = []; n = len(t); depth = []
    while p < n:
        m = SPACE.match(t, p)
        if m: p = m.end(); continue
        if t[p] == '#' and t[t.rfind('\n', 0, p) + 1:p].strip() == '': p = LINE.match(t, p).end(); continue
        m = TOKEN.match(t, p); c = m[0]
        if c == '}' and not depth: break
        toks.append((c, p, m.end())); p = m.end()
        if c in OPEN: depth.append(OPEN[c])
        elif c in ')]}':
            if not depth or depth.pop() != c: raise Unread(f'`{c}` closes nothing')
            if c == '}' and not depth:
                it = _read(t, toks)
                if it.body is not None: return toks, it
        elif c == ';' and not depth:
            it = _read(t, toks)
            if not it.old: return toks, it
    raise Unread('it has no end')


def _skip(toks, k):
    """the place behind the bracket that closes the one at k; len(toks) + 1 when it is not there yet"""
    d = 0
    while k < len(toks):
        if toks[k][0] in OPEN: d += 1
        elif toks[k][0] in ')]}': d -= 1
        k += 1
        if not d: return k
    return k + 1


word = lambda c: re.match(r'[A-Za-z_$]', c) is not None


def _declarator(toks, k, x):
    """reads a declarator at k into the Name x; the place behind it"""
    star = False; mods = None; at = lambda k: toks[k][0] if k < len(toks) else ''
    while at(k) == '*' or at(k) in MODS:
        if at(k) == '*': star = True; mods = None
        elif mods is None: mods = k
        k += 1
    if at(k) == '(':
        k = _declarator(toks, k + 1, x)
        if at(k) != ')': return k
        k += 1
    elif word(at(k)) and at(k) not in TYPES | STORAGE: x.name = toks[k][0]; a = k if mods is None else mods; x.name_at = toks[a][1]; x.mods = {c for c, _, _ in toks[a:k]}; k += 1
    while at(k) in ('(', '['):
        if x.kind == '': x.kind = 'function' if at(k) == '(' else 'array'
        k = _skip(toks, k)
    if star and x.kind == '': x.kind = 'pointer'
    return k


def _read(t, toks):
    """the Item of these tokens. Its `old` says that they end within the old declarations of a function's parameters"""
    at = lambda k: toks[k][0] if k < len(toks) else ''; it = Item('declaration', ''); it.old = False; k = 0; typed = False
    if at(0) == ';': return it
    while k < len(toks):
        c = at(k)
        if c in STORAGE: it.storage.add(c); it.drop.append((c, toks[k][1], toks[k][2]))
        elif c in TYPES: typed = True
        elif c in ('struct', 'union', 'enum', 'class') and not typed:
            typed = True; k += 1
            while at(k) in MODS: k += 1
            if word(at(k)): k += 1
            if at(k) == '{': it.tag = True; k = _skip(toks, k)
            continue
        elif c in MODS and (not typed or c in ('const', 'volatile')): pass
        elif word(c) and not typed:
            # a type's name, if a name comes behind it: `FILE *f`, `size_t n`, `handler (*h)()`; else the name itself, of an `int` that nobody wrote
            j = k + 1
            if at(j) == '(':
                j += 1
                while at(j) in MODS: j += 1
                if at(j) != '*': break
            elif not (at(j) == '*' or word(at(j))): break
            typed = True
        else: break
        k += 1
    it.type_end = toks[min(k, len(toks)) - 1][2] if k else 0
    while k < len(toks) and at(k) != ';':
        x = Name(); x.name = None; x.kind = ''; x.mods = set(); x.value = None; x.name_at = None; x.at = toks[k][1]; k = _declarator(toks, k, x)
        if x.name is None: raise Unread(f'no name where one has to be, at `{t[toks[min(k, len(toks) - 1)][1]:][:20]}`')
        x.end = toks[min(k, len(toks)) - 1][2]; it.names.append(x)
        if k >= len(toks): break
        if at(k) == '=':
            x.value = toks[k][1]
            while k < len(toks) and at(k) not in (',', ';'): k = _skip(toks, k) if at(k) in OPEN else k + 1
        if at(k) == ',': k += 1; continue
        if at(k) in (';', ''): break
        if len(it.names) > 1 or x.kind != 'function': raise Unread(f'`{at(k)}` behind `{x.name}`')
        # a function's body, or the old declarations of its parameters and then the body
        it.old = True; first = True
        while k < len(toks):
            if at(k) == '{' and first: it.kind = 'function'; it.body = toks[k][1]; it.old = False; return it
            first = at(k) == ';'; k = _skip(toks, k) if at(k) in OPEN else k + 1
        return it
    return it


def items(t):
    """[Item] of a C source; all their texts together are the source"""
    out = []; p = 0; n = len(t)
    while p < n:
        m = SPACE.match(t, p)
        if m: out.append(Item('line', m[0])); p = m.end(); continue
        if t[p] == '#':
            if OUT.match(t, p):
                # (its text is no C to the compiler, but the `#if` and `#endif` in it count)
                d = 0
                for m in DIRECTIVE.finditer(t, p):
                    if d == 1 and m[1] in ('else', 'elif'): raise Unread('an `#if 0` with an `#else`')
                    d += {'if': 1, 'endif': -1}.get(m[1], 0)
                    if not d: break
                if d: raise Unread('an `#if 0` without its `#endif`')
                out.append(Item('out', t[p:m.end()])); p = m.end(); continue
            m = LINE.match(t, p); out.append(Item('line', m[0])); p = m.end(); continue
        try: toks, it = _tokens(t, p)
        except Unread as x: raise Unread(f'{x}, in: {" ".join(t[p:p + 160].split())}')
        e = toks[-1][2]; it.text = t[p:e]; it.type_end = max(0, it.type_end - p); it.body = None if it.body is None else it.body - p; it.drop = [(w, a - p, b - p) for w, a, b in it.drop]
        for x in it.names: x.at -= p; x.end -= p; x.name_at -= p; x.value = None if x.value is None else x.value - p
        out.append(it); p = e
    return out


def external(it, seen=(), near=False):
    """the declaration `it` without the values: `extern`, for a file where the variables are not. What defines no variable stays as it is. near: for the huge model, where a file
    reaches its own variables by DS; seen: the names that are not to be declared once more"""
    if 'typedef' in it.storage or not it.names or 'extern' in it.storage and all(x.value is None for x in it.names): return it.text
    t = it.text; out = []; plain = all(x.kind == 'function' for x in it.names)
    for x in it.names:
        if x.name in seen and x.kind != 'function': continue
        d = t[x.at:x.end]; k = x.name_at - x.at
        out.append(d[:k] + ('near ' if near and x.kind != 'function' and 'extern' not in it.storage and not x.mods & FAR else '') + d[k:])
    head = t[:it.type_end]
    for w, a, e in reversed(it.drop): head = head[:a] + head[e:].lstrip(' \t')
    if not out: return head.strip() + ';' if it.tag else ''
    return ' '.join(filter(None, ['' if plain and 'extern' not in it.storage else 'extern', head.strip(), ', '.join(out)])) + ';'


def defined(L):
    """(the functions, the variables) that the items L of a source define, those without a value too: names, in their order. `extern` with no value defines nothing"""
    return [i.name for i in L if i.kind == 'function'], [x.name for i in L if i.kind == 'declaration' and 'typedef' not in i.storage for x in i.names if x.kind != 'function' and ('extern' not in i.storage or x.value is not None)]

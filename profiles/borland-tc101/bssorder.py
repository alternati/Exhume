"""Predict where Turbo C++ 1.01 puts a file's uninitialised file-scope variables in _BSS,
and the order it lists a file's publics.

    python3 profiles/borland-tc101/bssorder.py NAME [NAME ...]   names in emitted order, with keys

Turbo C emits _BSS variables in ascending order of key(name) (no leading underscore, the
name cut to 32 characters), equal keys in order of first sight (BUMPY: any declaration, a header's extern too); anything wider than a
byte goes at an even offset. It lists a file's publics in descending key order, equal keys
in reverse order of first sight (a prototype counts). TLINK numbers overlay stub entries
from the last public listed, so an overlay's stub order constrains its function names.
Found from probe compiles on UW2's seg015; it predicted seg010's and ovr137's layouts too.
Use it to choose names for statics that have no original name, instead of probe compiles.

    python3 profiles/borland-tc101/bssorder.py --fit-all FILE.C WORDS.tsv
    python3 profiles/borland-tc101/bssorder.py --fit-wide FILE.C OLD WORD... [--of SUBJECT,...]
        heads x [subject_]word / word_subject / word_of_subject x tails, for windows of one key that
        --fit's forms miss (BUMPY's bf2 -> b_enemy_col_no was found by such a search)
        rename many variables together: WORDS.tsv has `OLD<TAB>word word ...` lines; a dynamic
        program along the _BSS order picks, for each, its old name or one form of its words (as
        written > word suffix > other affix) so that (key, index) keeps rising, renaming the most.
        Prints OLD=NEW lines for --check and the modding of sources. --min-weight 3 accepts
        words as written only, 2 also a word suffix (_no, _cnt ...).
    python3 profiles/borland-tc101/bssorder.py --check FILE.C OLD=NEW [OLD=NEW ...]
        whether a set of renames together keeps the file's _BSS order (exit 0), or which variables
        move; some names fit only together (a pair whose keys swap places with each other).
    python3 profiles/borland-tc101/bssorder.py --fit FILE.C OLD WORD [WORD ...]
        names for the _BSS variable OLD of FILE.C that keep the file's _BSS order: the key
        must stay strictly between its neighbours' keys (or equal OLD's own: a tie keeps
        definition order). Each WORD is tried as written and with a suffix of one character,
        of a digit, of `_` and one character, or of _no/_id/_ix/_at/_pos/_val/_now/_cur/_ch, and with
        a prefix b_/m_/g_/s_/cur_/the_; a WORD as written comes first (the last character never changes the key,
        the length and the next-to-last do). The low 3 bits of the key are the first byte's:
        only a first letter congruent to OLD's mod 8 can fit an exact window.

Borland C++ 2.0 uses the same key but starts its walk at key 960: its order is ascending
(key - 960) mod 1024 (--start 960; found by probe compiles with the bcc20 port)."""
import sys

def key(name):
    b = name.encode()[:32]; n = len(b)
    second = b[1] if n > 1 else 0
    penult = b[n - 2] if n > 1 else 0
    return (b[0] + 256 * second + 8 * penult + 64 * n) & 1023

def order_key(name, start=0):
    """sort key for _BSS order: Turbo C++ 1.01 start=0, Borland C++ 2.0 start=960"""
    return (key(name) - start) % 1024


def expanded(path, seen=None):
    """PATH's text with its #include "x" files in place (looked up beside PATH, in its
    include/ directory and in the parent's, for a source in a subsystem directory),
    comments removed: the text the compiler reads, in order"""
    import os, re
    seen = set() if seen is None else seen
    if path in seen: return ''
    seen.add(path)
    text = re.sub(r'/\*.*?\*/|//[^\n]*', ' ', open(path, encoding='latin1').read(), flags=re.S)
    def inc(m):
        d = os.path.dirname(path)
        for c in (os.path.join(d, m.group(1)), os.path.join(d, 'include', m.group(1)),
                  os.path.join(d, '..', 'include', m.group(1))):
            if os.path.exists(c): return expanded(c, seen)
        return ''
    return re.sub(r'^\s*#\s*include\s+"([^"]+)"', inc, text, flags=re.M)


def bss_names(path, sight=False):
    """the file's uninitialised file-scope variables (tools/cparse.py), in first-sight order: an earlier pass's
    probe compiles showed that Turbo C orders a tie (equal keys) by where the compiler first sees each
    name (any declaration, an extern in an included header too), not by definition. An earlier pass's cntn1 ->
    line_save0 (key 788) went after dying_cnt (788, defined after it, declared in game.h before it).
    sight=False (the default; gate.py's map/bss.tsv indexes): definition order; the fits and --check
    pass sight=True. `struct tag;` declarations are not variables."""
    import os, re
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
    import cparse
    out = []
    for e in cparse.analyse(path):
        if e['kind'] in ('var_def', 'static_var'):
            if re.fullmatch(r'\s*(struct|union|enum)\s+\w+\s*;\s*', e.get('text', '')): continue
            # cparse marks function declarators
            out += [x['name'] for x in e['names'] if not x['init'] and x['name'] not in out and not x.get('func')]
    if not sight: return out
    text = expanded(path); first = {}
    for n in out:
        m = re.search(r'(?<![\w.>])(?<!struct )(?<!union )(?<!enum )' + re.escape(n) + r'\b', text)
        first[n] = m.start() if m else len(text)
    return sorted(out, key=lambda n: first[n])


def window(names, old, start=0):
    """(lo, hi, own): keys strictly between lo and hi keep OLD's place; own (OLD's key) does too"""
    k = order_key(old, start)
    others = [order_key(n, start) for n in names if n != old]
    lo = max([x for x in others if x < k], default=-1); hi = min([x for x in others if x > k], default=1024)
    return lo, hi, k


def keeps_place(names, old, new, start=0):
    """True when NEW in OLD's definition slot sorts against every other name as OLD does:
    the order is (key, definition index), so equal keys (a tie) count too"""
    i = names.index(old); k, q = order_key(old, start), order_key(new, start)
    for j, n in enumerate(names):
        if n == old: continue
        o = (order_key(n, start), j)
        if (o < (k, i)) != (o < (q, i)): return False
    return True


def fit(names, old, words, start=0):
    import string
    lo, hi, k = window(names, old, start)
    tails = [''] + list(string.ascii_lowercase + string.digits) + ['_' + c for c in string.ascii_lowercase + string.digits] \
        + ['_no', '_id', '_ix', '_at', '_pos', '_val', '_now', '_cur', '_ch']
    heads = [''] + [c + '_' for c in 'bmgs'] + ['cur_', 'the_']       # Prefixes widen the search
    out = []
    for w in words:
        for h, t in ((h, t) for h in heads for t in tails):
            n = h + w + t; q = order_key(n, start)
            if n not in names and keeps_place(names, old, n, start) and n not in out: out.append(n)
    plain = set(words)
    return (lo, hi, k), sorted(out, key=lambda n: (n not in plain, len(n), n))


def fit_wide(names, old, words, subjects=(), start=0, limit=40):
    """A window of one key is rarely hit by fit()'s forms; try every
    head x [subject_] x word x tail and word_subject, readable parts only, shortest first"""
    import string
    heads = ['', 'b_', 'm_', 'g_', 's_', 'n_', 'cur_', 'the_', 'my_', 'num_']
    tails = ['', '_no', '_id', '_ix', '_at', '_pos', '_val', '_now', '_cur', '_cnt', '_ch', '_n', 's', '_of'] \
        + list(string.digits) + ['_' + d for d in string.digits]
    stems = list(words)
    for sj in subjects:
        stems += [f'{sj}_{w}' for w in words] + [f'{w}_{sj}' for w in words] + [f'{w}_of_{sj}' for w in words]
    out = []
    for st in stems:
        for h in heads:
            for t in tails:
                n = h + st + t
                if len(n) <= 31 and n not in names and n not in out and keeps_place(names, old, n, start): out.append(n)
    return sorted(out, key=lambda n: (len(n), n))[:limit]


def forms(word):
    """the names --fit tries for a word, with a weight: 3 as written, 2 with a word suffix, 1 otherwise"""
    import string
    tails = [('', 3)] + [(t, 2) for t in ['_no', '_id', '_ix', '_at', '_pos', '_val', '_now', '_cur', '_cnt', '_n']] \
        + [(c, 1) for c in string.ascii_lowercase + string.digits] + [('_' + c, 1) for c in string.ascii_lowercase + string.digits]
    heads = [('', 0)] + [(h, -1) for h in ['b_', 'm_', 'g_', 's_', 'cur_', 'the_', 'n_', 'num_']]
    for h, wh in heads:
        for t, wt in tails:
            yield h + word + t, max(1, wt + wh)


def fit_all(names, words, start=0, taken=(), min_weight=1):
    """The dynamic program below may give one new name to two variables; dropping one
    afterwards (as was done at first) broke the order it had kept (table70 and table71 both took
    bg_save_at, table70's was dropped and table71's key then sorted it ahead of table70). Now each such
    name is banned for all but the first variable (in _BSS order) that chose it, and the search runs
    again, until no name is chosen twice."""
    banned = set(); order = sorted(range(len(names)), key=lambda i: (order_key(names[i], start), i))
    for _ in range(50):
        raw = _fit_all(names, words, start, taken, min_weight, banned)
        by = {}
        for i in order:
            if names[i] in raw: by.setdefault(raw[names[i]], []).append(names[i])
        dup = {n: olds for n, olds in by.items() if len(olds) > 1}
        if not dup: return raw
        for n, olds in dup.items(): banned |= {(o, n) for o in olds[1:]}
    return {}


def _fit_all(names, words, start=0, taken=(), min_weight=1, banned=()):
    """Rename as many variables as possible together. words: {old: [word, ...]}. Walk
    the variables in their _BSS order (key, definition index); each keeps its name or takes one
    form of its words; the (key, index) pairs must keep rising. Dynamic programming over the key
    of the last variable; maximises the summed weights. Returns {old: new}."""
    order = sorted(range(len(names)), key=lambda i: (order_key(names[i], start), i))
    used = set(names) | set(taken)
    NEG = float('-inf')
    best = {-1: (0, None)}          # last key -> (score, back-pointer chain)
    prev_i = -1
    for i in order:
        old = names[i]
        opts = {order_key(old, start): (0, old)}
        for w in words.get(old, []):
            for n, wt in forms(w):
                if n in used or wt < min_weight or (old, n) in banned: continue
                k = order_key(n, start)
                if opts.get(k, (NEG,))[0] < wt: opts[k] = (wt, n)
        # predecessor must have (kp, ip) < (k, i): kp < k, or kp == k and prev_i < i
        keys = sorted(best)
        prefix = []; m = (NEG, None)
        for kp in keys:
            if best[kp][0] > m[0]: m = (best[kp][0], kp)
            prefix.append(m)
        import bisect
        nb = {}
        for k, (wt, n) in opts.items():
            j = bisect.bisect_left(keys, k) - 1
            cand = prefix[j] if j >= 0 else (NEG, None)
            if k in best and prev_i < i and best[k][0] > cand[0]: cand = (best[k][0], k)
            if cand[0] == NEG: continue
            sc = cand[0] + wt
            if sc > nb.get(k, (NEG,))[0]: nb[k] = (sc, (best[cand[1]][1], old, n))
        best = nb; prev_i = i
    sc, chain = max(best.values(), key=lambda v: v[0])
    out = {}
    while chain:
        chain, old, n = chain
        if n != old: out[old] = n
    return out          # names chosen twice: fit_all bans them and searches again


if __name__ == '__main__':
    args = sys.argv[1:]; start = 0
    if args[:1] == ['--start']: start = int(args[1]); args = args[2:]
    if args[:1] == ['--fit-all']:
        # --fit-all FILE WORDS.tsv [--min-weight N]  (lines: OLD<TAB>word word ...)
        mw = 1
        if '--min-weight' in args: i = args.index('--min-weight'); mw = int(args[i + 1]); del args[i:i + 2]
        names = bss_names(args[1], sight=True)
        words = {}
        for l in open(args[2]):
            if l.strip() and not l.startswith('#'):
                f = l.rstrip('\n').split('\t'); words[f[0]] = f[1].split()
        miss = [o for o in words if o not in names]
        if miss: print('not uninitialised file-scope variables (ignored): ' + ' '.join(miss))
        res = fit_all(names, words, start, taken=[n for n in args[3:]], min_weight=mw)
        new = [res.get(n, n) for n in names]
        rank = lambda L: [i for i, _ in sorted(enumerate(L), key=lambda t: (order_key(t[1], start), t[0]))]
        ok = rank(names) == rank(new)
        for o in names:
            if o in res: print(f'{o}={res[o]}')
        print(f'# {len(res)} of {len(words)} renamed together; order ' + ('kept' if ok else 'NOT KEPT (bug)'))
        sys.exit(0 if ok else 1)
    if args[:1] == ['--check']:
        # A set of renames together (two names may fit only as a pair: BUMPY's a1/a5)
        names = bss_names(args[1], sight=True); ren = dict(x.split('=', 1) for x in args[2:])
        miss = [o for o in ren if o not in names]
        if miss: sys.exit('not uninitialised file-scope variables of %s: %s' % (args[1], ' '.join(miss)))
        new = [ren.get(n, n) for n in names]
        clash = sorted(set(n for n in ren.values() if new.count(n) > 1))
        if clash: sys.exit('names used twice: ' + ' '.join(clash))
        rank = lambda L: {i: r for r, (i, _) in enumerate(sorted(enumerate(L), key=lambda t: (order_key(t[1], start), t[0])))}
        a, b = rank(names), rank(new)
        moved = [(names[i], new[i], a[i], b[i]) for i in range(len(names)) if a[i] != b[i]]
        if not moved:
            print(f'order kept: {len(ren)} renames, {len(names)} _BSS variables of {args[1]}'); sys.exit(0)
        print(f'ORDER CHANGES: {len(moved)} variables move')
        for o, n, x, y in moved[:20]: print(f'  {o}' + (f' -> {n}' if n != o else '') + f': place {x} -> {y}')
        sys.exit(1)
    if args[:1] == ['--fit-wide']:
        # --fit-wide FILE.C OLD WORD... [--of SUBJECT,...]   (BUMPY: bf2 -> b_enemy_col_no)
        a = args[1:]; subj = []
        if '--of' in a: i = a.index('--of'); subj = a[i + 1].split(','); a = a[:i] + a[i + 2:]
        names = bss_names(a[0], sight=True)
        if a[1] not in names: sys.exit(f'{a[1]}: not an uninitialised file-scope variable of {a[0]}')
        out = fit_wide(names, a[1], a[2:], subj, start)
        print(f'{a[1]}: key {key(a[1])}; {len(out)} shortest fits' + (':' if out else ''))
        print('\n'.join(out) if out else 'none fits: try other words')
        sys.exit(0 if out else 1)
    if args[:1] == ['--fit']:
        names = bss_names(args[1], sight=True)
        if args[2] not in names: sys.exit(f'{args[2]}: not an uninitialised file-scope variable of {args[1]}')
        (lo, hi, k), out = fit(names, args[2], args[3:], start)
        ok = [q for q in range(1024) if keeps_place(names, args[2], next((c for c in [args[2]] if 0), args[2]), start) and False] or \
             [q for q in range(lo + 1, hi) if all(((order_key(n, start), j) < (q, names.index(args[2]))) == ((order_key(n, start), j) < (k, names.index(args[2]))) for j, n in enumerate(names) if n != args[2])]
        print(f'{args[2]}: key {k}; keys that keep its place: ' + (', '.join(map(str, ok)) if ok else str(k)))
        print('\n'.join(out[:40]) if out else 'no candidate fits: try other first letters (key mod 8 = first byte mod 8)')
        sys.exit(0 if out else 1)
    if args[:1] == ['--start']: start = int(args[1]); args = args[2:]
    for i, n in sorted(enumerate(args), key=lambda t: (order_key(t[1], start), t[0])):
        print(f'{key(n):4}  {n}')

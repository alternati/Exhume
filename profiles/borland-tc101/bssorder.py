"""Predict where Turbo C++ 1.01 puts a file's uninitialised file-scope variables in _BSS,
and the order it lists a file's publics.

    python3 profiles/borland-tc101/bssorder.py NAME [NAME ...]   names in emitted order, with keys

Turbo C emits _BSS variables in ascending order of key(name) (no leading underscore, the
name cut to 32 characters), equal keys keeping definition order; anything wider than a
byte goes at an even offset. It lists a file's publics in descending key order, equal keys
in reverse order of first sight (a prototype counts). TLINK numbers overlay stub entries
from the last public listed, so an overlay's stub order constrains its function names.
Found from probe compiles on UW2's seg015; it predicted seg010's and ovr137's layouts too.
Use it to choose names for statics that have no original name, instead of probe compiles.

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


def bss_names(path):
    """the file's uninitialised file-scope variables, in definition order (tools/cparse.py)"""
    import os
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'tools'))
    import cparse
    out = []
    for e in cparse.analyse(path):
        if e['kind'] in ('var_def', 'static_var'):
            out += [x['name'] for x in e['names'] if not x['init'] and x['name'] not in out]
    return out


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


if __name__ == '__main__':
    args = sys.argv[1:]; start = 0
    if args[:1] == ['--start']: start = int(args[1]); args = args[2:]
    if args[:1] == ['--check']:
        # A set of renames together (two names may fit only as a pair: BUMPY's a1/a5)
        names = bss_names(args[1]); ren = dict(x.split('=', 1) for x in args[2:])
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
    if args[:1] == ['--fit']:
        names = bss_names(args[1])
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

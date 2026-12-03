"""Choose names for a file's uninitialised variables so that Turbo C++ 1.01 emits them in
address order (it orders a file's _BSS by bssorder.key, not by definition order).

    python3 profiles/borland-tc101/bssnames.py LIST [--start N]

LIST has one variable per line in address order: `old_name<TAB>base|base|...`. Each base is a
name the code suggests (`count|ctr|num`); a leading `!` means a suffix is required (to keep the
name from clashing with a local or another variable). The solver appends the shortest suffixes
(letters, digits, `_x`) that keep the keys non-decreasing, prefers earlier bases, never repeats
a name, and prints `old<TAB>new<TAB>key`. It then checks the result with bssorder's own order
and exits 1 if the emitted order is not the list's order. Equal keys are allowed, because Turbo C
keeps definition order for them, so the variables must be defined in address order.

Names this way are chosen, not recovered: mark them so in the source. A one-byte hole between
variables needs a filler variable of its own (BUMPY T0203 needed two), or the next variables
move down. Found on BUMPY's T0203 (73 variables, all in order, verified by verify.py).
"""
import os, string, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bssorder import order_key

INF = 10 ** 9
AL = string.ascii_lowercase + string.digits
SUFFIXES = ([''] + list(AL) + ['_' + c for c in AL] + [a + b for a in AL for b in AL]
            + [a + b + c for a in string.ascii_lowercase for b in string.ascii_lowercase for c in AL])


def candidates(spec, start):
    """{key: [(cost, name)]}, cheapest first: suffix length, then base preference."""
    need = spec.startswith('!'); spec = spec.lstrip('!')
    out = {}
    for bi, base in enumerate(spec.split('|')):
        for s in SUFFIXES:
            if need and not s: continue
            cost = 10 * len(s) + bi + (3 if '_' in s else 0)
            out.setdefault(order_key(base + s, start), []).append((cost, base + s))
    for k in out: out[k].sort()
    return out


def solve(rows, start=0):
    cands = [candidates(spec, start) for _, spec in rows]
    n = len(rows)
    # best[i][k]: cheapest names for rows 0..i with row i at key k (keys non-decreasing)
    best = [[INF] * 1024 for _ in range(n)]; back = [[None] * 1024 for _ in range(n)]
    for k, l in cands[0].items(): best[0][k] = l[0][0]
    for i in range(1, n):
        run, arg = INF, None
        for k in range(1024):
            if best[i - 1][k] < run: run, arg = best[i - 1][k], k
            if k in cands[i] and run < INF:
                best[i][k] = run + cands[i][k][0][0]; back[i][k] = arg
    k = min(range(1024), key=lambda k: best[n - 1][k])
    if best[n - 1][k] >= INF: raise SystemExit('no assignment found: add bases')
    keys = [0] * n
    for i in range(n - 1, -1, -1): keys[i] = k; k = back[i][k]
    used, names = set(), []
    for i in range(n):
        # the cheapest unused name at this key (names at one key are interchangeable)
        name = next((x for c, x in cands[i][keys[i]] if x not in used), None)
        if name is None: raise SystemExit(f'{rows[i][0]}: every name at key {keys[i]} is taken')
        used.add(name); names.append(name)
    return names, keys


def main():
    a = sys.argv[1:]
    if not a: print(__doc__); return 2
    start = int(a[a.index('--start') + 1]) if '--start' in a else 0
    rows = [l.rstrip('\n').split(None, 1) for l in open(a[0]) if l.strip() and not l.startswith('#')]
    names, keys = solve(rows, start)
    for (old, _), new, k in zip(rows, names, keys): print(f'{old}\t{new}\t{k}')
    emitted = sorted(range(len(names)), key=lambda i: (order_key(names[i], start), i))
    if emitted != list(range(len(names))):
        print('-- ORDER WRONG: bssorder emits these names in another order'); return 1
    print(f'-- {len(names)} names; bssorder emits them in address order'); return 0


if __name__ == '__main__':
    sys.exit(main())

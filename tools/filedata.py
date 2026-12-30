"""Each C file's part of _DATA and of _BSS, for tools/exeobj.py: where it begins, how sure that is, and
what is in it. The linker lays the parts in the files' order, each at an even address.

- what shows its file: a string and a floating constant (the functions that use it are of the file), the
  values a function's array begins with
- where a pool of strings ends and variables follow, or a byte aligns the next pool, a file begins
  (filecuts.py): right behind the pool, whatever nothing refers to in between
- a variable is taken to be of a file that uses it. One that only one file uses is likely that file's; of
  one that several use, any of them can have it, and then a limit has a range and no place
- the linker writes the relocations object by object, and the compiler an object's code before its _DATA, each
  record of 1,024 bytes from its end to its beginning. So the order of the EXE's table says between which files'
  code a relocated word of the data comes; no file begins between two words that fall there, and two that rise
  are not of one record (`relocated`)

`Part`: lo, the place taken; first and last, the places where it could be; how: 'shown' (a pool ends there),
'likely' (the one place between what the files before and after use) or 'range'. With overlays the
place can be shown and not which file begins there: then it is 'likely', and P.ends has what is said of the file that ends
there (exeobj.unplaced)."""
import math
from collections import namedtuple
import filecuts
from rulebook import N

Part = namedtuple('Part', 'lo first last how')
even = lambda v: v + (v & 1)


def relocated(P):
    """({place of _DATA: (first, last) file that can have it}, [the places in the table's order]) from the EXE's
    relocations; nothing from a table whose order is not the linker's, as an unpacked EXE's (reltable.py)"""
    T = P.table.places
    if 'relocs' not in P.rules or not P.table.order: return {}, []
    n = len(P.mods); at = lambda a: next((k for k, m in enumerate(P.mods) if m.start <= a < m.end), None); of = [at(a) if a < P.dg else None for a in T]; file = {}; seq = []
    nxt = n; after = [n] * len(T)
    for q in range(len(T) - 1, -1, -1):
        after[q] = nxt
        if of[q] is not None: nxt = of[q]
    last = None
    for q, a in enumerate(T):
        if of[q] is not None: last = of[q]
        v = a - P.dg
        if a < P.dg or not P.c0_data <= v < P.lib_data: continue
        seq.append(v)
        lo = last or 0; file[v] = (lo, max(lo, after[q] - 1))
    return file if P.table.shown else {}, seq


def rising(parts, seq):
    """the first place that is in one record with the one before it in the table, and higher: a file begins
    between them, at the variable that has it or before. None if the parts agree with the table"""
    for a, b in zip(seq, seq[1:]):
        k = next(k for k in range(len(parts) - 1, -1, -1) if parts[k].lo <= b)
        if a < b and parts[k].lo <= a and (a - parts[k].lo) // 1024 == (b - parts[k].lo) // 1024: return a, b


def share(P, users):
    """sets data and bss of each of P.mods, and P.parts {'data': [Part of each file], 'bss': ...}"""
    n = len(P.mods); mod = {}; k = 0
    for q, m in enumerate(P.mods):
        for f in m.fns: mod[k] = q; k += 1
    P.parts = {}; begins = dict(filecuts.begins(P)) if 'parts' in P.rules else {}; file, seq = relocated(P); one = []
    for v in seq:
        if one and v < one[-1][0] + 2: one[-1] = v - 2, one[-1][1]
        else: one.append((v - 2, v + 2))
    # a file that begins at the first variable something refers to of such a run begins with the run
    begins = {next((x for x, y in one if x < v < y), v): sure for v, sure in begins.items()}
    for space, lo, hi in (('data', P.c0_data, P.lib_data), ('bss', P.bss_start, P.lib_bss)):
        if 'parts' in P.rules: lo = min(even(lo), hi)
        # (address, end, the files that can have it, how much it says, a pool's)
        I = [(v, v + 1, {mod[u] for u in users.get(v, ())}, N['d_var'], False) for v in P.vars if lo <= v < hi]
        if space == 'data':
            I += [(v, v + (P.strings.get(v) or P.consts.get(v)), {mod[o]} if o is not None else set(), N['d_pool'], True) for v, o in P.owner.items()]
            I += [(v, v + n_, {mod[k] for k in users.get(v, ())}, N['d_pool'], False) for v, n_ in P.values.items()]
            # sure: the file is among these. A relocated word is the second of a far pointer
            I += [(v - 2, v + 2, set(range(a, b + 1)) if b - a + 1 < n else set(), N['d_reloc'], False) for v, (a, b) in file.items()]
        P.parts[space] = divide(P, I, begins, n, lo, hi, one if space == 'data' else ())
        up = rising(P.parts[space], seq) if space == 'data' else None
        while up:
            # the nearest place before the higher word that makes the parts agree with the table there
            for q in sorted({v for v, *_ in I if up[0] < v <= up[1] and not any(x < v < y for x, y in one)} - set(begins), reverse=True):
                new = divide(P, I, {**begins, q: False}, n, lo, hi, one); then = rising(new, seq)
                if then is None or seq.index(then[0]) > seq.index(up[0]): break
            else: break
            begins[q] = False; P.parts[space] = new; up = then
        for k, m in enumerate(P.mods): setattr(m, space, (P.parts[space][k].lo, P.parts[space][k + 1].lo))


def divide(P, I, begins, n, lo, hi, one=()):
    """[Part of each file, and the end] of the items I: (address, end, the files that can have it, how much it
    says, a pool's), the way that goes against the fewest. one: [(from, to)], in each of which no file begins"""
    I.sort(); cost = [0] * n; back = []
    for v, end, u, w, pool in I:
        b, new, best, arg = [0] * n, [0] * n, math.inf, 0; held = N['d_reloc'] if any(x < v < y for x, y in one) else 0
        for k in range(n):
            # a file begins here: what is before is of an earlier one
            if v in begins:
                if k and cost[k - 1] < best: best, arg = cost[k - 1], k - 1
                new[k], b[k] = (best + (0 if k in u or not u else w), arg) if best + N['d_begins'] / 2 < cost[k] + N['d_begins'] else (cost[k] + N['d_begins'] + (0 if k in u or not u else w), k)
            else:
                if cost[k] < best: best, arg = cost[k], k
                new[k], b[k] = (best + held, arg) if best + held <= cost[k] else (cost[k], k); new[k] += 0 if k in u or not u else w
        cost = new; back.append(b)
    own = []; k = min(range(n), key=lambda k: cost[k]) if I else 0
    for b in reversed(back): own.append(k); k = b[k]
    own.reverse(); p = lo; parts = [Part(lo, lo, lo, 'shown')]
    for k in range(n):
        # where file k's part ends and the next begins; the last one's: what follows is the library's
        last = k == n - 1; q = next((q for q in range(len(I)) if own[q] > k), len(I)); nxt = I[q][0] if q < len(I) else hi; how = 'range'
        pool = max((e for v, e, u, w, z in I if z and u and max(u) <= k), default=None)
        if 'parts' in P.rules and q and I[q - 1][4]:                          # a pool ends before it
            nxt = min(even(I[q - 1][1]), hi)
            if q == len(I) or begins.get(I[q][0]): how = 'shown'
        nxt = max(p, nxt & ~1)
        if any(P.strings.get(v, 0) > nxt - v for v in range(max(0, nxt - 300), nxt)): nxt += 2       # not through a string: its file ends in it
        # what only the files up to k use is before the limit, what only later ones use behind it. But a
        # variable behind file k's strings is not file k's, whoever uses it
        a = max([even(e) for v, e, u, w, z in I if u and max(u) <= k and (z or pool is None or v < pool)], default=lo)
        b = min([v & ~1 for v, e, u, w, z in I if u and min(u) > k], default=hi)
        a, b = min(a, nxt, b), max(a, b, nxt)
        if how == 'shown': a = b = nxt
        elif a == b: how = 'likely'
        parts.append(Part(nxt, a, b, how)); p = nxt
    return parts


def table(P, users, o):
    """data.tsv: the parts, and what is in each in its order"""
    order = {f.start: k for k, f in enumerate(P.fns)}; mod = {k: f.module for k, f in enumerate(P.fns)}; held = {}
    for r in P.dref:
        if r.space == 'data':
            m = next((m for m in P.mods if m.data[0] <= r.at - P.dg < m.data[1]), None)
            if m: held.setdefault(r.val, set()).add(m.name)
    o.write('# file\tsegment\tplace\tbytes\twhat\tname\twho sees it, or how sure the limit is\n')
    for k, m in enumerate(P.mods):
        over = P.mods[k + 1].range.hi if k + 1 < len(P.mods) else len(P.fns)
        for seg, space in (('_DATA', 'data'), ('_BSS', 'bss')):
            a, b = getattr(m, space); p = P.parts[space][k]
            z = P.parts[space][k + 1]
            sure = lambda p: p.how if p.first == p.last else f'{p.how} {p.first:04X}-{p.last:04X}'
            if space == 'data' and k in P.ends: z = z._replace(how=P.ends[k])
            o.write(f'{m.name}\t{seg}\t{a:04X}\t{b - a}\tpart\t\tbegins: {sure(p)}; ends: {sure(z)}\n')
            things = [(v, None, 'variable') for v in P.starts if a <= v < b]
            if space == 'data': things += [(v, n, w) for d, w in ((P.values, 'values of a local'), (P.consts, 'constant'), (P.strings, 'string')) for v, n in d.items() if a <= v < b and v not in P.odd]
            things.sort(key=lambda t: t[0]); at = a
            for q, (v, n, what) in enumerate(things):
                if v > at and not (v == at + 1 and P.ds[at] == 0): o.write(f'{m.name}\t{seg}\t{at:04X}\t{v - at}\tnothing refers to it\t\t\n')
                end = v + n if n else things[q + 1][0] if q + 1 < len(things) else b
                if what == 'variable':
                    fs = users.get(v, set()) | (users.get(v + 2, set()) if v + 2 in P.halves else set()); other = held.get(v, set()) - {m.name}
                    # a function in the run where the limit lies can be of this file or of the next
                    if any(f < m.range.lo or f >= over for f in fs): who = 'public, it or the array it is in: another file uses it'
                    elif other or any(mod[f] is not m for f in fs): who = 'likely public: a function or data near the limit uses it'
                    else: who = 'only this file uses it: static or public' if fs or v in held else 'nothing uses it by name'
                    o.write(f'{m.name}\t{seg}\t{v:04X}\t<={end - v}\t{what}\t{P.name_of[v]}\t{who}\n')
                else: o.write(f'{m.name}\t{seg}\t{v:04X}\t{n}\t{what}\t\t\n')
                at = max(at, end)
            if at < b and not (b == at + 1 and space == 'data' and P.ds[at] == 0): o.write(f'{m.name}\t{seg}\t{at:04X}\t{b - at}\tnothing refers to it\t\t\n')

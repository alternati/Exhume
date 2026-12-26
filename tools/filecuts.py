"""Where one C file ends and the next begins in a small or compact program, from its data: what must be
two files, what must be one, and what nothing shows. Used by tools/exeobj.py (in the large model each
file has a code segment, and the limits are exact: tools/farcode.py).

The linker lays the files' code in _TEXT and their data in _DATA in the same order. What it rests on,
each measured with the compiler and TLINK:

- a file's _DATA is its variables (with them the values its functions' arrays begin with), then its pool:
  the strings and the floating constants, in the order of the source, end to end. So a variable
  after a string begins another file, and so does what a function's array begins with
- _DATA is word-aligned: a file's part begins at an even address, with one zero byte before it where the
  last ended at an odd one. So a zero byte between two strings that nothing can point to is a limit;
  and where a string ends and the next begins at an odd address there is none. (Under -a a
  floating constant can have such a byte before it: that one shows nothing)
- a pool is in the order of the functions, so the limit lies after the last function that uses the
  first file's things and not after the first that uses the second's

A `Limit` is a run of functions one of which is the first of a new file; at: where the new file's data
begins. It is 'sure', or 'likely' when it rests on one text that could be an array of characters or the
other way round, or when the data between two limits shows no function (it can be a file of data alone)."""
from collections import namedtuple

Limit = namedtuple('Limit', 'lo hi why sure at')        # function numbers; the new file begins with one of lo..hi
Item = namedtuple('Item', 'at end kind first last doubt')     # kind: 'var', 'values', 'string', 'number'
VARIABLE, PAD = 'a variable after a string', 'a byte to an even address between two strings'


def items(P):
    """what is known in the C files' _DATA, by address: the functions that use a pool's thing, or the
    one whose array begins with the values"""
    users = {}; order = {f.start: k for k, f in enumerate(P.fns)}
    for r in P.refs:
        if r.space == 'data' and r.val in P.values: users.setdefault(r.val, set()).add(order[r.fn])
    text = {d['val'] for d in P.doubts if d['kind'] == 'string or variable'}
    out = [Item(v, None, 'var', None, None, v in text) for v in P.vars - P.maybe - P.odd if P.user_data(v)]
    for v, n in P.values.items():
        u = users.get(v, ())
        if P.user_data(v): out.append(Item(v, v + n, 'values', min(u, default=None), max(u, default=None), False))
    for v, n in P.strings.items(): o = P.owner.get(v); out.append(Item(v, v + n, 'string', o, o, v in text))
    for v, n in P.consts.items(): out.append(Item(v, v + n, 'number', P.owner.get(v), P.shared.get(v, P.owner.get(v)), False))
    return sorted(out, key=lambda x: x.at)


def pointed(P, v):
    """can something in the program hold the address v? An empty string is a zero byte too.
    (In huge a pointer in the data has its segment beside it, relocated, and so is known; the offset alone, a small number, says nothing)"""
    if P.huge: return any(d['val'] == v for d in P.doubts) or any(r.val == v for r in P.refs + P.dref if r.space == 'data')
    w = v.to_bytes(2, 'little')
    return w in P.ds[P.c0_data:P.lib_data] or any(d['val'] == v for d in P.doubts) or any(r.val == v for r in P.refs if r.space == 'data')


def read(P):
    """([Limit], [(first, last)]: functions that are of one file with all between them)"""
    L, same, waiting = [], [], []; P.begun = {}; far = -1; pool = None; sound = False; n = len(P.fns)
    def begin(at, why, sure):
        """a new file begins here in the data"""
        nonlocal pool, sound
        waiting.append((at, why, sure)); P.begun[at] = sure; pool = None; sound = False
    def seen(first, last):
        """data that functions use: the files begun since the last such lie not after the first of them.
        Where several did, each has a function of its own, or is one of data alone"""
        nonlocal far
        lo, m = max(far + 1, 1), len(waiting); known = far >= 0 and m == 1
        for k, (at, why, sure) in enumerate(waiting):
            if lo + k <= first - (m - 1 - k): L.append(Limit(lo + k, first - (m - 1 - k), why, sure and known, at))
            elif lo <= first: L.append(Limit(lo, first, why, sure and k == 0 and far >= 0, at))
        waiting.clear(); far = max(far, last)
    for x in items(P):
        if x.kind in ('var', 'values'):
            if pool is not None:
                if pool.end & 1 and x.at == pool.end: continue        # no file begins at an odd address: it is of the pool
                # one text that could be an array's: only where the next thing stands where a file would begin
                if not sound and x.at != pool.end + (pool.end & 1): pool = None; continue
                begin(x.at, VARIABLE, sound and not x.doubt)
        else:
            if pool is not None:
                if x.kind == 'string' and pool.end & 1 and x.at == pool.end + 1 and P.ds[pool.end] == 0 and 'pads' in P.rules and not pointed(P, pool.end): begin(x.at, PAD, sound)      # an array longer than its text ends in zeros too
                elif x.at == pool.end and x.at & 1 and None not in (pool.last, x.first) and x.first > pool.last: same.append((pool.last, x.first))
            if x.kind == 'number' and x.first is not None and x.last > x.first: same.append((x.first, x.last))
            sound |= pool is not None or not x.doubt; pool = x
        if x.first is not None: seen(x.first, x.last)
    if waiting: seen(n - 1, n - 1)                          # nothing after them shows a function
    # what cannot be cut gives a limit's range its ends
    out = []
    for l in L:
        k = [q for q in range(l.lo, l.hi + 1) if not any(a < q <= b for a, b in same)]
        out.append(l._replace(lo=k[0], hi=k[-1]) if k and 'joined' in P.rules else l)
    return out, [x for x in same if not any(x[0] < l.lo and l.hi <= x[1] for l in out)] if 'joined' in P.rules else []


def begins(P):
    """{place of the data where a file begins: is that sure}"""
    read(P); return P.begun


def sides(P, limits):
    """a function between two files' functions is more likely of the one whose variables it uses:
    {function number: how many more of the variables used are before the place where the file begins
    than behind it}, for each limit"""
    order = {f.start: k for k, f in enumerate(P.fns)}; use = {}
    for r in P.refs:
        if r.fn is not None and r.space == 'data' and P.user_data(r.val): use.setdefault(order[r.fn], set()).add(r.val)
    begins = sorted({l.at for l in limits if l.at is not None})
    out = []
    for l in limits:
        if l.at is None: out.append({}); continue
        k = begins.index(l.at); lo = begins[k - 1] if k else P.c0_data; hi = begins[k + 1] if k + 1 < len(begins) else P.lib_data
        out.append({q: sum(lo <= v < l.at for v in use.get(q, ())) - sum(l.at <= v < hi for v in use.get(q, ())) for q in range(l.lo, l.hi)})
    return out


def unknown(first, last, same):
    """[(from, to)]: the runs of functions of the file first..last with any of which another file could
    begin, for all that is known"""
    out = []
    for q in range(first + 1, last + 1):
        if any(a < q <= b for a, b in same): continue
        if out and out[-1][1] == q - 1: out[-1] = (out[-1][0], q)
        else: out.append((q, q))
    return out

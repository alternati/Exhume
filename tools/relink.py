"""Link a recovered program again and compare it with its EXE, for tools/exe2c.py's step `link`.

What goes to TLINK, in the EXE's order:

- the start-up module, and what the linker takes out of the toolchain's libraries by itself
- each file that is right as a whole (wholefile.py): its C, compiled
- for each other file, the code between two files that is no C file's (`G`...), and that in segments of its
  own behind the library's (SEGMENTS): its assembler, assembled (objasm.py; P.source). Where there is none,
  an object with the EXE's own bytes: *copied*. An equal EXE made of them proves nothing, so their bytes
  are counted, and the count is given with every comparison
- NAMES.OBJ, no bytes: the addresses of the library's variables and functions that something of the program
  uses and no public of the library names. They are numbers from the EXE, said as such

The control changes one thing at a time in the C of a file that is right (a constant, two variables of one
type, an initial value), links again, and wants to see the difference from the EXE linked without the change."""
import contextlib, copy, glob, json, os, re, shutil, struct
import ovlflat
import exediff, exeobj, fixups as omffix, fpu, linkparts, objwrite, rebuild
from context_omf import make_record

W = lambda b, a: struct.unpack_from('<H', b, a)[0]
nm = lambda n: bytes([len(n)]) + n.encode('latin1')
seg = linkparts.seg


def names_object(rows, ask=()):
    """an object with nothing but absolute names, rows [(name, paragraph, offset)], and externals, ask"""
    out = [make_record(0x80, nm('NAMES')), make_record(0x96, nm(''))] + [make_record(0x8C, b''.join(nm(n) + b'\0' for n in ask[k:k + 20])) for k in range(0, len(ask), 20)]
    for n, p, o in rows: out.append(make_record(0x90, b'\0\0' + struct.pack('<H', p) + nm(n) + struct.pack('<HB', o, 0)))
    return b''.join(out + [make_record(0x8A, b'\0')])


def unrelocated(P, lo, hi, o=None):
    """the EXE's relocated words in the code [lo, hi) that no fixup of the object o makes: [(place, paragraph)]"""
    has = {lo + f['off'] + (2 if f['loc'] == 3 else 0) for f in o['fixups'] if o['segs'][f['seg']][1] == 'CODE' and f['loc'] in (2, 3)} if o else set()
    return [(a, v) for a, v in sorted(P.rel.items()) if lo <= a < hi and a not in has]


def copied(P, m, wanted):
    """the object of module m with the EXE's bytes, and the names of `wanted` (a string another file seems to use)"""
    code = [r for r in P.refs if P.at[r.fn].module is m]; b = P.module_object(m, code, [r for r in P.dref if m.data[0] <= r.at - P.dg < m.data[1]], P.new, linkparts.order(P, m), linkparts.rows(P, m), stub=True)
    # a relocated word in code that no function was found in is a segment's all the same
    lost = unrelocated(P, m.start, m.end, omffix.fixups(b))
    if lost: b = P.module_object(m, code + [exeobj.Ref(at, v, 'seg', 'seg', True, 'relocated', None, at, loc=2) for at, v in lost], [r for r in P.dref if m.data[0] <= r.at - P.dg < m.data[1]], P.new, linkparts.order(P, m), linkparts.rows(P, m), stub=True)
    return named(P, m, b, wanted)


def copied_somehow(P, m, wanted, M):
    """copied(), or where something in the file is not understood, its bytes with the words that the EXE relocates and nothing else"""
    try: return copied(P, m, wanted)
    except Exception as x:
        M.numbers.setdefault(m.name, f'its object can not be made with its names ({type(x).__name__}: {x})'); ref = lambda at, v: exeobj.Ref(at, v, 'seg', 'seg', True, 'relocated', None, at, loc=2)
        return named(P, m, P.module_object(m, [ref(at, v) for at, v in sorted(P.rel.items()) if m.start <= at < m.end], [], P.new, linkparts.order(P, m), linkparts.rows(P, m), stub=True), wanted)


def named(P, m, b, wanted):
    """the object b of module m with those names among `wanted` too that lie in it and that it does not have: one
    more name for a place, no byte"""
    o = omffix.fixups(b); more = {}; at = {n: next((k for k, g in enumerate(o['segs']) if g and (g[0] == n or n == 'CODE' and P.cfg.is_code_class(g[1]) or P.huge and n == '_DATA' and g[1] == 'DATA')), None) for n in ('CODE', '_DATA', '_BSS')}
    # (in huge two files' data can begin in one paragraph: its name is the first's)
    data = lambda x: getattr(x, 'para', None) or P.dpara.get(P.para(x.start)); mine = {seg(data(m))} if P.huge and data(m) and m is next(x for x in [*P.mods, *P.bare.values()] if data(x) == data(m)) else ()
    for n, a in wanted.items():
        if n in o['pubs']: continue
        if a[0] == 'DS' and m.data[0] <= a[1] < m.data[1]: more.setdefault(at['_DATA'], []).append((n, a[1] - m.data[0]))
        elif a[0] == 'DS' and m.bss[0] <= a[1] < m.bss[1]: more.setdefault(at['_BSS'], []).append((n, a[1] - m.bss[0]))
        elif P.huge and n in mine: more.setdefault(at['_DATA'], []).append((n, 0))
        elif P.far_code and n.startswith('_seg_'):
            if m.start >= 0 and n == seg(P.para(m.start)) and first_of(P, n) == m.start: more.setdefault(at['CODE'], []).append((n, 0))             # (the paragraph is all that it is for)
        elif a[0] != 'DS' and m.start <= a[0] * 16 + a[1] < m.end: more.setdefault(at['CODE'], []).append((n, a[0] * 16 + a[1] - m.start))
    end = make_record(0x8A, b'\0'); extra = b''.join(make_record(0x90, bytes([k != at['CODE'] and not P.huge, k]) + b''.join(nm(n) + struct.pack('<HB', a, 0) for n, a in L[q:q + 20])) for k, L in more.items() if k for q in range(0, len(L), 20))
    if not b.endswith(end): return b
    # the publics go before the data they do not depend on: any place before the end will do
    return b[:-len(end)] + extra + end


def stub_order(P, m, b):
    """the object b of an overlaid file, compiled from C, with the publics of its code in the order that gives the stub's
    entries, and no others (None if it lacks one of them). The compiler lists a file's publics by their names, and the linker numbers
    a stub's entries from the last one listed: the names are not in the EXE, their order is, in the stub"""
    ents = P.entries(m) if P.flat else None; o = omffix.fixups(b)
    code = next((k for k, g in enumerate(o['segs']) if g and P.cfg.is_code_class(g[1])), None)
    if not ents or code is None: return None
    recs = []; p = 0; items = []; first = None
    while p < len(b):
        n = struct.unpack_from('<H', b, p + 1)[0]; body = b[p + 3:p + 2 + n]; mine = False
        if b[p] == 0x90 and body[0] < 0x80 and body[1] == code:
            q = 2; mine = True
            while q < len(body):
                k = body[q]; name = body[q + 1:q + 1 + k].decode('latin1'); off = struct.unpack_from('<H', body, q + 1 + k)[0]; w = 2 if body[q + 3 + k] & 0x80 else 1
                items.append((off, body[q:q + 3 + k + w], body[0])); q += 3 + k + w
        if mine and first is None: first = len(recs)
        if not mine: recs.append(b[p:p + 3 + n])
        p += 3 + n
    want = [a for _, a in ents]
    # (a public with no entry was static, and nothing outside the file names it: it is no public in the link)
    if not set(want) <= {x[0] for x in items} or len(set(want)) != len(want): return None
    by = {x[0]: x for x in items}; new = [make_record(0x90, bytes([items[0][2], code]) + b''.join(by[a][1] for a in want[q:q + 20])) for q in range(0, len(want), 20)]
    return b''.join(recs[:first] + new + recs[first:])


def first_of(P, name):
    """where the first of the objects begins that have a part of the segment of that name, a file's or a hand-written piece's: that one gives the name, and no
    other does, since a segment can have both. None: no file and no piece is in it"""
    return min([m.start for m in P.mods if m.start >= 0 and name == seg(P.para(m.start))] + [a for a, _, p, *_ in P.pieces() if name == seg(p)], default=None)


def between(P, lo, hi, wanted, own=None, name='_TEXT', align=1):
    """the code [lo, hi) that is no file's, as it is. own: the paragraph of its segment, when that is not the start-up's, and its name and alignment
    (handcode.pieces)"""
    body = bytearray(P.image[lo:hi]); pubs = [(n, a[0] * 16 + a[1] - lo) for n, a in wanted.items() if a[0] != 'DS' and lo <= a[0] * 16 + a[1] < hi]
    ext = []; fx = {}; far = [] if own is None else [(1, '_TEXT', 'CODE', b'')]
    # (the name of a segment is for its paragraph alone: any place of the segment will do)
    if P.far_code: pubs = [x for x in pubs if not x[0].startswith('_seg_') or first_of(P, x[0]) is None]
    if own is not None and seg(own) in wanted and first_of(P, seg(own)) == lo: pubs.append((seg(own), 0))
    for at, v in unrelocated(P, lo, hi):
        if own is not None and v != P.r.dgroup:
            call = P.image[at - 3] in (0x9A, 0xEA) and at - 3 >= lo and at - 2 not in P.rel; to = v * 16 + W(P.image, at - 2); n = P.func(to) if call and v != own and (v or to in P.lib) else seg(v)
            if v == own or v == 0 and not call: fx[at - lo] = (2, True, (5, None), (0, 1 if v else 3)); body[at - lo:at - lo + 2] = b'\0\0'; continue
            if call and n == seg(v): fx[at - lo] = (2, True, (5, None), (0, 3)); body[at - lo:at - lo + 2] = b'\0\0'; continue          # (a place of the start-up's segment with no name)
            if n not in ext: ext.append(n)
            fx[at - lo - 2 * call] = (3 if call else 2, True, (5, None), (2, ext.index(n) + 1)); body[at - lo - 2 * call:at - lo + 2] = bytes(4 if call else 2); continue
        if P.far_code and v not in (0, P.r.dgroup):
            # a file's segment has no name in large: the function called, or the first of the file
            to = v * 16 + W(P.image, at - 2); call = P.image[at - 3] == 0x9A and at - 3 >= lo and to in P.at; n = P.at[to].name if call else next((m.fns[0].name for m in P.mods if P.para(m.start) == v), seg(v))
            if n not in ext: ext.append(n)
            fx[at - lo - 2 * call] = (3 if call else 2, True, (5, None), (2, ext.index(n) + 1)); body[at - lo - 2 * call:at - lo + 2] = bytes(4 if call else 2); continue
        if v not in (0, P.r.dgroup) and seg(v) not in ext: ext.append(seg(v))
        fx[at - lo] = (2, True, (1, 1), (1, 1)) if v == P.r.dgroup else (2, True, (5, None), (2, ext.index(seg(v)) + 1) if v else (0, 1)); body[at - lo:at - lo + 2] = b'\0\0'
    return objwrite.write('GAP', [(align, name, 'CODE', bytes(body)), (2, '_DATA', 'DATA', b''), *far], [('DGROUP', [2])], ext, [(0, 1, pubs)], {1: fx, 2: {}, **({3: {}} if far else {})}, linkparts.placed(P, [(1, lo, hi)]))


def hand_names(P, hand, wanted, rec):
    """the names that the hand-written pieces of the segments use of one another, of the files and of the library, into wanted;
    and those of the segments that only a relocated word in the copy of a file names (rec: {module: its object})"""
    for lo, hi, own, *_ in hand:
        for at, v in unrelocated(P, lo, hi):
            if v in (own, P.r.dgroup): continue
            to = v * 16 + W(P.image, at - 2)
            if at - 3 >= lo and P.image[at - 3] in (0x9A, 0xEA) and at - 2 not in P.rel and (v or to in P.lib): wanted[P.func(to)] = v, to - v * 16
            elif v: wanted[seg(v)] = v, 0
    if P.far_code and 'handmade' in P.rules: wanted.update({seg(v): (v, 0) for m in P.mods if m.name in rec for at, v in unrelocated(P, m.start, m.end, omffix.fixups(rec[m.name])) if v and v != P.r.dgroup})


@contextlib.contextmanager
def as_it_is(P):
    """the links in here are a control's: one that TLINK does not make is not mended, and leaves nothing for the links that follow. With the fault mended there would be
    nothing left to see"""
    was = P.mends = getattr(P, 'mends', None) or Mends(os.path.join(P.out, 'mended.json')); P.mends = copy.deepcopy(was); P.mends.fixed = True
    try: yield
    finally: P.mends = was


class Mends:
    """what TLINK could not do with one file, or one name, of the program, and what is given to it instead, so that the others are linked all the same.
    Every such thing is counted, and says what TLINK said: the link has less of the program's sources with it, or an address as a number. They stay for the
    links that follow, and in the file mended.json of the output for the next step

    copies    {file: why}: its C, though right, is not linked: the EXE's bytes are
    numbers   {object: why}: the copy's words that the EXE does not relocate are the EXE's numbers, and no longer names
    names     {name: [paragraph, offset, why]}: given as a number; one with no place known is 0:0
    twice     [[object, name, why]]: of two objects that define a name, the one that does not have its place in the EXE, or the second, is without it"""
    KINDS = 'copies', 'numbers', 'names', 'twice'; ROUNDS = 12; rounds = 0; fixed = False
    def __init__(s, path): s.path = path; d = json.load(open(path)) if os.path.exists(path) else {}; [setattr(s, k, d.get(k, [] if k == 'twice' else {})) for k in s.KINDS]
    def count(s): return sum(len(getattr(s, k)) for k in s.KINDS)

    def save(s):
        if s.count(): json.dump({k: getattr(s, k) for k in s.KINDS}, open(s.path, 'w'), indent=1)

    def say(s):
        return [f'{n}: {w}: its C is not linked, a copy of its bytes is' for n, w in s.copies.items()] + [f"{n}: {w}: the copy has the EXE's numbers in the place of names" for n, w in s.numbers.items()] + \
            [f'{n}: {w}: ' + (f'given as the number {p:04X}:{o:04X}' if p or o else 'nothing says where it is, and it is given as 0') for n, (p, o, w) in s.names.items()] + [f'{o}: {w}: it is linked without that name' for o, n, w in s.twice]

    def learn(s, P, rows, errs):
        """something else to give for what the errors of a link name; False: there is nothing more to try, or it is of an object from the assembler, which
        objasm.program takes out by itself"""
        kind = {r[0].upper(): (r[0], r[1]) for r in rows}; was = s.count()
        for e in errs:
            m = re.search(r'Undefined symbol (\S+) in module (\S+)', e); t = re.search(r'(\S+) defined in module (\S+) is duplicated in module (\S+)', e); f = re.search(r'in module (\S+)', e)
            name = m[1] if m else t[1] if t else None; second = t and (t[2] if owner(P, name) == kind.get(t[3].upper(), (None,))[0] is not None else t[3]); at = kind.get((m[2] if m else second if t else f[1] if f else '').upper()); why = re.sub(r'^\s*(Error|Warning|Fatal): ', '', e).strip()
            if at and at[1] == 'assembled': continue
            if m:
                a = place_of(P, m[1])
                if a is None and at and at[1] == 'C': s.copies.setdefault(at[0], why)
                else: s.names.setdefault(m[1], [*(a or (0, 0)), why])
            elif t:
                # (of a file's C the names are the file's own: the other one's are taken)
                if at and at[1] == 'C': s.copies.setdefault(at[0], why)
                elif at and not any(x[:2] == [at[0], name] for x in s.twice): s.twice.append([at[0], name, why])
            elif at and at[1] == 'C': s.copies.setdefault(at[0], why)
            elif at: s.numbers.setdefault(at[0], why)
        return s.count() > was

    def mend(s, P, out, rows):
        """the objects of a plan, each with its own name for the linker's messages, and with what was learnt"""
        for st, kind, *_ in rows:
            p = os.path.join(out, st + '.OBJ'); b = open(p, 'rb').read(); drop = {n for o, n, _ in s.twice if o == st}
            if st in s.numbers and kind != 'assembled': b = as_numbers(P, st, b)
            if drop: b = without(b, drop)
            n = 3 + W(b, 1); t = st.encode(); open(p, 'wb').write(make_record(0x80, bytes([len(t)]) + t) + b[n:])


def place_of(P, name):
    """(paragraph, offset) of a name of the program or of its library, or None"""
    a = P.given.get(name)
    if a: p, o = a.split(':'); return P.r.dgroup if p == 'DS' else int(p, 16), int(o, 16)
    m = re.fullmatch(r'_seg_([0-9A-F]{4,5})', name)
    if m: return int(m[1], 16), 0
    at = next((a for a, n in P.lib.items() if n == name), None)
    if at is not None: return 0, at
    at = next((a for a, n in P.libdata.items() if n == name), None); return None if at is None else (P.r.dgroup, at)


def owner(P, name):
    """the file that has the place of a name, or None"""
    a = place_of(P, name)
    if a is None: return None
    x = a[0] * 16 + a[1]; d = x - P.dg; return next((m.name for m in P.mods if m.start <= x < m.end or m.data[0] <= d < m.data[1] or m.bss[0] <= d < m.bss[1]), None)


def without(b, names):
    """the object b without these of its publics"""
    out = []; p = 0
    while p < len(b):
        n = 3 + W(b, p + 1); r = b[p:p + n]
        if r[0] == 0x90:
            q = 3; q = q + 2 + (2 if r[q] == 0 and r[q + 1] == 0 else 0); keep = r[3:q]
            while q < n - 1:
                k = r[q]; one = r[q:q + k + 4]; q += k + 4
                if one[1:k + 1].decode('latin1') not in names: keep += one
            r = make_record(0x90, bytes(keep))
        out.append(r); p += n
    return b''.join(out)


def as_numbers(P, st, b):
    """the object b of the plan with the EXE's own bytes wherever it has an address that the EXE does not relocate"""
    import objasm
    o = omffix.fixups(b); segs, body, fx = objasm.parts(o, b); code, data = objasm.layout(P, st, o); size = objwrite.SIZE
    for k in fx:
        lo = code[k][0] if k in code else P.dg + data[k] if k in data else None
        if lo is None: continue
        for a, (loc, rel, frame, target) in list(fx[k].items()):
            # (those of the 8087's instructions are no address: the linker makes the emulator's of them)
            if loc == 2 or target[0] == 2 and o['ext'][target[1]] in fpu.NAMES: continue
            body[k][a:a + 2] = P.image[lo + a:lo + a + 2]; del fx[k][a]
            if loc == 3: body[k][a + 2:a + 4] = b'\0\0'; fx[k][a + 2] = 2, rel, frame, target
    return objasm.write(o, b, objasm.full(segs, body), fx, o['ext'][1:], [(k, a) for k, a in objasm.order(o)])


def plan(P, files, out, replace={}, unnamed=0):
    """writes the objects into out; [(stem, kind, bytes of code, bytes of data)] in the link's order.
    replace: {module: an object to use for its C's}"""
    M = P.mends = getattr(P, 'mends', None) or Mends(os.path.join(P.out, 'mended.json')); right = {e['name'] for e in files if e['exe'] == 'equal' and e['name'] not in M.copies}; objs = {m.name: replace.get(m.name) or open(os.path.join(P.out, 'files', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name in right}
    addr = {}
    for n, a in P.given.items(): p, o = a.split(':'); addr[n] = ('DS' if p == 'DS' else int(p, 16), int(o, 16))
    rec = {m.name: open(os.path.join(P.out, 'objects', m.name + '.OBJ'), 'rb').read() for m in P.mods if m.name not in right}
    used = {P.new.get(n, n) for b in [*objs.values(), *rec.values()] for o in [omffix.fixups(b)] for n in {o['ext'][f['target'][1]] for f in o['fixups'] if f['target'][0] == 2}}
    wanted = {n: addr[n] for n in sorted(used) if n in addr} | ({} if P.far_code else {seg(v): (v, 0) for a, v in sorted(P.rel.items()) if P.mods[0].start <= a < P.mods[-1].end and v not in (0, P.r.dgroup)}); wanted |= P.source.wanted() if P.source else {}; rows = []; have = set(); linkparts.segments(P, wanted, unnamed); linkparts.start_rows(P, wanted); hand = P.pieces(); hand_names(P, hand, wanted, rec)
    P.mixed = [m.name for m in P.mods if m.name in rec and linkparts.mixed(P, m, rec[m.name])]
    def gap(lo, hi):
        if hi <= lo: return
        b = between(P, lo, hi, wanted); st = f'G{lo:04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(b); rows.append((st, 'between', hi - lo, 0)); have.update(omffix.fixups(b)['pubs'])
    def handmade(upto):
        while hand and (upto is None or hand[0][0] < upto):
            lo, hi, own, name, align = hand.pop(0); b = between(P, lo, hi, wanted, own, name, align); st = f'G{lo:04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(b); rows.append((st, 'between', hi - lo, 0)); have.update(omffix.fixups(b)['pubs'])
    # the linker puts the files' code behind the start-up's and before the library's: in large, that is only what is in
    # _TEXT, no C file's
    c = linkparts.common(P, wanted)
    if c: open(os.path.join(out, 'COMMON.OBJ'), 'wb').write(c[0]); rows.append(('COMMON', 'between', 0, 0)); have |= c[1]
    first, prev = linkparts.before_library(P)
    ahead = linkparts.files_before(P, prev, first) if P.far_code and 'filesbefore' in P.rules else 0
    # (with overlays the linker's table of segments has a row for a file whose code has no byte: the link needs the segment there)
    none = sorted(P.flat['empty']) if getattr(P, 'flat', None) else []
    def empty(upto):
        while none and (upto is None or none[0] <= upto):
            st = f'E{none.pop(0):04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(objwrite.write(st, [(1, st + '_TEXT', 'CODE', b'')], [], [], [], {})); rows.append((st, 'between', 0, 0))
    P.reordered = []; P.unlisted = 0; P.hollow = []; paras = [q for _, q, _, _, _ in P.flat['overlays']] if getattr(P, 'flat', None) else []; nocode = sorted(P.flat['hollow']) if paras or getattr(P, 'flat', None) else []
    def hollow(upto):
        # (an overlaid file with no code has a stub all the same)
        while nocode and (upto is None or nocode[0] <= upto):
            nocode.pop(0); st = f'H{len(P.hollow):04X}'; P.hollow.append(st); open(os.path.join(out, st + '.OBJ'), 'wb').write(objwrite.write(st, [(1, st + '_TEXT', 'CODE', b'')], [], [], [], {})); rows.append((st, 'between', 0, 0))
    # huge: the linker's table says where the files with no function are, and which data is theirs (hugedata.by_rows)
    seq = list(enumerate(P.order)) if P.bare else []
    def bare():
        while seq:
            n, x = seq.pop(0); b = P.bare.get(n)
            if b is None: return                                # the module that comes now
            if b.data: o = named(P, b, P.module_object(b, [], [r for r in P.dref if b.data[0] <= r.at - P.dg < b.data[1]], P.new, linkparts.order(P, b)), wanted); have.update(omffix.fixups(o)['pubs'])
            else: o = objwrite.write(b.name, [(1, b.name + '_TEXT', 'CODE', b'')], [], [], [], {})
            if x[0] == 'over': P.hollow.append(b.name)
            open(os.path.join(out, b.name + '.OBJ'), 'wb').write(o); rows.append((b.name, 'between', 0, b.data[1] - b.data[0] if b.data else 0))
    if seq: none, nocode = [], []
    for k, m in enumerate(P.mods):
        bare(); empty(m.start)
        if m.start >> 4 in paras and not m.start & 15: hollow(paras.index(m.start >> 4))
        if not P.far_code: gap(prev, m.start)
        elif k == ahead: gap(prev, first)
        handmade(m.start)
        b = named(P, m, objs[m.name], wanted) if m.name in objs else copied_somehow(P, m, wanted, M)
        if m.name in objs and getattr(P, 'flat', None) and 'stuborder' in P.rules:
            x = stub_order(P, m, b)
            if x and x != b: P.unlisted += len(omffix.fixups(b)['pubs']) - len(omffix.fixups(x)['pubs']); b = x; P.reordered.append(m.name)
        open(os.path.join(out, m.name + '.OBJ'), 'wb').write(b); have |= set(omffix.fixups(b)['pubs'])
        rows.append((m.name, 'C' if m.name in right else 'copied', m.end - m.start, m.data[1] - m.data[0])); prev = prev if P.far_code else m.end
        if m.name in P.rows and m.name in right: b, n = linkparts.rows_object(P, m); st = f'I{m.start:04X}'; open(os.path.join(out, st + '.OBJ'), 'wb').write(b); rows.append((st, 'between', n, 0))
        elif m.name in P.rows: rows[-1] = (*rows[-1][:2], rows[-1][2] + 6 * sum(len(L) for _, L in P.rows[m.name]), rows[-1][3])
    bare(); empty(None); hollow(None); handmade(None)
    if not P.far_code: gap(prev, first)
    elif ahead == len(P.mods): gap(P.libspans[0][1], first)
    for st, b in ('SEGMENTS', linkparts.segments(P, wanted, unnamed)), ('TAIL', linkparts.tail(P, wanted)):
        if b: open(os.path.join(out, st + '.OBJ'), 'wb').write(b[0]); have |= set(omffix.fixups(b[0])['pubs']); rows.append((st, 'between', b[1], 0))
    if P.source: P.source.place(out, rows)
    # what neither they nor the library's publics name
    import omf
    lib = set()
    for name in libraries(P) + [P.r.startup()] + [n for n, _ in P.linked_objs]:
        d = open(P.r.lib_file(name), 'rb').read()
        lib |= publics(d)
    left = sorted(n for n in wanted if n not in have and n not in lib); base = [(n, P.r.dgroup if wanted[n][0] == 'DS' else wanted[n][0], wanted[n][1]) for n in left]
    # a common variable that a module of the library declares and nothing defines: the linker would lay
    # it once more, behind those of COMMON. A public of that name takes its place (as `int S::n;` in a file does): an
    # absolute one, where the library's own code says it is, and anywhere if nothing does, since then no byte holds its address
    if c:
        at = {n: v for v, n in P.libdata.items()}; decl = sorted({n for a, v in P.libmods.items() for n in v[3]['common']} - lib - have - set(left))
        base += [(n, P.libseg[n], 0) if n in P.libseg else (n, P.r.dgroup, at.get(n, P.common[0])) for n in decl]
    # copied bytes do not say every name the original object asked the library for (`main` with parameters asks
    # for the arguments' set-up): each of its modules in the EXE is asked for
    ask = sorted({n for what, o in ((v[1], v[3]) for a, v in P.libmods.items() if a) for n in sorted(o['pubs'])[:1] if '@' not in n[:1]} | set(P.only_data)) if len(right) < len(P.mods) else []
    base += [(n, p, o) for n, (p, o, _) in M.names.items() if n not in {x[0] for x in base} | have]; M.mend(P, out, rows)
    if base or ask: open(os.path.join(out, 'NAMES.OBJ'), 'wb').write(names_object(base, ask)); rows.append(('NAMES', 'names', 0, 0))
    return rows, left


def publics(d):
    """every public of an object, or of a library's modules"""
    import omf
    if d[0] != 0xF0: return set(omf.publics(d))
    out = set(); page = W(d, 1) + 3; p = page
    while p < len(d) and d[p] == 0x80: end = omf.module_masked(d, p)[4]; out |= set(omf.publics(d[p:end])); p = ((end + page - 1) // page) * page
    return out


def libraries(P):
    """the libraries whose modules are in the EXE, in the order the linker took them"""
    out = []
    for off, (size, what, segs, o) in sorted(P.libmods.items()):
        lib = what.split(':')[0]
        if ':' in what and lib not in out: out.append(lib)
    c = f'C{P.model.upper()}.LIB'; return [x for x in out if x != c] + [c]


def compare(P, exe, rows):
    """{region: bytes that differ}, and what else the two EXEs do not have in common"""
    a, b = P.cfg.exe, exe; pa, pb = exediff.parse(a), exediff.parse(b); ia, ib = a[pa['hdr']:pa['end']], b[pb['hdr']:pb['end']]; out = {}
    spans = [(m.start, m.end, m.name) for m in P.mods] + [(P.dg + m.data[0], P.dg + m.data[1], m.name) for m in P.mods]
    for lo, hi in exediff.runs(ia, ib, 0, max(len(ia), len(ib))):
        for x in range(lo, hi):
            k = next((n for s, e, n in spans if s <= x < e), 'the library or the start-up'); out[k] = out.get(k, 0) + 1
    ra, rb = ([s * 16 + o for o, s in p['rel']] for p in (pa, pb))
    # behind: what the original has after its image (the debugger's names, which need its compiler's objects)
    return dict(equal=a == b, image=len(ia), linked=len(ib), behind=max(0, len(a) - pa['end']), differ=out, header=[k for k in range(14) if pa['h'][k] != pb['h'][k]], relocations='the same' if ra == rb else 'another order' if sorted(ra) == sorted(rb) else f'{len(set(ra) - set(rb))} missing, {len(set(rb) - set(ra))} more')


def linked(where): f = glob.glob(os.path.join(where, 'run', '*.EXE')); return open(f[0] if len(f) == 1 else os.path.join(where, 'run', 'PROG.EXE'), 'rb').read()


def image(where):
    # (a link with overlays has the EXE's own name, and the overlays' code behind the image)
    e = linked(where); p = exediff.parse(e)
    return e[p['hdr']:] if e[p['end']:p['end'] + 4] == b'FBOV' else e[p['hdr']:p['end']]


def changed(was, now):
    """how many bytes of the image differ between the links in two directories. A control asks for the difference
    a change makes, not for how much further from the original it takes a program that is not equal to it"""
    a, b = image(was), image(now); return sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))


def places(was, now, P=None):
    """where they differ. P: a program; one with overlays is compared as it is laid out for the stage (ovlflat.py), so that a place is one of its image"""
    a, b = image(was), image(now)
    if P and P.flat:
        F = [ovlflat.flat(linked(w), P.flat['before'], P.flat['at']) for w in (was, now)]
        # (where a difference is in what the laid out image does not have, the files are compared as they are)
        if all(F) and F[0][0] != F[1][0]: a, b = (x[0][exediff.parse(x[0])['hdr']:] for x in F)
    return [k for k, (x, y) in enumerate(zip(a, b)) if x != y] + list(range(min(len(a), len(b)), max(len(a), len(b))))


def laid(P, where, st, seg):
    """where the link in a directory has put a segment (name, class) of the object st, as a place of places(), from the linker's detailed map; None if that does not say it, or says it twice"""
    F = ovlflat.flat(linked(where), P.flat['before'], P.flat['at']) if P.flat else None
    if P.flat and not F: return None
    # (an overlaid file's code is not in the image, and the map does not say where it is: its stub does, and the stubs are in the order of the files)
    over = next((k for k, x in enumerate(P.flat['overlays']) for m in P.mods if m.name == st and x[1] * 16 == m.start), None) if P.flat and P.cfg.is_code_class(seg[1]) else None
    if over is not None: return F[1]['overlays'][over][1] * 16 if len(F[1]['overlays']) == len(P.flat['overlays']) else None
    f = glob.glob(os.path.join(where, 'run', '*.MAP')); t = open(f[0], encoding='latin1').read() if len(f) == 1 else ''
    L = [int(p, 16) * 16 + int(o, 16) for p, o, n, c, s, m in re.findall(r'^ ([0-9A-F]{4}):([0-9A-F]{4}) ([0-9A-F]{4}) C=(\S*) +S=(\S*) +G=\S+ +M=(\S+)', t, re.M) if (s, c, m.upper()) == (*seg, st.upper()) and int(n, 16)]
    return None if len(L) != 1 else ovlflat.to(F[1], L[0]) if F else L[0]


def link(P, files, where, replace={}, unnamed=0):
    """(the comparison, the plan, names given as numbers, errors) of one link in directory `where`; the comparison None, with the errors, if it failed. What TLINK
    says of one file or one name is mended there (Mends), and the rest is linked"""
    while True:
        got = _link(P, files, where, replace, unnamed); M = getattr(P, 'mends', None)
        if got[0] is not None or M is None or M.fixed or M.rounds >= M.ROUNDS or not M.learn(P, got[1], got[3]): return got
        M.rounds += 1; M.save()


def _link(P, files, where, replace={}, unnamed=0):
    # the overlaid files are not in the image: with only the root's the link can not give the EXE, and none is claimed
    if getattr(P, 'ovl', None) and not P.flat: return None, [], [], [f'not linked: the EXE has {len(P.ovl)} overlays, whose files the stage does not have; each file of the root is compared with its own bytes']
    shutil.rmtree(where, ignore_errors=True); os.makedirs(where); rows, left = plan(P, files, where, replace, unnamed)
    objs = [P.r.lib_file(P.r.startup())] + linkparts.around(P, [os.path.join(where, r[0] + '.OBJ') for r in rows]); P.r.link_errors = []
    over = {q for _, q, _, _, _ in P.flat['overlays']} if P.flat else set(); over = {m.name for m in P.mods if m.start >> 4 in over and not m.start & 15} | set(P.hollow)
    # the linker writes the EXE's name into an EXE with overlays: the link gives it the same
    name = os.path.splitext(ovlflat.stamp(P.cfg.whole)[1])[0].upper() if P.flat else 'PROG'
    rc, errs = P.r.tlink(objs, os.path.join(where, 'run'), name, libraries(P), linkparts.options(P), over); exe = os.path.join(where, 'run', name + '.EXE')
    if errs or not os.path.exists(exe): return None, rows, left, errs or [f'TLINK gave no EXE (exit {rc})']
    P.unnamed = unnamed; more = 0 if unnamed or P.flat else linkparts.lost(P, exe[:-3] + 'MAP')
    if more: return _link(P, files, where, replace, more)
    if P.flat:
        # the EXE as it is, block and all, is what the link has to give; where they differ is read in the two laid out alike
        got = open(exe, 'rb').read(); fl = ovlflat.flat(got, P.flat['before'], P.flat['at']); c = compare(P, fl[0], rows) if fl else dict(equal=False, differ={'the link has no overlays': 1}, header=[], behind=0, relocations='not compared', image=len(P.cfg.exe), linked=0)
        # and the day of the link, which is no part of the program: said, and set to the EXE's before the two are compared
        if fl and len(got) == len(P.cfg.whole):
            a, _, day = ovlflat.stamp(P.cfg.whole); mine = ovlflat.stamp(got)
            if mine[0] == a and mine[2] != day: c['stamp'] = f'the linker wrote the day of this link, {mine[2][0]}.{mine[2][1]}.{mine[2][2]}; the EXE has {day[0]}.{day[1]}.{day[2]}'; got = got[:a + 12] + P.cfg.whole[a + 12:a + 16] + got[a + 16:]
        c['equal'] = got == P.cfg.whole; c['whole'] = [len(P.cfg.whole), len(got), sum(x != y for x, y in zip(P.cfg.whole, got))]
        return c, rows, left, []
    c = compare(P, open(exe, 'rb').read(), rows)
    # an EXE that was packed and unpacked has its relocations sorted and a header that no linker wrote, and can have an image filled up with zeros
    pad = c['image'] - c['linked']; zeros = 0 < pad <= P.table.padded; c.update(differ={}, padded=pad) if zeros and sum(c['differ'].values()) == pad else None
    if not c['equal'] and not c['differ'] and (zeros or not pad) and 'missing' not in c['relocations'] and 'restyle' in P.rules:
        try: c['restyled'] = rebuild.restyle_header(open(exe, 'rb').read(), P.cfg.exe, exe, P.table); c['equal'] = open(exe, 'rb').read() == P.cfg.exe
        except SystemExit: pass
    return c, rows, left, []


def faults(P, files):
    """yields (what, module, text): one change each in the C of a file that is right: a constant of the code, two
    variables of one type used each in the other's place, an initial value. More than one of a kind: the
    first may not compile, or be the same program (`x < 1`, `x <= 0`)"""
    for e in files:
        if e['exe'] != 'equal': continue
        t = open(os.path.join(P.out, 'files', e['name'] + '.C'), encoding='latin1').read(); body = t.find('\n{\n')
        if body < 0: continue
        n = e['name']
        for m in re.finditer(r'(?<=[=<>+,(] )(\d+)(?=[;,) ])', t[body:]): yield 'constant', n, t[:body + m.start()] + str(int(m.group(1)) + 1) + t[body + m.end():]
        kinds = {}
        for m in re.finditer(r'^(?:extern )?((?:unsigned |signed )?(?:int|char|long)) (g_[0-9A-F]{4}\w*);', t, re.M):
            if re.search(rf'\b{m.group(2)}\b', t[body:]): kinds.setdefault(m.group(1), []).append(m.group(2))
        for v in kinds.values():
            for p in zip(v, v[1:]): w = dict(zip(p, p[::-1])); yield 'variables', n, t[:body] + '\n'.join(l if re.match(r'(?:\w+[\s*]+)+g_[0-9A-F]{4}\w*\s*[;=\[]', l) else re.sub(r'\bg_[0-9A-F]{4}\w*', lambda m: w.get(m.group(0), m.group(0)), l) for l in t[body:].split('\n'))          # (a definition behind a function stays: with it too they would only have changed names)
        for m in re.finditer(r'^[^\n(]*\bg_[0-9A-F]{4}\w*(?:\[\d*\])* = \{?(\d+)', t, re.M): yield 'value', n, t[:m.start(1)] + str(int(m.group(1)) ^ 1) + t[m.end(1):]


def content(objb):
    """what an object gives the linker: not the times in its comments"""
    o = omffix.fixups(objb); return o['segs'], {k: bytes(v) for k, v in o['data'].items()}, o['pubs'], [(f, o['ext'][f['target'][1]] if f['target'][0] == 2 else '') for f in o['fixups']]

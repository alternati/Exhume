"""Write a 16-bit OMF object as Turbo C++ 1.01 lays one out: used by exeobj.py for the modules it
recovers, and by exe2c.py for one function out of a compiled object (alone())."""
import struct
from context_omf import make_record, index
import fixups as omffix

SIZE = {0: 1, 1: 2, 2: 2, 3: 4, 4: 1, 5: 2}
nm = lambda n: bytes([len(n)]) + n.encode('latin1')


class Short(bytes):
    """the bytes of a segment that is longer than they are: the rest are zeros that no record has, as the compiler leaves them"""
    def __new__(c, b, length): x = super().__new__(c, b); x.length = length; return x


def records(segs, fx, order=None):
    """[(segment, from, to, [places of its fixups])]: the data records and the order of what follows each. The
    linker's table of relocations has them so. As the compiler does: 1024 bytes a record, the fixups from the
    last to the first. order: [(segment, place)] of the relocated words, when an EXE has them in another, as
    where the code of two files is in one object"""
    def cut(k, p, end):
        F = fx.get(k, {}); out = []
        while p < end:
            e = min(p + 1024, end)
            for a in sorted(F):                      # no fixup across two records
                if a < e < a + SIZE[F[a][0]]: e = a
            out.append((k, p, e, [a for a in sorted(F, reverse=True) if p <= a < e])); p = e
        return out
    word = {(k, a + (2 if f[0] == 3 else 0)): a for k in fx for a, f in fx[k].items() if f[0] in (2, 3)}
    body = {k: len(b) for k, (_, _, _, b) in enumerate(segs, 1) if not isinstance(b, int)}
    usual = [r for k in body for r in cut(k, 0, body[k])]; order = [w for w in order or () if w in word]; known = set(order)
    if [(k, a) for k, _, _, L in usual for a in L if (k, a + (2 if fx[k][a][0] == 3 else 0)) in known] == [(k, word[k, a]) for k, a in order]: return usual
    rank = {w: n for n, w in enumerate(sorted(known))}; runs = []
    for w in order:
        r = runs[-1] if runs else None
        if r and r[0] == w[0] and rank[w] in (min(map(rank.get, r[1])) - 1, max(map(rank.get, r[1])) + 1) and max(w[1], *(a for _, a in r[1])) - min(w[1], *(a for _, a in r[1])) < 1000: r[1].append(w)
        else: runs.append((w[0], [w]))
    out = []
    for k, L in runs:
        L = [word[w] for w in L]; p, e = min(L), max(a + SIZE[fx[k][a][0]] for a in L); out.append((k, p, e, L + [a for a in sorted(fx[k]) if p <= a < e and a not in L]))
    for k in body:
        p = 0
        for a, e in sorted((r[1], r[2]) for r in out if r[0] == k) + [(body[k], body[k])]:
            if p < a: out += cut(k, p, a)
            p = e
    return out


def write(title, segs, groups, ext, pubs, fx, order=None, borland=False):
    """segs: [(align, name, class, bytes or a length)]; groups: [(name, [segment, ...])]; pubs:
    [(group, segment, [(name, offset)])]; fx: {segment: {offset: (loc, segment-relative, frame, target)}}.
    Segments, groups and externals are numbered from 1. order: records(). borland: the compiler's comment A1h ("TD8"),
    by which the linker takes a far address of an overlaid file's own function to its entry in the stub, from both halves"""
    lnames = ['']
    def L(n):
        if n not in lnames: lnames.append(n)
        return lnames.index(n) + 1                      # the empty name is the first
    for _, n, c, _ in segs: L(n); L(c)
    for n, _ in groups: L(n)
    size = lambda b: b if isinstance(b, int) else getattr(b, 'length', len(b)); out = [make_record(0x80, nm(title)), *([make_record(0x88, b'\x00\xA1\x01TD8')] if borland else []), make_record(0x96, b''.join(nm(n) for n in lnames))]
    for align, n, c, b in segs: out.append(make_record(0x98, bytes([align << 5 | 2 << 2]) + struct.pack('<H', size(b)) + bytes([L(n), L(c), 1])))
    for n, m in groups: out.append(make_record(0x9A, bytes([L(n)]) + b''.join(bytes([0xFF, k]) for k in m)))
    for k in range(0, len(ext), 20): out.append(make_record(0x8C, b''.join(nm(n) + b'\0' for n in ext[k:k + 20])))
    for grp, seg, lst in pubs:
        for k in range(0, len(lst), 20): out.append(make_record(0x90, bytes([grp, seg]) + b''.join(nm(n) + struct.pack('<HB', a, 0) for n, a in lst[k:k + 20])))
    for k, p, e, L in records(segs, fx, order):
        F = fx.get(k, {}); out.append(make_record(0xA0, bytes([k]) + struct.pack('<H', p) + bytes(segs[k - 1][3][p:e]))); body = b''
        for a in L:
            loc, rel, fr, t = F[a]; o = a - p
            body += bytes([0x80 | (0x40 if rel else 0) | loc << 2 | o >> 8, o & 0xFF, fr[0] << 4 | 4 | t[0]])
            if fr[1] is not None: body += index(fr[1])
            body += index(t[1])
            if len(body) > 900: out.append(make_record(0x9C, body)); body = b''
        if body: out.append(make_record(0x9C, body))
    return b''.join(out + [make_record(0x8A, b'\0')])


def alone(objb, name):
    """the object with one function of its code, for a model where each file has a code segment of its
    own: there a call to a function of the same file is other bytes than one to another file, so the C
    has to define that function too, as an empty stand-in. What the function says of another of the
    file becomes a reference to an external, as it is for the EXE: `push cs; call near` a self-relative one"""
    from iced_x86 import Decoder, FlowControl, OpKind
    o = omffix.fixups(objb); code = next(i for i, g in enumerate(o['segs']) if g and g[1] == 'CODE'); text = o['data'][code]
    pubs = sorted((a, n) for n, (g, a) in o['pubs'].items() if g == code); lo = next((a for a, n in pubs if n == name), None)
    if lo is None: raise ValueError(f'no function {name} in the object')
    hi = next((a for a, n in pubs if a > lo), len(text)); at = {a: n for a, n in pubs}; ext = [n for n in o['ext'][1:]]
    def E(n):
        if n not in ext: ext.append(n)
        return 2, ext.index(n) + 1
    fx = {k: {} for k in range(1, len(o['segs']))}; body = bytearray(text[lo:hi]); W = lambda b, a: struct.unpack_from('<H', b, a)[0]
    for f in o['fixups']:
        k, a, t = f['seg'], f['off'], f['target']; b = o['data'][k]
        if k == code:
            if not lo <= a < hi: continue
            a -= lo; b = body
        if t == (0, code) and f['loc'] in (1, 3, 5):
            v = (W(b, a) + f['disp']) & 0xFFFF
            if lo <= v < hi: struct.pack_into('<H', b, a, v - lo)
            elif v in at: t = E(at[v]); struct.pack_into('<H', b, a, 0)
            else: raise ValueError(f'+{a:X}: a reference to +{v:X}, where no function begins')
        elif f['disp']: struct.pack_into('<H', b, a, (W(b, a) + f['disp']) & 0xFFFF)
        fx[k][a] = (f['loc'], f['rel'], f['frame'], t)
    for i in Decoder(16, bytes(body), ip=lo):
        if i.flow_control != FlowControl.CALL or i.op0_kind != OpKind.NEAR_BRANCH16 or i.ip - lo + 1 in fx[code] or lo <= i.near_branch_target < hi: continue
        if i.near_branch_target not in at: raise ValueError(f'+{i.ip - lo:X}: a call to +{i.near_branch_target:X}, where no function begins')
        fx[code][i.ip - lo + 1] = (1, False, (5, None), E(at[i.near_branch_target])); struct.pack_into('<H', body, i.ip - lo + 1, 0)
    segs = [({'CODE': 1, 'FAR_DATA': 3}.get(c, 2), n, c, (body if k == code else bytes(o['data'][k]) if c == 'DATA' or c == 'FAR_DATA' else ln)) for k, (n, c, ln) in enumerate(o['segs'][1:], 1)]
    by = {}
    for n, (g, a) in o['pubs'].items():
        if g != code: by.setdefault(g, []).append((n, a))
    grouped = {k for g in o['groups'][1:] for k in g[1]}
    return write('ALONE.C', segs, o['groups'][1:], ext, [(0, code, [(name, 0)])] + [(int(g in grouped), g, L) for g, L in sorted(by.items())], fx)

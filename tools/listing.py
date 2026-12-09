"""Read an IDA Pro listing (.asm) that names its labels by linear address (sub_1A2B4, loc_...,
byte_..., the default when IDA has no names to give), with no address column: where every
instruction and data item is, which labels start procs, and which bytes IDA left as data.

    python3 tools/listing.py [--config PATH] [--summary]

The listing's header gives IDA's load base ("Base Address: 1000h": a label sub_1A2B4 is load-
relative linear 0xA2B4). A segment starts at the program's known paragraph (relocated values,
the entry's and the stack's segment, DGROUP) at or below its first address-named label; from
there the reader walks the lines, each instruction as long as it decodes from the EXE, each
db/dw/dd as long as its operands, `align N` to the next multiple, and re-anchors at every
address-named label (a disagreement is counted and reported: the walk then trusts the label).

Imported: walk(cfg) returns a Listing with
    segments  [(name, class, linear start, linear end)]
    code      {linear: length} of each instruction IDA lists
    data      [(linear, size, text)] of each data item
    procs     {linear: name} of each `NAME proc`
    labels    {linear: name} of each address-named or other label it could place
    aligns    {linear: size} of each `align` gap
All addresses are load-relative linear (image offsets)."""
import os, re, sys, struct
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config

ADDR_NAME = re.compile(r'^(?:sub|loc|locret|byte|word|dword|qword|fword|tbyte|off|unk|asc|stru|algn|'
                       r'flt|dbl|seg|j_sub|nullsub_?)_([0-9A-F]{4,})$')


def data_size(kind, body):
    """Bytes in an IDA db/dw/dd/dq/dt operand list, or None if it can't be parsed."""
    unit = {'db': 1, 'dw': 2, 'dd': 4, 'df': 6, 'dq': 8, 'dt': 10}[kind]
    body = body.split(';')[0].strip()
    items = []; cur = ''; q = None; depth = 0
    for ch in body:
        if q:
            cur += ch
            if ch == q: q = None
        elif ch in '\'"': q = ch; cur += ch
        elif ch == '(': depth += 1; cur += ch
        elif ch == ')': depth -= 1; cur += ch
        elif ch == ',' and depth == 0: items.append(cur.strip()); cur = ''
        else: cur += ch
    if cur.strip(): items.append(cur.strip())
    n = 0
    for it in items:
        m = re.match(r'^([0-9A-F]+h?|\d+)\s+dup\s*\((.*)\)$', it, re.I)
        if m:
            c = m.group(1); c = int(c[:-1], 16) if c.lower().endswith('h') else int(c)
            inner = data_size(kind, m.group(2))
            if inner is None: return None
            n += c * inner
        elif it[:1] in '\'"' and kind == 'db':
            n += len(it[1:-1].replace(it[0] * 2, it[0]))
        elif it:
            n += unit
    return n


class Listing:
    pass


def load_base(path):
    for l in open(path, encoding='latin1'):
        m = re.search(r'Base Address:\s*([0-9A-F]+)h', l)
        if m: return int(m.group(1), 16) * 16
        if re.match(r'^\w+\s+segment\b', l): break
    return 0


def known_paragraphs(cfg):
    e = cfg.exe; w = lambda i: struct.unpack_from('<H', e, i)[0]
    hdr = w(8) * 16
    out = {w(0x16), w(0x0E)}
    if cfg.dgroup_para is not None: out.add(cfg.dgroup_para)
    for i in range(w(6)):
        o, sg = struct.unpack_from('<HH', e, w(0x18) + 4 * i)
        out.add(w(hdr + sg * 16 + o))
    return sorted(out)


def walk(cfg):
    from iced_x86 import Decoder
    path = cfg.listing; e = cfg.exe
    hdr = struct.unpack_from('<H', e, 8)[0] * 16
    image = e[hdr:]
    base = load_base(path)
    paras = known_paragraphs(cfg)
    L = Listing(); L.segments = []; L.code = {}; L.data = []; L.procs = {}; L.labels = {}; L.aligns = {}
    L.mismatch = []; L.base = base
    lines = open(path, encoding='latin1').read().split('\n')
    # segments and their line ranges
    segs = []
    for k, l in enumerate(lines):
        m = re.match(r'^(\w+)\s+segment\s+(\w+)?\s*(\w+)?\s*(?:\'(\w*)\')?', l)
        if m and not l.lstrip().startswith(';'):
            segs.append([m.group(1), m.group(4) or '', k, None])
        m = re.match(r'^(\w+)\s+ends\b', l)
        if m and segs and segs[-1][0] == m.group(1): segs[-1][3] = k

    def addr(name):
        m = ADDR_NAME.match(name)
        if not m: return None
        v = int(m.group(1), 16) - base
        return v if 0 <= v < len(image) else None

    for name, cls, k0, k1 in segs:
        first = None
        for l in lines[k0 + 1:k1]:
            m = re.match(r'^(\w+)(?::|\s+(?:proc|label|db|dw|dd|df|dq|dt)\b)', l)
            if m and addr(m.group(1)) is not None: first = addr(m.group(1)); break
        if first is None: continue
        start = max(p for p in paras if p * 16 <= first) * 16
        cur = start
        for l in lines[k0 + 1:k1]:
            s = l.split(';')[0].rstrip()
            if not s.strip(): continue
            m = re.match(r'^(\w+):', s)
            if m:
                a = addr(m.group(1))
                if a is not None:
                    if cur is not None and a != cur: L.mismatch.append((name, m.group(1), cur, a))
                    cur = a
                if cur is not None: L.labels.setdefault(cur, m.group(1))
                s = s[m.end():].strip()
                if not s: continue
            m = re.match(r'^(\S+)\s+(proc|endp|label)\b', s.strip())
            if m:
                a = addr(m.group(1))
                if m.group(2) in ('proc', 'label'):
                    if a is not None:
                        if cur is not None and a != cur: L.mismatch.append((name, m.group(1), cur, a))
                        cur = a
                    if cur is not None:
                        if m.group(2) == 'proc': L.procs[cur] = m.group(1)
                        L.labels.setdefault(cur, m.group(1))
                continue
            m = re.match(r'^(?:(\S+)\s+)?(db|dw|dd|df|dq|dt)\s+(.*)$', s.strip())
            if m:
                if m.group(1):
                    a = addr(m.group(1))
                    if a is not None:
                        if cur is not None and a != cur: L.mismatch.append((name, m.group(1), cur, a))
                        cur = a
                    if cur is not None: L.labels.setdefault(cur, m.group(1))
                n = data_size(m.group(2), m.group(3))
                if n is None or cur is None: cur = None; continue
                L.data.append((cur, n, s.strip())); cur += n
                continue
            w = s.split()
            if not w or w[0] in ('assume', 'public', 'extrn', 'org', 'include', 'end') or '=' in w[:2] or \
                    (len(w) > 1 and w[1] in ('equ', '=', 'struc', 'ends', 'segment', 'macro', 'endm', 'record')):
                continue
            if w[0].startswith('.'): continue
            if w[0] == 'align':
                if cur is not None:
                    a = int(w[1][:-1], 16) if w[1].lower().endswith('h') else int(w[1])
                    nxt = (cur + a - 1) // a * a
                    if nxt > cur: L.aligns[cur] = nxt - cur
                    cur = nxt
                continue
            if cur is None: continue
            i = next(iter(Decoder(16, image[cur:cur + 16], ip=cur)))
            L.code[cur] = i.len
            cur += i.len
        L.segments.append((name, cls, start, cur if cur is not None else start))
    return L


def main(argv):
    path, a = config.pop_config(argv)
    cfg = config.load(path)
    L = walk(cfg)
    for n, c, s, e in L.segments:
        print(f'{n:10} {c:6} {s:05X}-{e:05X}')
    print(f'{len(L.code)} instructions, {len(L.data)} data items, {len(L.procs)} procs, '
          f'{len(L.mismatch)} label disagreements')
    for m in L.mismatch[:20]: print('  disagreement:', m[0], m[1], f'walk {m[2]:05X}', f'label {m[3]:05X}')


if __name__ == '__main__':
    main(sys.argv[1:])

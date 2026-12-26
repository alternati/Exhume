"""An EXE with overlays, laid out as the same program with none: for the tools of the stage exe2c, which read one image.

TLINK /o keeps an overlaid segment's code out of the image, in the FBOV block behind it, and puts in the image a stub of
class STUBSEG with an entry for each of its public functions (profiles/borland-tc101/linker.md). What refers to such a
function refers to its entry in the stub; the code of an overlay names a segment by its place in the linker's table of
segments (8 bytes an entry) and not by a paragraph, and its fixups are a list of words behind its code; and a far call to a
function of the same overlay is rewritten `nop; push cs; call near`.

flat() undoes each of these, and nothing else:
  - the code of every overlay goes into the image, each at a paragraph of its own: behind the last segment of code in the
    stubs' order, or in front of the root's segment that its file was linked before, when that is known (`before`); what was
    behind moves up by whole paragraphs, and every relocated word that names a paragraph there with it;
  - a word of an overlay that its list of fixups names becomes the paragraph its table entry has, relocated as any other;
  - a far address of a stub's entry (paragraph of the stub, 20h + 5k) becomes the far address of the function: the overlay's
    new paragraph and the offset the entry holds;
  - `nop; push cs; call near` in an overlay becomes the far call it was.
The stubs, the manager and its tables stay where they are: bytes that the link gives again."""
import struct

w16 = lambda b, a: struct.unpack_from('<H', b, a)[0]


def facts(e):
    """(header size, end of the image in the file, [(paragraph, end, flags, start)] of the linker's table), or None"""
    hdr = w16(e, 8) * 16; end = (w16(e, 4) - 1) * 512 + w16(e, 2) if w16(e, 2) else w16(e, 4) * 512
    if e[end:end + 4] != b'FBOV': return None
    tab, n = struct.unpack_from('<II', e, end + 8)
    return hdr, end, [struct.unpack_from('<4H', e, tab + 8 * i) for i in range(n)]


def stubs(e):
    """[(the stub's paragraph, where its code is in the file, bytes of code, bytes of fixups, [offset of each entry])]"""
    f = facts(e); out = []
    for p, _, flags, _ in f[2] if f else ():
        a = f[0] + p * 16
        if flags != 3 or e[a:a + 2] != b'\xCD\x3F': continue
        code, fix, n = struct.unpack_from('<3H', e, a + 8); out.append((p, f[1] + 16 + struct.unpack_from('<I', e, a + 4)[0], code, fix, [w16(e, a + 0x20 + 5 * k + 2) for k in range(n)]))
    return out


def stamp(e):
    """(where in the file, the EXE's name, (day, month, year)) of what TLINK writes behind its table of segments for the manager
    (`__EXENAME__`, 12 bytes, and `__EXEDATE__`): the name it was given for the EXE, and the day of the link"""
    f = facts(e); a = struct.unpack_from('<I', e, f[1] + 8)[0] + 8 * len(f[2]); n = e[a:a + 12].split(b'\0')[0].decode('latin1')
    return a, n, struct.unpack_from('<BBH', e, a + 12)


def own_calls(code):
    """where `nop; push cs; call near` stands as instructions in an overlay's code, with a target inside it"""
    from iced_x86 import Decoder, Mnemonic
    at = {i for i in range(len(code) - 5) if code[i:i + 3] == b'\x90\x0E\xE8'}; out = []
    if not at: return out
    L = list(Decoder(16, bytes(code), ip=0)); starts = {i.ip: k for k, i in enumerate(L)}
    for a in sorted(at):
        k = starts.get(a)
        if k is None or k + 2 >= len(L) or L[k].mnemonic != Mnemonic.NOP or L[k + 2].mnemonic != Mnemonic.CALL: continue
        t = (a + 5 + struct.unpack_from('<h', code, a + 3)[0]) & 0xFFFF
        if t < len(code): out.append((a, t))
    return out


def flat(e, before=None):
    """(the EXE laid out with its overlays inside the image, facts) or None if it has none. `before`: for each overlay, where a
    segment of the root's code begins (image address) that its code goes in front of, or None for behind them all. facts: at
    (where the code went in when all is behind), moved (paragraphs in all), cuts [(image address as it was, bytes put in there)],
    before (as given), empty (where a segment of the root's code with no byte is, as laid out), overlays [(stub's paragraph as it was, new paragraph, bytes of code, where the code was in the file,
    entries)], left (references to a stub's entry in a form that was not turned back: [image address])"""
    f = facts(e); S = stubs(e)
    if not f or not S: return None
    hdr, end, table = f; img = bytearray(e[hdr:end]); sp = {s[0] for s in S}; tab = struct.unpack_from('<I', e, end + 8)[0] - hdr; own = range(tab, tab + 8 * len(table))
    # behind the last segment of code: the first entry of the table that is no code
    B = next(p for p, _, flags, _ in table if flags != 1 and p) * 16
    code = sorted({p * 16 + st for p, _, flags, st in table if flags == 1 and p * 16 + st < B})
    before = [x if x in code else None for x in before] if before else [None] * len(S)
    if len(before) != len(S): before = [None] * len(S)
    # what goes in at a place: zeros up to a paragraph, each overlay at one, and as many zeros as keep what follows at its offset
    Q = {}; cuts = []; blocks = {}; done = 0
    for X in sorted({x if x is not None else B for x in before}):
        body = bytearray(-X % 16)
        for (p, off, n, nf, ents), x in zip(S, before):
            if (x if x is not None else B) == X: Q[p] = (X + done + len(body)) // 16; body += e[off:off + n] + bytes(-n % 16)
        body += bytes(X % 16); cuts.append((X, len(body))); blocks[X] = bytes(body); done += len(body)
    D = done // 16; mv = lambda a: a + sum(n for x, n in cuts if x <= a)
    # a paragraph names a segment, which moves with where its bytes begin
    begins = {}
    for p, _, flags, st in table: begins.setdefault(p, set()).add(p * 16 + st if flags == 1 else p * 16)
    if any(len({mv(a) - a for a in v}) > 1 for v in begins.values()): return flat(e) if any(x is not None for x in before) else None
    up = lambda v: v + (mv(min(begins.get(v, (v * 16,)))) - min(begins.get(v, (v * 16,)))) // 16
    rel = {}                                              # {image address as it was (or ('o', stub, offset)): paragraph}
    for i in range(w16(e, 6)):
        o, s = struct.unpack_from('<HH', e, w16(e, 0x18) + 4 * i); rel[s * 16 + o] = w16(img, s * 16 + o)
    new = bytearray(); last = 0
    for X, n in cuts: new += img[last:X] + blocks[X]; last = X
    new += img[last:]; out = {}; left = []

    def entry(p, o):
        """the function behind the entry at offset o of the stub p: (new paragraph, its offset), or None"""
        k, r = divmod(o - 0x20, 5); ents = next(s[4] for s in S if s[0] == p)
        return (Q[p], ents[k]) if o >= 0x20 and not r and k < len(ents) else None

    def far(a, v):
        """the relocated word at a of the new image names the stub v: find the offset that goes with it, and turn both"""
        for where in (a - 2,                                                           # a far pointer: call, jmp, dd
                      a - 6 if new[a - 4:a - 2] == b'\xC7\x06' and new[a - 10:a - 8] == b'\xC7\x06' and w16(new, a - 8) + 2 == w16(new, a - 2) else None,   # mov word ptr [m],off; mov word ptr [m+2],seg
                      a + 4 if new[a - 1] == 0xB8 and new[a + 2:a + 4] == b'\x50\xB8' else None,                      # mov ax,seg; push ax; mov ax,off
                      a + 3 if new[a - 1] == 0xBA and new[a + 2] == 0xB8 else None):                                  # mov dx,seg; mov ax,off
            t = entry(v, w16(new, where)) if where is not None and 0 <= where < len(new) - 1 else None
            if t: struct.pack_into('<H', new, where, t[1]); return t[0]
        left.append(a); return up(v)

    todo = [(mv(a), v) for a, v in sorted(rel.items())]; keep = {mv(a) for a in rel if a in own}            # the table's own paragraphs are the manager's
    for p, off, n, nf, ents in S:
        at = Q[p] * 16
        for k in range(nf // 2):
            o = w16(e, off + n + 2 * k); t = w16(new, at + o)
            if t % 8 or t // 8 >= len(table): left.append(at + o); continue
            todo.append((at + o, table[t // 8][0]))
        for a, t in own_calls(new[at:at + n]):
            new[at + a] = 0x9A; struct.pack_into('<HH', new, at + a + 1, t, Q[p]); out[at + a + 3] = Q[p]
    for a, v in todo:
        v = far(a, v) if v in sp and a not in keep else up(v); struct.pack_into('<H', new, a, v); out[a] = v
    # the header again: the relocations, the sizes, the stack
    items = sorted(out); n = len(items); h = -(-(0x1E + 4 * n) // 512) * 512; head = bytearray(h); head[:0x1E] = e[:0x1E]; size = h + len(new)
    struct.pack_into('<HHHH', head, 2, size % 512, -(-size // 512), n, h // 16); struct.pack_into('<H', head, 0x0E, up(w16(e, 0x0E))); struct.pack_into('<H', head, 0x18, 0x1E)
    for k, a in enumerate(items): struct.pack_into('<HH', head, 0x1E + 4 * k, a & 15, a >> 4)
    # a segment of code with no byte has a row in the table all the same: a file of the root's that the link had, where it was
    empty = [mv(p * 16 + st) for k, (p, en, flags, st) in enumerate(table) if k and flags == 1 and en == st and p * 16 + st < B]
    return bytes(head + new), dict(at=B, moved=D, cuts=cuts, before=before, empty=empty, overlays=[(p, Q[p], n, off, ents) for p, off, n, nf, ents in S], left=left)


def to(facts, a):
    """where the image address a of the EXE is in the laid out one (not for the overlays' own code)"""
    return a + sum(n for x, n in facts['cuts'] if x <= a)

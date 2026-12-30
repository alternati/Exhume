"""Is the EXE's table of relocations the linker's, for tools/exeobj.py? TLINK's says two things besides which words are relocated:

- **the paragraph** that it writes a place with is that of the segment the place is in, which shows segments that nothing names
  (handcode.holders)
- **its order** is the one in which the linker met the words: object by object in the order of the link, an object's code before its data
  (filedata.relocated, linkparts.order)

An EXE that was packed and unpacked has the same words, and a table that the unpacker wrote: with offsets of 0 to 15, or of a whole 64 KB, or
all under a few paragraphs; sorted, or in the linker's order within each 64 KB, or as it was. None of that says so. So each of the two is believed only
when nothing denies it and something confirms it, out of what the EXE says elsewhere:

- the paragraphs. The start-up lies in the first segment, so its places have paragraph 0. A relocated word is the paragraph where a segment begins
  (or a group), so no place has a paragraph below the last of these that begins before it. And what confirms them is a place given by such a paragraph, not the
  first, with more than 15 behind it: an entry that is only the place divided has never more, and one made of 64 KB, or of a paragraph that was chosen for its place
  alone, meets a segment that begins between
- the order. The start-up is the first object, with its places as they are in C0x.OBJ, the files' segments come in the order of the image, and the library's modules are behind all
  files, their data's pointers too. Confirmed is an order in which an address comes before a lower one that is of a later object

A table that says too little for this, as that of a small program can, is not used either: with it less is known, and nothing wrong."""
import bisect, struct
import fixups as omffix, omf

W = lambda b, a: struct.unpack_from('<H', b, a)[0]


def unread(e):
    """why the table of the EXE e can not be used at all, in words, or None"""
    n, at, head, last, pages = W(e, 6), W(e, 24), W(e, 8) * 16, W(e, 2), W(e, 4); size = min((pages - 1) * 512 + last if last else pages * 512, len(e)) - head
    if at + 4 * n > len(e): return f'its header says that its table of {n} relocations is at {at:X}, and the file ends before: it is cut, or a tool has written it wrong'
    if not n: return 'it has no relocations, and a program of Turbo C++ 1.01 has some in its start-up. It is still packed, or the tool that unpacked it has lost them: unpack it with another'
    out = sum(g * 16 + o + 2 > size for o, g in struct.iter_unpack('<HH', e[at:at + 4 * n]))
    return f'{out} of its {n} relocations are of places behind the end of its image, which has {size} bytes: the file is cut, or the tool that unpacked it has written it wrong' if out else None


class Table:
    """places: the relocated places in the table's order; frames, order: is each the linker's? why: {'frames' or 'order': what denies it, or what is missing};
    denied: which of the two something denies, so that some other tool wrote the table"""
    def __init__(s, P):
        e = P.cfg.exe; at = W(e, 24); s.rows = [(g * 16 + o, g) for o, g in struct.iter_unpack('<HH', e[at:at + 4 * W(e, 6)])]; s.places = [a for a, _ in s.rows]; s.why = {}; s.denied = set(); said = (W(e, 4) - 1) * 512 + W(e, 2) if W(e, 2) else W(e, 4) * 512; s.cut = max(0, said - len(e))          # bytes that the header says and the file has not
        b = open(P.r.lib_file(f'C0{P.model.upper()}.OBJ'), 'rb').read(); d = omf.module_masked(b)[2]; k = max(d, key=lambda k: len(d[k])); s.start = len(d[k])          # how much of the image is the start-up's code
        s.first = [f['off'] + 2 * (f['loc'] == 3) for f in omffix.fixups(b)['fixups'] if f['seg'] == k and f['loc'] in (2, 3)]          # its relocated places, as its object has them
        # the header that TLINK writes: whole pages of 512 bytes, the table at 3Eh, and its own mark behind the fourteen words. In another the length of the image can be another tool's too: whole
        # paragraphs, with zeros that the program does not have
        s.header = at == 0x3E and W(e, 8) % 32 == 0 and e[0x1C:0x1F] == b'\1\0\xFB'; end = P.r.end - P.r.hdr; zeros = 0
        while zeros < min(end, 511) and not P.image[end - 1 - zeros]: zeros += 1
        s.padded = zeros if not s.header and end % 16 == 0 and not P.flat else 0                   # so many of the image's last bytes can be such ones
        s.length = end - (s.padded if s.padded < 511 else 0)                       # how long the image is without them (nothing fills up a page and more)
        s.frames = s._frames(P); s.order = s.shown = False; s.why['order'] = 'not asked'

    def no(s, what, why): s.why[what] = why; s.denied.add(what); return False

    def _frames(s, P):
        """do the paragraphs say which segment a place is in?"""
        named = sorted({v for v in P.r.rel.values() if v}); known = set(named)
        for a, p in s.rows:
            if a < s.start and p: return s.no('frames', f'the start-up\'s place {a:04X} is given by the paragraph {p:04X}, and not by its segment\'s')
            k = bisect.bisect_left(named, (a - 14) >> 4 if a > 14 else 0)              # (the last named one that must have begun at a)
            if k and named[k - 1] > p: return s.no('frames', f'the place {a:04X} is given by the paragraph {p:04X}, and the segment at {named[k - 1]:04X} begins before it')
        if not any(p in known and a - p * 16 > 15 for a, p in s.rows): s.why['frames'] = 'no place is given by the paragraph of a segment that something names'; return False
        return True

    def unknown(s, P):
        """what is not known of the program for want of the linker's table and header, in words; [] where the table can be the linker's. (With overlays the EXE
        that is read has a table of the stage's own)"""
        if P.flat: return []
        out = []; cut = [f'The header of the EXE says {s.cut} bytes more than the file has: either the file is cut, and its last data are missing, or a tool has written the header wrong.'] if s.cut else []
        if s.header and not s.denied: return cut
        if P.far_code and not s.frames: out.append('- a file, hand-written or in C, that nothing outside it calls or names: if there is one, it is taken for a part of the one in front, which is then no file that is right as a whole')
        if not s.order: out.append('- the order in which the linker met the files\' code and data: where a file\'s data begin rests on its strings and on who uses its variables, and nothing shows a copied file to be really two')
        if P.huge and getattr(P, 'far_common', None): out.append('- how long the last far variable is: the header says how much memory the program asks for, and an unpacker can have written that too')
        if P.huge and s.padded > 1: out.append('- where the image of the program ends: it has zeros up to a paragraph, and a last variable or array can have some of them')
        what = f'table of relocations is not the linker\'s, as in an EXE that was packed and unpacked: {"; ".join(s.why[k] for k in sorted(s.denied))}' if s.denied else 'header is not the linker\'s, as in an EXE that was packed and unpacked'
        return ([f'The {what}. So this is not known:', *out] if out else []) + cut

    def ordered(s, P):
        """does the order say which object a place is of? To be asked when the segments and the library's modules are known"""
        L = s.places; s.why.pop('order', None); s.denied.discard('order'); s.order = s.shown = False
        if L[:len(s.first)] != s.first: return s.no('order', 'it does not begin with the places of the start-up as its object has them')
        if L == sorted(L): s.why['order'] = 'it is sorted by address'; return False
        S = P.segments if P.far_code else [(0, 0)]; paras = [p for _, p in S]; last = len(S) + 1; spans = [x for x in P.libspans if x[0]]; begins = [a for a, _ in spans]; end = max([b for _, b in spans], default=0); code = []; seen = set()
        for a in L:
            v = a - P.dg; k = bisect.bisect_right(begins, a) - 1
            if a < s.start: w = 0
            elif k >= 0 and a < spans[k][1]: w = last
            elif P.c0_data <= v < P.lib_data: w = 'data'
            elif a < P.text_end and P.far_code:
                k = bisect.bisect_right(paras, a >> 4) - 1; w = k if k and a - paras[k] * 16 > 14 else None       # (nearer to its paragraph it can be of the file in front)
            elif a < P.text_end and a < min(begins, default=0): w = 1
            else: w = None
            if w is None: continue
            if w == 'data' and last in seen: return s.no('order', f'the place {a:04X}, of a file\'s data, stands behind the library\'s code')
            if w != 'data' and code and w < code[-1][0]: return s.no('order', f'the place {a:04X} stands behind {code[-1][1]:04X}, which is of a later object')
            seen.add(w)
            if w != 'data': code.append((w, a))
        s.order = True; s.shown = any(x > y for x, y in zip(L, L[1:]) if x >= P.dg > y) or any(a > b for (w, a), (z, b) in zip(code, code[1:]) if z > w)
        if not s.shown: s.why['order'] = 'nothing of an earlier object lies behind something of a later one'
        return True

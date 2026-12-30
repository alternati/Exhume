"""An EXE as tools that unpack leave it: the same program and the same relocated words, and another table of them and another header. No such tool is
needed: rewrite() writes the forms that are known, and some that could be."""
import struct

# {name: (the order of the places, how an entry is written, what the header is like)}
# order: `up` by address, `linker` as it was, `banks` the linker's in each 64 KB, `down`; form: `near` offsets of 0 to 15, `banks` of a whole 64 KB, `few` under a few
# paragraphs; header: `linker` as it was, `tight` no more paragraphs than it needs, the image filled up to a paragraph, `page` to 512 bytes, `loose` whole pages and more memory
FORMS = dict(near=('up', 'near', 'tight'), banks=('up', 'banks', 'loose'), kept=('banks', 'banks', 'tight'), few=('up', 'few', 'tight'), moved=('linker', 'near', 'linker'), down=('down', 'near', 'linker'), page=('up', 'near', 'page'))


def entries(places, form):
    if form == 'near': return [(a & 15, a >> 4) for a in places]
    if form == 'banks': return [(a & 0xFFFF, a >> 16 << 12) for a in places]
    out = []; p = 0
    for a in places:
        if a - p * 16 > 0x7FFF: p = a >> 4
        out.append((a - p * 16, p))
    return out


def rewrite(e, name):
    """the EXE e as FORMS[name] says"""
    order, form, header = FORMS[name]; h = list(struct.unpack_from('<14H', e)); size = h[4] * 16; end = h[2] * 512 - (-h[1] % 512); image = e[size:end]
    places = [s * 16 + o for o, s in struct.iter_unpack('<HH', e[h[12]:h[12] + 4 * h[3]])]
    new = entries({'up': sorted(places), 'linker': places, 'banks': sorted(places, key=lambda a: a >> 16), 'down': sorted(places, reverse=True)}[order], form); gap = b''
    if header == 'linker': gap = e[28:h[12]]
    else:
        step = 512 if header == 'loose' else 16; h[12] = 28; size = -(-(28 + 4 * len(new)) // step) * step
        if header != 'loose': image += bytes(-len(image) % (16 if header == 'tight' else 512)); gap = b'MARK'; h[12] = 32; size = -(-(32 + 4 * len(new)) // 16) * 16
        else: h[5] += 0x123; h[9] = 0x5A5A
    h[4] = size // 16; h[1] = (size + len(image)) % 512; h[2] = -(-(size + len(image)) // 512)
    b = struct.pack('<14H', *h) + gap + b''.join(struct.pack('<HH', *x) for x in new); return b + bytes(size - len(b)) + image + e[end:]

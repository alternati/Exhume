"""Which library modules are in the EXE, for tools/exeobj.py: mapsmall.py's search says where a block of a
module is found; this says which of them are the module.

- A module is where all its code is. mapsmall.py looks for a module's other blocks in the code too, and a
  `_BSS` of forty zeros is in any forty zeros.
- The emulator's library, or the one for a real 8087, is a library too. Its FPINIT comes before the others,
  and so does its part of `_DATA`."""
import os, re, struct
import omf

FLOAT = ('EMU.LIB', 'FP87.LIB')


def code_size(P, objb):
    """the length of the module's code"""
    return next((g[2] for g in omf.module_masked(objb)[1] if P.cfg.is_code_class(g[1]) and g[2]), None)


def floats(P):
    """the modules of the 8087's libraries, as library_modules() gives the others. They are looked for in the EXE as
    it is: FPINIT works with the emulator's interrupts, and the linker did not make them there"""
    out = []
    for lib in FLOAT:
        try: d = open(P.r.lib_file(lib), 'rb').read()
        except SystemExit: continue
        page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
        while p < len(d) and d[p] == 0x80:
            name, segs, blocks, masks, end = omf.module_masked(d, p)
            k = next((k for k, g in enumerate(segs, 1) if g[0] == '_TEXT' and g[2]), None)
            if k and k in blocks:
                pat = b''.join(b'.' if m else re.escape(blocks[k][i:i + 1]) for i, m in enumerate(masks[k]))
                hits = [m.start() for m in re.finditer(pat, P.r.image[:P.text_end], re.S)]
                if len(hits) == 1: out.append((hits[0], len(blocks[k]), f'{lib}:{name}', d[p:end]))
            p = ((end + page - 1) // page) * page
        if out: break
    return out


def found(P):
    """[(offset, size, FILE:MODULE, object)]"""
    L = list(P.r.library_modules())
    if 'blocks' not in P.rules: return L
    L = [m for m in L if code_size(P, m[3]) == m[1]]
    if 'emulator' in P.rules and P.fp: L = sorted(L + floats(P), key=lambda m: m[0])
    return L


def rising(L):
    """the longest run of L, with gaps, that never falls; of equal ones, the one that ends first"""
    best = []                                                    # for each place: (length, the place before)
    for k, x in enumerate(L):
        n, j = max(((best[j][0], -j) for j in range(k) if L[j] <= x), default=(0, 1)); best.append((n + 1, -j))
    if not L: return []
    k = max(range(len(L)), key=lambda k: (best[k][0], -k)); out = []
    while k >= 0: out.append(L[k]); k = best[k][1]
    return out[::-1]

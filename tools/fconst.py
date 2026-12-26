"""Floating constants in an object that has only part of its source file, for verify.py.

Turbo C++ keeps a source's floating constants in _DATA among its strings, where each is first used,
and one copy of equal ones for the whole file. A function compiled on its own has its own copy of
each; in the original program a constant some earlier function used first stands there, before the
function's own data. So the references into _DATA do not agree on one base, and the function is right.

settle() takes such a constant out of the parsed object (fixups.fixups' dict): what is left is the
_DATA the function added to its file, which verify.py then checks as ever, on one base. A constant is

- a place of _DATA that every reference reads whole and directly with an 8087 instruction, all with
  one size, with no public and no fixup in it, and nothing else of the object pointing into it
- a value the compiler puts there: a double that a float holds exactly is kept as a float, and 0
  and 1 are instructions
- in the EXE, the same bytes at the one address all its references have there; and that address is
  either the place the object gives it or before all the rest of the object's data

That is not enough: an element of an initialised array that something else in the program changes, or
a variable that another file sets, has the same bytes, and the C must not have a number there. What
shows it lies outside the function. constants.tsv, beside symbols.tsv, lists the places of the EXE
that nothing in the program can change (tools/exe2c.py writes it, from tools/exeobj.py's analysis:
one `DS:XXXX<tab>size` per line). A constant whose place is not in the list is a problem, also when
the bases agree. A line with a third column is a place that is a constant or a variable and nothing
says which (an array beside it could reach it): the constant is accepted, with a line that begins
with DOUBTFUL, and the function is no clean match. In a project without the list nothing is taken out: bases that agree are accepted
as before, with a line that says how many constants nothing vouches for, and bases that disagree
stay a problem."""
import os, struct
import tcfloat
from iced_x86 import Decoder, OpKind, Register

WIDTH = {0: 1, 1: 2, 2: 2, 3: 4, 4: 1, 5: 2}


def listed(cfg, para=None):
    """{DS offset: (size, why it is in doubt or '')} of constants.tsv, or None in a project without it. para: the
    paragraph of the file's own data segment (huge model), whose places the list has as `PPPP:XXXX`"""
    p = os.path.join(os.path.dirname(os.path.abspath(cfg.symbols)), 'constants.tsv')
    if not os.path.exists(p): return None
    rows = (l.rstrip('\n').split('\t') for l in open(p) if l.strip() and l[0] != '#')
    ds = 'DS' if para is None else f'{para:04X}'; return {int(r[0].split(':')[1], 16): (int(r[1]), r[2] if len(r) > 2 else '') for r in rows if r[0].split(':')[0] == ds}


def reads(code, rows, at):
    """bytes of the direct 8087 read whose displacement is the word at +at; 0: another instruction"""
    for _, _, start, length in rows:
        if not start <= at < start + length: continue
        d = Decoder(16, bytes(code[start:start + length]), ip=start)
        for i in d:
            if i.ip <= at < i.next_ip:
                o = d.get_constant_offsets(i)
                if not o.has_displacement or i.ip + o.displacement_offset != at: return 0
                direct = i.memory_base == i.memory_index == Register.NONE
                return tcfloat.read_size(i) if direct else 0
    return 0


def constants(o, code, datas, rows):
    """{offset in _DATA: (size, the fixups that read it)}"""
    word = lambda b, a: struct.unpack_from('<H', b, a)[0]
    data = o['data'][datas]; by = {}; other = set()
    for f in o['fixups']:
        if f['seg'] == datas: other.update(range(f['off'], f['off'] + WIDTH.get(f['loc'], 6)))
        if f['target'][0] == 0 and f['target'][1] == datas or f['target'][0] == 1:
            if f['loc'] == 2: continue
            a = (word(o['data'][f['seg']], f['off']) + f['disp']) & 0xFFFF
            n = reads(o['data'][code], rows, f['off']) if f['seg'] == code and f['loc'] in (1, 5) else 0
            by.setdefault(a, []).append((n, f))
    other |= {off for si, off in o['pubs'].values() if si == datas}
    out = {}
    for a, L in by.items():
        n = L[0][0]
        if not n or any(x != n for x, _ in L) or a + n > len(data): continue
        if other & set(range(a, a + n)) or any(a < b < a + n or b < a < b + max(x for x, _ in M) for b, M in by.items()): continue
        if tcfloat.small(bytes(data[a:a + n])): out[a] = (n, [f for _, f in L])
    return out


def settle(cfg, o, code, datas, rows, base, ds_file, problems, para=None):
    """o without the constants that stand earlier in the original's file; problems gets what is wrong"""
    if datas is None or code is None: return
    C = constants(o, code, datas, rows)
    if not C: return
    known = listed(cfg, para)
    if known is None: print(f'{len(C)} floating constants: no constants.tsv says that nothing changes them'); return
    exe = cfg.exe; word = lambda b, a: struct.unpack_from('<H', b, a)[0]; data = o['data'][datas]; at = {}
    for a, (n, L) in sorted(C.items()):
        v = {(word(exe, base + f['off'])) for f in L}; b = bytes(data[a:a + n])
        if len(v) > 1: problems.append(f'_DATA+{a:X}: one constant, but the EXE reads ' + ', '.join(f'DS:{x:X}' for x in sorted(v))); return
        at[a] = v = v.pop()
        if exe[ds_file + v:ds_file + v + n] != b: problems.append(f'_DATA+{a:X}: the constant is {b.hex()}, and the EXE has {exe[ds_file + v:ds_file + v + n].hex()} at DS:{v:X}'); return
        size, doubt = known.get(v, (0, ''))
        if size == n and doubt: print(f'DOUBTFUL _DATA+{a:X}: a constant of {n} bytes in the C; DS:{v:X} is one, or a variable: {doubt}')
        if size != n: problems.append(f'_DATA+{a:X}: a constant of {n} bytes in the C, but nothing says that DS:{v:X} never changes: a variable (constants.tsv)')
    # the rest of the data has one base: that of its first reference, or of the last constant
    rest = [((word(o['data'][code], f['off']) + f['disp']) & 0xFFFF, word(exe, base + f['off'])) for f in o['fixups']
            if f['seg'] == code and f['loc'] in (1, 5) and (f['target'][0] == 0 and f['target'][1] == datas or f['target'][0] == 1)]
    rest = [x for x in rest if x[0] not in C]
    a0, v0 = min(rest) if rest else max(at.items(), key=lambda x: x[1]); cut = []
    k = 0
    for a in sorted(x for x in C if x > a0):
        if at[a] != (v0 + a - a0 - k) & 0xFFFF: cut.append(a); k += C[a][0]
    k = 0
    for a in sorted((x for x in C if x < a0), reverse=True):
        if at[a] != (v0 - (a0 - a) + k) & 0xFFFF: cut.append(a); k += C[a][0]
    if not cut: return
    low = v0 - a0 + k                             # where the object's own data begins in the EXE
    for a in cut:
        if at[a] + C[a][0] > low: problems.append(f'_DATA+{a:X}: the constant is at DS:{at[a]:X}, neither in its place nor before the data of this function (DS:{low:X})')
    gone = lambda a: sum(C[c][0] for c in cut if c < a); drop = {id(f) for c in cut for f in C[c][1]}
    out = []
    for f in o['fixups']:
        if id(f) in drop: continue
        f = dict(f)
        if f['loc'] != 2 and (f['target'][0] == 0 and f['target'][1] == datas or f['target'][0] == 1):
            f['disp'] -= gone((word(o['data'][f['seg']], f['off']) + f['disp']) & 0xFFFF)
        if f['seg'] == datas: f['off'] -= gone(f['off'])
        out.append(f)
    o['fixups'] = out; o['pubs'] = {n: (si, off - gone(off) if si == datas else off) for n, (si, off) in o['pubs'].items()}
    o['data'][datas] = bytearray(b for i, b in enumerate(data) if not any(c <= i < c + C[c][0] for c in cut))
    print(f'{len(C)} floating constants, {len(cut)} of them earlier in the file: ' + ', '.join(f'DS:{at[a]:X}' for a in sorted(cut)))

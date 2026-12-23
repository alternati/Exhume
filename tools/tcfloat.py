"""Floating point in a Borland EXE: the 8087 instructions the compiler wrote, back from what the linker
made of them, and which numbers in the data are constants of the source. Used by tools/exeobj.py.

The compiler writes each instruction of the 8087 as WAIT and the instruction, with a fixup to an absolute
name (tools/fpu.py). Linked with the emulator the two bytes at the fixup become INT 34h-3Dh:

    9B D8+n ..          CD 34+n ..        FIDRQQ on the first word
    9B 26 D8+n ..       CD 3C D8+n ..     FIERQQ (es:)
    9B 36 D8+n ..       CD 3C 58+n ..     FISRQQ (ss:), and FJSRQQ on the second word
    9B 2E D8+n ..       CD 3C 98+n ..     FICRQQ (cs:), and FJCRQQ
    9B 3E D8+n ..       CD 3C 18+n ..     FIARQQ (ds:), and FJARQQ
    90 9B               CD 3D             FIWRQQ (a wait before the 8086 uses the result)

With FP87.LIB the fixups add 0 and the bytes are the compiler's; the fixups are at the same places.
Only the start of an instruction is looked at: the same bytes inside another mean nothing."""
from cfunc import switch_table
from iced_x86 import Decoder, FlowControl as FC, OpKind, Code, Mnemonic as M, Register as R, MemorySize as MS

OVER = {0xD8: (0x26, 'FIERQQ', None), 0x58: (0x36, 'FISRQQ', 'FJSRQQ'), 0x98: (0x2E, 'FICRQQ', 'FJCRQQ'), 0x18: (0x3E, 'FIARQQ', 'FJARQQ')}
PREFIX = {0x26: 'FIERQQ', 0x36: 'FISRQQ', 0x2E: 'FICRQQ', 0x3E: 'FIARQQ'}
SECOND = {'FISRQQ': 'FJSRQQ', 'FICRQQ': 'FJCRQQ', 'FIARQQ': 'FJARQQ'}
READS = (M.FLD, M.FADD, M.FMUL, M.FCOM, M.FCOMP, M.FSUB, M.FSUBR, M.FDIV, M.FDIVR)


def at(b, p):
    """(the compiler's bytes, [(offset, name)] of the fixups) of an instruction of the 8087 linked at p, or None"""
    if p + 2 >= len(b): return None
    x, y, z = b[p], b[p + 1], b[p + 2]
    if x == 0xCD and 0x34 <= y <= 0x3B: return bytes((0x9B, y - 0x34 + 0xD8)), [(0, 'FIDRQQ')]
    if x == 0xCD and y == 0x3C and z & 0x18 == 0x18:
        pre, one, two = OVER[z & 0xF8]; return bytes((0x9B, pre, z & 7 | 0xD8)), [(0, one)] + ([(1, two)] if two else [])
    if x == 0xCD and y == 0x3D: return b'\x90\x9b', [(0, 'FIWRQQ')]
    if x == 0x9B and y & 0xF8 == 0xD8: return b'\x9b' + bytes((y,)), [(0, 'FIDRQQ')]
    if x == 0x9B and y in PREFIX and z & 0xF8 == 0xD8:
        one = PREFIX[y]; return bytes((x, y, z)), [(0, one)] + ([(1, SECOND[one])] if one in SECOND else [])
    if x == 0x90 and y == 0x9B: return b'\x90\x9b', [(0, 'FIWRQQ')]
    return None


def restore(image, seeds, end, target=None, origin=None):
    """image with the compiler's instructions, and {place: name} of their fixups, along the code reached
    from seeds below end. target(instruction): where a branch or call goes, for images past 64K.
    origin(place): where its code segment begins; with it the cases of a `switch` are followed too,
    which only its table names"""
    b = bytearray(image); fix = {}; seen = set(); ins = {}; todo = [p for p in seeds if 0 <= p < end]
    target = target or (lambda i: i.near_branch_target)
    while todo:
        p = todo.pop()
        while 0 <= p < end and p not in seen:
            seen.add(p); f = at(b, p)
            if f:
                raw, names = f; b[p:p + len(raw)] = raw
                for o, n in names: fix[p + o] = n
                if names[0][1] == 'FIWRQQ': p += 2; continue
                seen.add(p + 1); p += 1                     # the wait; then the instruction
            i = Decoder(16, bytes(b[p:p + 16]), ip=p).decode(); fc = i.flow_control
            if i.code == Code.INVALID: break
            ins[p] = i
            if fc in (FC.CONDITIONAL_BRANCH, FC.CALL) and i.op0_kind == OpKind.NEAR_BRANCH16: todo.append(target(i))
            elif fc == FC.CALL and i.op0_kind == OpKind.FAR_BRANCH16: todo.append(i.far_branch_selector * 16 + i.far_branch16)
            elif fc == FC.UNCONDITIONAL_BRANCH: p = target(i); continue
            elif fc == FC.INDIRECT_BRANCH and origin:
                got = switch_table(image, ins, i, origin(p)); todo += [t for t in got[1] if 0 <= t < end] if got else []; break
            elif fc in (FC.RETURN, FC.INDIRECT_BRANCH): break
            p = i.next_ip
    return bytes(b), fix


# ---------------------------------------------------------------- constants
def read_size(i):
    """the bytes an 8087 instruction reads as a floating number from memory; 0 when it is another"""
    if i.mnemonic not in READS or i.op_count < 1 or i.op_kind(i.op_count - 1) != OpKind.MEMORY: return 0
    return {MS.FLOAT32: 4, MS.FLOAT64: 8, MS.FLOAT80: 10}.get(i.memory_size, 0)


def small(b):
    """is it the form the compiler keeps a constant in, the smallest that holds it? It never writes 0
    or 1 in the data as an operand of a load, and a value that four bytes hold is not in eight"""
    import struct
    if len(b) == 4: return b not in (b'\0\0\0\0', b'\0\0\x80\x3f')
    if len(b) == 8:
        v = struct.unpack('<d', b)[0]
        try: return struct.unpack('<f', struct.pack('<f', v))[0] != v
        except OverflowError: return True
    return bool(b[0] | b[1] & 7)                          # the bits eight bytes have no place for


def constants(P):
    """{address: size} of the places of DGROUP that could be constants of a source: every instruction
    that has the address, or one inside it, is a read by the 8087 at that very place and of one size.
    Whether it is one, and not a variable that is only read, its neighbours tell (exeobj.split_data)"""
    inside = {}
    for r in P.refs:
        if r.space != 'data' or not P.user_data(r.val): continue
        ok = r.form == 'direct' and P.ins[r.ip].mnemonic in READS and r.size in (4, 8, 10)
        inside.setdefault(r.val, set()).add(r.size if ok else 0)
    for r in P.dref:
        if r.space == 'data': inside.setdefault(r.val, set()).add(0)
    places = sorted(inside); out = {}
    for k, v in enumerate(places):
        if len(inside[v]) != 1 or 0 in inside[v]: continue
        n = next(iter(inside[v]))
        if k + 1 < len(places) and places[k + 1] < v + n or 'smallest' in P.rules and not small(P.ds[v:v + n]): continue
        out[v] = n
    return out

"""The floating-point fixups of Borland's and Microsoft's 16-bit compilers (FIxRQQ, FJxRQQ).

A compiler writes every 8087 instruction as WAIT/ESC (9B D8..DF, a segment override before the
ESC where the operand needs one) and puts an extern fixup on it naming one of these absolute
symbols. Which values they get is decided by the link, not by the compiler (Turbo C++ 1.01's
-f and -f87 write the same object):

    emulator  EMU.LIB (Turbo C's default): the values below, which the linker adds to the
              instruction's bytes, turning WAIT/ESC into INT 34h-3Dh (the emulator's calls)
    8087      FP87.LIB (real 8087 instructions): every one is 0, and the bytes stay 9B D8..DF

The program's choice is `[toolchain] fpu` in exhume.toml ("emulator" by default). FI* fixups
add to a word (OMF location 1 or 5), FJ* to a byte (location 0, or 4 for the value's high
byte, after a segment override)."""

EMULATOR = {'FIDRQQ': 0x5C32, 'FIWRQQ': 0xA23D, 'FIERQQ': 0x1632, 'FICRQQ': 0x0E32,
            'FISRQQ': 0x0632, 'FIARQQ': 0xFE32, 'FJCRQQ': 0xC000, 'FJSRQQ': 0x8000,
            'FJARQQ': 0x4000}
MODES = {'emulator': EMULATOR, '8087': {n: 0 for n in EMULATOR}}
LIBRARY = {'emulator': 'the emulator (EMU.LIB)', '8087': 'real 8087 instructions (FP87.LIB)'}
NAMES = frozenset(EMULATOR)


def mode(cfg):
    m = str(getattr(cfg, 'fpu', 'emulator'))
    if m not in MODES:
        raise SystemExit(f'[toolchain] fpu = "{m}": must be one of {", ".join(MODES)}')
    return m


def added(loc, v):
    """What a fixup of location loc adds for a symbol of value v: (bytes it covers, amount)."""
    if loc in (1, 5): return 2, v & 0xFFFF
    if loc == 4: return 1, (v >> 8) & 0xFF
    if loc == 0: return 1, v & 0xFF
    return None


def apply(b, at, loc, v, disp=0):
    """Add symbol value v (and the fixup's displacement, for a word) into bytes b at at, as the
    linker does; return how many bytes it covered, or 0 for a location it never takes."""
    a = added(loc, v)
    if a is None: return 0
    n, amount = a
    if n == 2:
        w = (b[at] | b[at + 1] << 8) + amount + disp
        b[at] = w & 0xFF; b[at + 1] = w >> 8 & 0xFF
    else:
        b[at] = (b[at] + amount) & 0xFF
    return n

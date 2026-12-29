"""The large model (-ml) for tools/exeobj.py: what is different when each C file has a code segment of
its own. A mixin of exeobj.Program; with the other models its functions give what they always did.

Inside exeobj.py an address of code is linear (paragraph * 16 + offset), so that two files' offsets do
not collide. What the EXE says exactly, and small and compact do not:

- C0 and the library's modules share _TEXT, the first segment; each C file has its own, FILE_TEXT,
  byte-aligned: its paragraph is start >> 4, and its first function is at offset start & 15
- a call to another file is `call far` with a relocated segment, and so is the segment half of the
  address of another file's function. The relocated words name every file that something uses from
  outside, so the files' limits are known, not guessed
- a call to an earlier function of the same file is `push cs; call near`; to a later one, `call far`
  with the file's own segment. The address of a function of the same file goes with CS
- switch tables, and the `cs:` operands that read them, are offsets in the file's segment
- `near` data is as in compact: DS is DGROUP, a pointer to it is DS and an offset
- a `far` variable is a segment of its own (class FAR_DATA), in any model: its paragraph is a relocated
  word loaded in ES, and the operands through that ES have its offsets

The emulator of the 8087 has code segments too (EMU_PROG, E87_PROG): found in its library, and no
file's."""
import bisect, os, re, struct
import compiled, omf
from rulebook import N
from iced_x86 import Decoder, FlowControl as FC, Mnemonic as M, OpKind, Register as R, Code

NEAR = OpKind.NEAR_BRANCH16; FAR = OpKind.FAR_BRANCH16


class FarCode:
    far_code = False

    # ---------------------------------------------------------------- addresses
    def near(s, i):
        """where a near branch or call goes: in an image past 64K the instruction has 16 bits of it"""
        t = i.near_branch_target
        if not s.far_code: return t
        return t + min(((i.ip & ~0xFFFF) + k for k in (-0x10000, 0, 0x10000)), key=lambda b: abs(b + t - i.next_ip))

    def callee(s, i):
        """the function a direct call goes to; None for the ones that name none"""
        if i.flow_control != FC.CALL: return None
        if i.op0_kind == NEAR: return s.near(i)
        if s.far_code and i.op0_kind == FAR: return i.far_branch_selector * 16 + i.far_branch16
        return None

    def para(s, a):
        """the paragraph of the segment that has the code at a"""
        if not s.far_code: return 0
        k = bisect.bisect_right(s.segments, (a, 1 << 20)) - 1; return s.segments[k][1]

    def origin(s, a): return s.para(a) * 16
    def where(s, a): return f'{s.para(a):04X}:{a - s.origin(a):04X}'
    def args(s): return 6 if s.far_code else 4               # where the parameters begin, from BP
    args = property(args)

    def args_of(s, g):
        """the same for one function: a near one of a model with far code has two bytes less of return address"""
        return 4 if s.far_code and 'nearargs' in s.rules and any(i.code in (Code.RETNW, Code.RETNW_IMM16) for i, _ in g.code) else s.args

    # ---------------------------------------------------------------- the near functions of -Y
    def find_marks(s):
        """where the near functions compiled with -Y begin. The compiler marks the frame of such a one (codegen/frame.c, overlay_marker): `inc bp`
        in front of `push bp; mov bp,sp`, and `dec bp` between its `pop bp` or `leave` and its return. The byte in front alone can be the
        last of a switch table; the exit cannot be of a frame that began without it"""
        return {m.start() for m in re.finditer(b'\x45\x55\x8b\xec', s.image[:s.dg]) if s.marked_exit(m.start() + 1)} if s.far_code and 'marked' in s.rules else set()

    def marked_exit(s, a):
        """does the function at a return, and only so: `dec bp` and a near return behind what takes its frame down"""
        img = s.image; seen = {}; todo = [a]; found = False
        while todo:
            p = todo.pop(); last = [0, 0]
            while p not in seen and 0 <= p < s.dg:
                b = img[p:p + 16]; k = b[1] - 0x34 if b[0] == 0xCD else -1            # the emulator's interrupts: an instruction of the 8087 behind each
                if k == 9: seen[p] = 0; p += 2; continue
                skip = 0 if not 0 <= k <= 8 else 1 if k < 8 else 2
                if skip: b = bytes([0xD8 + k if k < 8 else 0xD8 | b[2] & 7]) + b[skip + 1:]
                i = seen[p] = Decoder(16, b, ip=p + skip).decode(); fc = i.flow_control; m = i.mnemonic
                if m == M.INVALID: return False
                if fc == FC.RETURN:
                    if i.code not in (Code.RETNW, Code.RETNW_IMM16) or last != [1, 2]: return False
                    found = True; break
                bp = i.op_count and i.op0_kind == OpKind.REGISTER and i.op0_register == R.BP
                last = [last[1], 1 if m == M.LEAVE or m == M.POP and bp else 2 if m == M.DEC and bp else 0]
                if fc == FC.CONDITIONAL_BRANCH: todo.append(s.near(i))
                elif fc == FC.UNCONDITIONAL_BRANCH:
                    if i.op0_kind != NEAR: return False
                    p = s.near(i); last = [0, 0]; continue
                elif fc == FC.INDIRECT_BRANCH: break
                p = i.next_ip
        # one that never comes to its end has the exit all the same, behind the rest of its code (compiled.behind_exit)
        p = max((p + i.len for p, i in seen.items() if i), default=a); last = [0, 0]
        while not found and p < s.dg:
            i = Decoder(16, img[p:p + 16], ip=p).decode(); bp = i.op_count and i.op0_kind == OpKind.REGISTER and i.op0_register == R.BP
            if i.flow_control != FC.NEXT: return i.code in (Code.RETNW, Code.RETNW_IMM16) and last == [1, 2]
            last = [last[1], 1 if i.mnemonic == M.LEAVE or i.mnemonic == M.POP and bp else 2 if i.mnemonic == M.DEC and bp else 0]; p = i.next_ip
        return found

    # ---------------------------------------------------------------- the segments
    def sites(s):
        """[(place, paragraph, offset)] of the relocated `call far`"""
        w = lambda a: struct.unpack_from('<H', s.image, a)[0]
        return [(a - 3, v, w(a - 2)) for a, v in s.rel.items() if a < s.dg and a > 3 and s.image[a - 3] == 0x9A]

    def find_segments(s):
        """s.segments [(first byte, paragraph)] of the code, _TEXT first; s.text_end, where it ends"""
        if not s.far_code: return
        emulator = s.emulator(); s.holder = s.holders(emulator); paras = sorted({v for v in [*s.rel.values(), *s.holder.values()] if 0 < v < s.r.dgroup}); called = {}
        for _, p, o in s.sites(): called.setdefault(p, set()).add(p * 16 + o)
        frames = lambda p: [a for a in range(p * 16, p * 16 + 16) if s.frame(a)]
        code = [p for p in paras if p in called or frames(p)]
        if 'handmade' in s.rules: code = s.code_segments(paras, code, called, emulator)
        end = min([p * 16 for p in paras if p not in code] + [s.dg] + emulator)
        s.segments = [(0, 0)]; code = [p for p in code if p * 16 < end]; s.unseen = set(); s.shown = {}              # the segments whose first function nothing shows; what shows the others'
        for p in code:
            # its first byte is in its first paragraph, and so can be the last bytes of the file before
            other = {a for q in called for a in called[q] if q != p}
            shown = [a for a in list(called.get(p, ())) + frames(p) if a not in other and a < p * 16 + 16]; first = min(shown or [p * 16]); s.segments.append((first, p)); s.shown[p] = sorted(shown)
            if not shown: s.unseen.add(p)
        s.text_end = end; s.called = {a for q in called.values() for a in q}
        s.pointed = {v * 16 + struct.unpack_from('<H', s.image, a - 2)[0] for a, v in s.rel.items() if a > 1}              # what a relocated far pointer names
        # {paragraph: the places that something reaches by it}. With overlays, the word in front of a paragraph is no place where the overlay manager's table of
        # the segments (_EXEINFO_) has it, behind the code
        table = lambda a: s.flat and end <= a < s.dg
        s.reached_by = {p: set(called.get(p, ())) | ({p * 16 + struct.unpack_from('<H', s.image, a - 2)[0] for a, v in s.rel.items() if v == p and a > 1 and a - 2 not in s.rel and not table(a)} if 'handmade' in s.rules else set()) for p in code}
        s.others_of = {p: {a for q, L in s.reached_by.items() for a in L if q < p} for p in code}

    def begins_behind(s, k, end):
        """the k-th segment begins at end or behind it, in its first paragraph: what lies before is of the module in front, and
        what showed the segment's first function there was a byte inside that one"""
        p = s.segments[k][1]; s.shown[p] = [a for a in s.shown[p] if a >= end]; s.segments[k] = min(s.shown[p], default=end), p

    def first_bytes(s):
        """the segments' first bytes again, once all functions are known: one that nothing calls from
        outside and that has no frame can be the first of its file"""
        for k, (a, p) in enumerate(s.segments):
            v = [f.start for f in s.fns if p * 16 <= f.start < p * 16 + 16 and f.start not in s.others_of.get(p, ())]
            if k and v: s.segments[k] = min(v), p

    def known_starts(s): return {a for a, p in s.segments if a % 16 or s.frame(a)} if s.far_code else set()

    def emulator(s):
        """where the code segments of the 8087's emulator begin"""
        out = []
        for lib in ('EMU.LIB', 'FP87.LIB'):
            try: d = open(s.r.lib_file(lib), 'rb').read()
            except (OSError, SystemExit): continue
            for name, segs, blocks, masks, end in omf.lib_modules(d):
                for k in blocks:
                    code, mask = bytes(blocks[k]), masks[k]
                    if len(code) < N['emulator_bytes'] or segs[k - 1][0] == '_TEXT': continue
                    pat = re.compile(b''.join(b'.' if m else re.escape(code[n:n + 1]) for n, m in enumerate(mask[:N['emulator_bytes']])), re.S)
                    out += [m.start() for m in pat.finditer(s.image)][:1]
        return out

    def seeds(s):
        """the functions of the C files: what is called, in the cases of a switch too (compiled.cases), what has a frame, what a
        relocated address names"""
        lo = s.segments[1][0] if len(s.segments) > 1 else s.text_end; img = s.image
        todo = {m.start() - (m.start() - 1 in s.marks) for m in re.finditer(b'\x55\x8b\xec', img[:s.text_end])} | {p * 16 + o for _, p, o in s.sites()}
        out = set(); seen = set(); todo = [a for a in todo if lo <= a < s.text_end]
        while todo:
            a = todo.pop()
            if a in out or not lo <= a < s.text_end: continue
            out.add(a); work = [a]; ins = {}; jumps = []
            while work or jumps:
                if not work: work += compiled.cases(img, ins, jumps.pop(), a, s.origin(a)) or (); continue
                p = work.pop()
                while lo <= p < s.text_end and p not in seen:
                    seen.add(p); i = ins[p] = Decoder(16, img[p:p + 16], ip=p).decode(); fc = i.flow_control
                    if i.code == Code.INVALID: break
                    if fc == FC.INDIRECT_BRANCH and 'switchcalls' in s.rules: jumps.append(i)
                    if fc == FC.CONDITIONAL_BRANCH: work.append(s.near(i))
                    elif fc == FC.CALL and s.callee(i) is not None: todo.append(s.callee(i)); s.called.add(s.callee(i))
                    elif fc == FC.UNCONDITIONAL_BRANCH: p = s.near(i); continue
                    elif fc in (FC.RETURN, FC.INDIRECT_BRANCH): break
                    p = i.next_ip
        return out

    # ---------------------------------------------------------------- halves of far addresses
    def halves_of(s, f):
        """{place of an offset word: (paragraph, what holds the segment half)} of the far addresses of
        a function: the relocated half names a file's function or a far variable, and the offset is beside it"""
        out = {}; C = f.code
        def imm(n):
            if not 0 <= n < len(C): return None
            i, c = C[n]
            return i.ip + c.immediate_offset if c.has_immediate and c.immediate_size == 2 and i.op_count and i.op_kind(i.op_count - 1) == OpKind.IMMEDIATE16 else None
        for n, (i, c) in enumerate(C):
            a = imm(n)
            if a is None or a not in s.rel or s.rel[a] == s.r.dgroup: continue
            p = s.rel[a]
            for k in (n + 1, n - 1, n + 2, n - 2):
                b = imm(k)
                if b is None or b in s.rel or b in out: continue
                j = C[k][0]; v = j.immediate(j.op_count - 1) & 0xFFFF; t = p * 16 + v
                if j.mnemonic != i.mnemonic or i.op0_kind != j.op0_kind: continue
                if i.op0_kind == OpKind.MEMORY and ((i.memory_base, i.memory_index, i.memory_segment) != (j.memory_base, j.memory_index, j.memory_segment) or (i.memory_displacement - j.memory_displacement) & 0xFFFF != 2): continue
                if t in s.at or t in s.lib or p in s.far_vars: out[b] = p; break
        return out

    def far_room(s):
        """(the first paragraph, the end in bytes) of where the far common variables are: each is a segment of its own, of class ENDBSS, and the EXE has no
        byte of them. C0 names that class (_BSSEND) in front of the stack, but for C0H.OBJ, which has no _BSS and does not: there the linker lays
        it behind the stack, and it goes to the end of the memory that the EXE asks for (its length and minalloc, in the header)"""
        last, pages, _, head, more, _, ss, sp = struct.unpack_from('<8H', s.cfg.exe, 2)
        if not s.huge: return -(-(s.dg + s.bss_end) // 16), ss * 16
        return ss + -(-sp // 16), pages * 512 - (512 - last if last else 0) + (more - head) * 16

    def far_segments(s):
        """s.far_vars: the paragraphs of the program's far variables: relocated words of the C files' code
        and data that are not DGROUP nor code"""
        code = {p for _, p in getattr(s, 'segments', [])} | {0}; s.far_vars = set(); s.far_common = set()
        low, top = s.far_room()
        spans = [(f.start, f.end) for f in s.fns]; begins = [a for a, _ in spans]
        for a, v in s.rel.items():
            far = 'common' in s.rules and low <= v and v * 16 < top
            if v in code or v >= s.r.dgroup and not far or v * 16 < s.text_end: continue
            k = bisect.bisect_right(begins, a) - 1
            if k >= 0 and a < spans[k][1] or s.user_data(a - s.dg): s.far_vars.add(v); s.far_common |= {v} if far else set()

    def through_es(s, f):
        """{place of a displacement: paragraph} of the operands through an ES that has a far variable's segment"""
        out = {}; hold = {}
        for i, c in f.code:
            if i.op_count and i.memory_segment == R.ES and hold.get(R.ES) in s.far_vars and c.has_displacement and c.displacement_size == 2 and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)):
                out[i.ip + c.displacement_offset] = hold[R.ES]
            if i.op_count and i.op0_kind == OpKind.REGISTER and i.op0_register in (R.AX, R.BX, R.CX, R.DX, R.SI, R.DI, R.ES) and i.mnemonic not in (M.CMP, M.TEST, M.PUSH):
                r = i.op0_register; hold.pop(r, None)
                if i.mnemonic == M.LES: hold.pop(R.ES, None)
                if i.mnemonic == M.MOV:
                    if i.op1_kind == OpKind.IMMEDIATE16 and i.ip + c.immediate_offset in s.rel: hold[r] = s.rel[i.ip + c.immediate_offset]
                    elif i.op1_kind == OpKind.REGISTER and i.op1_register in hold: hold[r] = hold[i.op1_register]
            if i.flow_control in (FC.CALL, FC.INDIRECT_CALL): hold = {k: v for k, v in hold.items() if k in (R.SI, R.DI)}
        return out

    def far_name(s, p):
        n = f'_far_{p:04X}'; s.given[n] = f'{p:04X}:0000'; return n

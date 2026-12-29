"""Hand-written code among the C files of a program with far code (medium, large, huge), for tools/exeobj.py: which of its segments
of code no C file has, where each begins, and what the link needs of them. A mixin of exeobj.Program, beside farcode.FarCode.

What the EXE says of them:

- **that a segment is there**: a relocated word is always the paragraph where some segment of the link begins (or a group). The
  linker lays the segments of one class side by side, and C0 names the class CODE first: so whatever paragraph is named below the
  last one with code is a segment of code too, whether something calls it or not (code_segments). Behind the last, one that a far
  pointer names is code when what it points to reads as code to every end (reads_out)
- the table of relocations says the same of segments that nothing calls: the linker writes each entry with the paragraph of the
  segment that the word is in (holders). Between two such places, one in each, one segment ends and the next begins
- **that it is no C file's**: a C file's segment is its functions, one behind the other from its first byte to its last. A byte
  that is in none of them was not the compiler's (pieces)
- **where it begins**: in the sixteen bytes from its paragraph. The first of these that belongs to nothing before it, or, where
  the linker has filled with a zero up to an even address, the one behind that (bounds). It is `shown` when something calls or
  names that very byte, or when the segment in front is a C file's, which ends with its last function; else `likely`: the last
  data of one file and the first of the next look alike, and the EXE is the same with either

A hand-written file that no relocated word names, since nothing outside calls it nor takes its segment, and that has none of its own, can not be told from the end
of the one in front: it is given to the link in that one's segment, at the same place."""
import bisect, struct
from iced_x86 import Code, Decoder, FlowControl as FC, Mnemonic as M, OpKind, Register as R

W = lambda b, a: struct.unpack_from('<H', b, a)[0]


class HandCode:
    def holders(s, emulator):
        """{relocated place in the code: the paragraph of the segment that has it}, out of the EXE's table of relocations: the linker writes each
        with that. {} when some entry denies it, since a table that a packer has undone has other paragraphs: a segment that a
        relocated word names begins between an entry's paragraph and its place"""
        if s.flat or 'handmade' not in s.rules: return {}
        end = min([s.dg] + emulator); out = {a: p for a, p in s.r.rel_frames.items() if a < end}; named = sorted({v for v in s.rel.values() if 0 < v * 16 < end})
        for a, p in out.items():
            k = bisect.bisect_left(named, (a - 14) >> 4 if a > 14 else 0)              # (the last named one that must have begun at a)
            if k and named[k - 1] > p: return {}
        return out

    def code_segments(s, paras, code, called, emulator):
        """the paragraphs among `paras` that are segments of code of the program: `code`, those with a function that is called or has a
        frame at its beginning, and the ones that their place shows, or a pointer"""
        # (with overlays, their manager's segments lie behind the last overlay's code: they are the library's)
        top = min([s.dg] + emulator + ([max((q for _, q, *_ in s.flat['overlays']), default=0) * 16 + 1] if s.flat and s.flat['overlays'] else [])); known = [p for p in code if p * 16 < top]
        if not known: return code
        # (the start-up's tables and far data have relocated words too: behind the code, the word has to be an instruction's)
        img = s.image; far = lambda a: a > 2 and (img[a - 3] == 0x9A or 0xB8 <= img[a - 1] < 0xC0 and img[a + 2] == 0x8E)
        last = max(known + [p for a, p in s.holder.items() if p * 16 < top and far(a)]); out = {*code, *(p for p in paras if p <= last)}
        for p in sorted(p for p in paras if p > last and p * 16 < top and p not in out):
            to = {p * 16 + W(s.image, a - 2) for a, v in s.rel.items() if v == p and a >= s.dg + 2 and a - 2 not in s.rel}
            if not any(t < p * 16 + 0x10000 and s.reads_out(t, p) for t in to): break
            out.add(p)
        return sorted(out)

    def reads_out(s, a, p):
        """does the code at a, in the segment at paragraph p, read as code on every path, and come to a return or a jump out of it?"""
        seen = set(); todo = [a]; end = False
        while todo:
            a = todo.pop()
            while a not in seen:
                if not p * 16 <= a < s.dg or len(seen) > 4000: return False
                i = Decoder(16, s.image[a:a + 16], ip=a - p * 16).decode(); seen.add(a); fc = i.flow_control
                if i.code == Code.INVALID or s.image[a:a + 4] == b'\0\0\0\0': return False
                if fc in (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH) and i.op0_kind == OpKind.NEAR_BRANCH16: todo.append(p * 16 + i.near_branch_target)
                if fc in (FC.RETURN, FC.INDIRECT_BRANCH) or fc == FC.UNCONDITIONAL_BRANCH and i.op0_kind != OpKind.NEAR_BRANCH16: end = True
                if fc in (FC.RETURN, FC.INDIRECT_BRANCH, FC.UNCONDITIONAL_BRANCH): break
                a += i.len
        return end

    def before_next(s, a, nxt):
        """nxt, or where the segment behind the one of a begins at the latest: no function goes over that"""
        return min([nxt] + [p * 16 + 15 for _, p in s.segments if p > s.para(a)][:1]) if s.far_code and 'handmade' in s.rules else nxt

    def bounds(s):
        """the segments' first bytes, once the functions are known. s.begin {paragraph: 'shown' or 'likely', and why}"""
        s.begin = {}
        if not s.far_code or 'handmade' not in s.rules or len(s.segments) < 2: return
        S = s.segments; S[1:] = sorted(S[1:], key=lambda x: x[1]); img = s.image; read = [f for f in s.others if f.fn]
        end = max([b for _, b in s.libspans if b <= S[1][1] * 16 + 15], default=S[1][0])
        # of the library's modules too the last byte is known; but with other bytes from there to the segment's paragraph, one that was not found is the last
        before = 'hand' if any(img[end:S[1][1] * 16]) else 'C'
        for k in range(1, len(S)):
            p = S[k][1]; org = p * 16; low = max([end, org] + [a + 2 for a, q in s.holder.items() if q < p and a < org + 16]); nxt = S[k + 1][1] * 16 if k + 1 < len(S) else s.text_end
            mine = [f for f in s.fns if s.para(f.start) == p and f.start not in s.others_of.get(p, ())]; low = max([low] + [f.end for f in [*s.fns, *read] if f.start in s.others_of.get(p, ()) and org <= f.start < org + 15 and f.end <= org + 16]); first = min((f.start for f in mine), default=None)
            entry = min([t for t in s.reached_by.get(p, ()) if low <= t < org + 16] + ([first] if first is not None and low <= first < org + 16 else []), default=None)
            top = min([org + 15 if entry is None else entry] + [a for a, q in s.holder.items() if q == p and a >= org]); even = low + (low & 1); shut = s.shut(low, top) if before == 'hand' else None
            whole = first is not None and first == entry and s.run(mine, first)
            whole = whole and (whole >= nxt or not any(img[whole:nxt]))
            if entry is not None and not any(img[low:entry]) and (entry - low < 2 or s.flat): at, how = entry, ('shown', 'something calls or names its first byte, or a function of the compiler\'s is there')
            elif before == 'C': at, how = (even if even <= top and not any(img[low:even]) else low), ('shown', 'the file in front ends there, with its last function')
            elif whole: at, how = entry, ('likely', 'from there on it is functions of the compiler\'s, one behind the other: what lies before is of the file in front')
            elif shut is not None: at, how = shut, ('likely', 'a routine ends there, and a zero fills up to an even address')
            elif entry is not None and not any(img[low:entry]): at, how = entry, ('likely', 'something calls or names it, and before it are zeros')
            else: at, how = (even if even <= top and not any(img[low:even]) else low), ('likely', 'nothing before it is seen to go on so far')
            S[k] = at, p; s.begin[p] = how
            # where what is known of the segment ends, and whether functions of the compiler's take all of it from its first byte
            mine = [f for f in mine if f.start >= at]; run = s.run(mine, at)
            rest = [f for f in [*mine, *read] if at <= f.start < nxt and f.end <= nxt + 15]
            before = 'C' if run > at and (run >= nxt or not any(img[run:nxt])) else 'hand'; end = run if before == 'C' else max([f.end for f in rest], default=at)

    @staticmethod
    def run(fns, a):
        """where the functions end that lie one behind the other from a on"""
        for f in sorted(fns, key=lambda f: f.start):
            if f.start == a: a = f.end
        return a

    def shut(s, a, top):
        """the even address before top that a zero stands in front of, behind the end of a routine that reads on from a; None if there is none"""
        while a <= top:
            if a & 1 and a < top and not s.image[a]: return a + 1
            while a <= top:
                i = Decoder(16, s.image[a:a + 16], ip=a).decode(); a += i.len
                if i.code == Code.INVALID or a > top: return None
                if i.flow_control in (FC.RETURN, FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH): break
        return None

    def pieces(s):
        """[(from, to, paragraph, the name of its segment in the link, its alignment)] of the code that no module has, in the order of the
        EXE. The bytes of a segment that some module has a part of go into that one's: the linker joins segments of one name"""
        if not s.far_code or 'handmade' not in s.rules or len(s.segments) < 2: return []
        out = []; S = s.segments[1:]; mods = {}; img = s.image; stop = min([s.text_end] + [a for a, _ in s.libspans if a >= s.segments[1][0]])         # (the overlay manager's modules lie behind them)
        for m in s.mods: mods.setdefault(s.para(m.start), []).append(m)
        while stop > S[-1][0] and not img[stop - 1]: stop -= 1                 # the zeros in front of the next class are the linker's
        stop = max([stop] + [r.val + 2 for r in s.refs if r.space == 'code' and stop <= r.val < s.text_end])         # (but for those that the code names)
        for (a, p), b in zip(S, [x for x, _ in S[1:]] + [stop]):
            L = sorted(mods.get(p, ()), key=lambda m: m.start); name = (L[0].name if L else f'S{p:04X}') + '_TEXT'; at = a
            # what the linker has filled up: a zero to an even address, or more to a paragraph. A hand-written file in front can have ended with zeros
            # of its own as well: they stay with it, and the EXE is the same
            align = 1 if a & 1 or img[a - 1] else 2 if a & 15 or a > 1 and img[a - 2] else 3
            for m in L:
                if at < m.start and (any(img[at:m.start]) or not s.flat): out.append((at, m.start, p, name, align)); align = 1
                at = max(at, m.end)
            # (the zeros in front of a file go with the segment before it: a copy of a file begins at any byte, whatever the file itself asked for)
            file = any(m.start == b for v in mods.values() for m in v)
            if at < b and (any(img[at:b]) or not s.flat and (not L or file or b - at > 15)): out.append((at, b, p, name, align))
        return out

    def mixed_paras(s):
        """the paragraphs of the segments with a byte, not zero, that is in none of the compiler's functions: no file of the compiler's has one"""
        if not s.far_code or 'handmade' not in s.rules: return set()
        img = s.image; out = {p for a, b, p, *_ in s.pieces() if any(img[a:b])}
        for m in s.mods:
            at = m.start
            for f in sorted(m.fns, key=lambda f: f.start):
                if any(img[at:f.start]): out.add(s.para(m.start))
                at = max(at, f.end)
            if any(img[at:m.end]): out.add(s.para(m.start))
        return out

    def ds_of(s, f):
        """what a function that sets DS itself reaches through it. The compiler does that at the entry alone, for the file's own data: a function that
        does it elsewhere is hand-written, and an operand through DS behind it is of the segment it has loaded. s.other_ds {instruction: paragraph, or
        None when that is not known}; in huge, one in another file's data goes into s.near_of, which says the same for C"""
        if 'handmade' not in s.rules or not s.far_code: return
        mine = s.dpara.get(s.para(f.start), s.r.dgroup); ds = mine; hold = {}; stack = []; reg = lambda i, k: i.op_register(k) if k < i.op_count and i.op_kind(k) == OpKind.REGISTER else None
        for i, c in f.code:
            m = i.mnemonic; r = reg(i, 0); s.other_ds.pop(i.ip, None)
            if ds != mine and i.memory_segment == R.DS and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)):
                if s.huge and ds in s.data_paras: s.near_of[i.ip] = ds
                else: s.other_ds[i.ip] = ds
            if m == M.PUSH: stack.append(ds if r == R.DS else s.para(f.start) if r == R.CS else hold.get(r))
            elif m == M.POP:
                v = stack.pop() if stack else mine
                if r == R.DS: ds = v
                elif r is not None: hold[r] = v
            elif m == M.LDS: ds = None
            elif m == M.MOV and r == R.DS: ds = hold.get(reg(i, 1))
            elif m == M.MOV and r is not None:
                a = i.ip + c.immediate_offset if i.op1_kind == OpKind.IMMEDIATE16 else None
                hold[r] = s.rel.get(a) if a is not None else ds if reg(i, 1) == R.DS else s.para(f.start) if reg(i, 1) == R.CS else hold.get(reg(i, 1))
            elif m == M.ADD and r == R.SP and i.op1_kind != OpKind.REGISTER: del stack[max(0, len(stack) - i.immediate(1) // 2):]
            elif r is not None and m not in (M.CMP, M.TEST): hold.pop(r, None)
            if i.flow_control == FC.RETURN or m == M.LEAVE or r == R.SP and reg(i, 1) == R.BP: stack = []
            if i.flow_control == FC.RETURN: ds = mine
            if i.flow_control in (FC.CALL, FC.INDIRECT_CALL): hold = {}

    def code_span(s):
        """from where to where the program's own code lies, hand-written or not"""
        L = [(m.start, m.end) for m in s.mods] + [(a, b) for a, b, *_ in s.pieces()]; return min(a for a, _ in L), max(b for _, b in L)

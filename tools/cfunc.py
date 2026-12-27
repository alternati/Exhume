"""One function of a small-, compact- or large-model Turbo C++ 1.01 program as the EXE has it: Fn decodes it
from its entry through its jumps and jump tables, reads the standard frame (locals, saved SI and
DI, stack check) and checks that its jumps go to instructions of its own. It raises NotRead when
the bytes are not such a function.

ctx is the program: ctx.image, the load image; ctx.near(i), where a branch goes; ctx.origin(a), where the code
segment of the code at a begins (tools/farcode.py). Used by tools/exeobj.py."""
import struct
from iced_x86 import Decoder, Mnemonic as M, OpKind, Register as R, FlowControl, Code


class NotRead(Exception):
    pass


WORD = {R.AX: 'ax', R.BX: 'bx', R.CX: 'cx', R.DX: 'dx', R.SI: 'si', R.DI: 'di', R.ES: 'es'}
JCC = {M.JE, M.JNE, M.JL, M.JLE, M.JG, M.JGE, M.JB, M.JBE, M.JA, M.JAE, M.JS, M.JNS}


def switch_table(img, ins, i, org=0):
    """(where the targets are, the targets, the search or None) of a `switch`'s `jmp cs:[bx+T]`, from the
    instructions {place: instruction} before it; None when it is no such jump. Turbo C puts the table
    after the function's code; its length is the bound of the compare before it. Addresses are offsets
    in the code segment, which begins at org"""
    if i.segment_prefix != R.CS or i.op0_kind != OpKind.MEMORY or i.memory_base != R.BX: return None
    prev = sorted(k for k in ins if i.ip - 120 < k < i.ip)[-14:]; T = i.memory_displacement + org
    w = lambda a: struct.unpack_from('<H', img, a)[0] if a + 2 <= len(img) else 0
    # a search: `mov cx,n; mov bx,T; ...loop...; jmp cs:[bx+d]`: n values at T (each word of a
    # long's in a table of its own), then n targets at T+d
    near = [ins[k] for k in prev]
    if any(j.mnemonic == M.LOOP for j in near):
        bx = next((j for j in reversed(near) if j.mnemonic == M.MOV and j.op0_register == R.BX and j.op1_kind == OpKind.IMMEDIATE16), None)
        cx = next((j for j in reversed(near) if j.mnemonic == M.MOV and j.op0_register == R.CX and j.op1_kind == OpKind.IMMEDIATE16), None)
        if bx is None or cx is None: return None
        n, T0 = cx.immediate(1), bx.immediate(1)
        return T0 + T, [org + w(T0 + T + 2 * q) for q in range(n)], (bx.ip, T0 + org)
    for j in reversed(near):
        if j.mnemonic == M.CMP and j.op1_kind in (OpKind.IMMEDIATE16, OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8):
            return T, [org + w(T + 2 * q) for q in range(j.immediate(1) + 1)], None
    return None


class Fn:
    def __init__(s, ctx, start, end):
        s.ctx, s.start, s.end = ctx, start, end
        s.ins = {}; s.tables = {}
        s.tabat = {}; s.search = {}            # {jump: where its targets are}, {jump: (the `mov bx`, value table)}
        s.decode()
        s.prologue()
        s.blocks()

    # -------- decoding from the entry, through jumps and jump tables
    def decode(s):
        img = s.ctx.image; todo = [s.start]
        while todo:
            p = todo.pop()
            while p not in s.ins:
                if not s.start <= p < s.end: raise NotRead(f'code leaves the function ({p:X})')
                i = next(iter(Decoder(16, img[p:p + 16], ip=p)))
                if i.code == Code.INVALID: raise NotRead('undecodable')
                s.ins[p] = i; fc = i.flow_control
                if fc == FlowControl.UNCONDITIONAL_BRANCH: p = s.ctx.near(i); continue
                if fc == FlowControl.CONDITIONAL_BRANCH: todo.append(s.ctx.near(i))
                elif fc == FlowControl.RETURN: break
                elif fc == FlowControl.INDIRECT_BRANCH:
                    for t in s.jump_table(i): todo.append(t)
                    break
                p = i.next_ip
        # a branch too far for a short jump is the opposite branch over a jump
        for p in sorted(s.ins):
            i = s.ins.get(p)
            if i is None or i.flow_control != FlowControl.CONDITIONAL_BRANCH or i.mnemonic not in JCC: continue
            j = s.ins.get(i.next_ip)
            if j is None or j.flow_control != FlowControl.UNCONDITIONAL_BRANCH or s.ctx.near(i) != j.next_ip: continue
            T = s.ctx.near(j)
            if -128 <= T - i.next_ip <= 127: continue
            if any(s.ctx.near(x) == j.ip for x in s.ins.values() if x.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)): continue
            del s.ins[j.ip]; n = j.next_ip
            i.negate_condition_code(); i.near_branch16 = T & 0xFFFF; i.len += j.len; i.next_ip = n
        s.order = sorted(s.ins)

    def jump_table(s, i):
        """targets of `jmp cs:[bx+T]`, kept in s.tables with where they are"""
        got = switch_table(s.ctx.image, s.ins, i, s.ctx.origin(s.start))
        if not got: raise NotRead('jump table' if i.segment_prefix == R.CS and i.memory_base == R.BX else 'indirect jump')
        s.tabat[i.ip], s.tables[i.ip], find = got
        if find: s.search[i.ip] = find
        return s.tables[i.ip]

    def last(s):
        """where the function ends: past its code and its switch tables"""
        return max([p + i.len for p, i in s.ins.items()] + [s.tabat[j] + 2 * len(t) for j, t in s.tables.items()])

    def whole(s):
        """where the instructions of the function begin, one behind the other, the ones nothing reaches too"""
        end = min([s.search[j][1] if j in s.search else t for j, t in s.tabat.items()] + [s.last()]); p = s.start; out = set()
        while p < end: out.add(p); p += Decoder(16, s.ctx.image[p:min(p + 16, end)], ip=p).decode().len or 1
        return out

    # -------- the standard frame
    def prologue(s):
        o = s.order; k = 0; I = s.ins
        s.frame = 0; s.saved = []; s.bp = False; s.stkchk = False; s.body0 = []
        def at(n): return I[o[n]] if n < len(o) else None
        s.marked = s.start in getattr(s.ctx, 'marks', ()); k = int(s.marked)          # -Y: `inc bp` in front of a near function's frame (farcode.find_marks)
        if at(0).mnemonic == M.ENTER:
            s.bp = True; s.frame = at(0).immediate(0); k = 1
        elif at(k).mnemonic == M.PUSH and at(k).op0_register == R.BP and at(k + 1) and at(k + 1).mnemonic == M.MOV and at(k + 1).op0_register == R.BP:
            s.bp = True; k += 2
            while at(k) and at(k).mnemonic == M.DEC and at(k).op0_register == R.SP: s.frame += 1; k += 1
            if at(k) and at(k).mnemonic == M.SUB and at(k).op0_register == R.SP: s.frame += at(k).immediate(1); k += 1
        while at(k) and at(k).mnemonic == M.PUSH and at(k).op0_register in (R.SI, R.DI):
            s.saved.append(WORD[at(k).op0_register]); k += 1
        # in huge every function has its file's data segment in DS (frame.c:203): push ds; mov ax,FILE_DATA; mov ds,ax
        if getattr(s.ctx, 'huge', False) and at(k + 2) and at(k).mnemonic == M.PUSH and at(k).op0_register == R.DS and at(k + 1).mnemonic == M.MOV and at(k + 1).op0_register == R.AX and at(k + 2).mnemonic == M.MOV and at(k + 2).op0_register == R.DS:
            s.saved.append('ds'); k += 3
        # parameters kept in SI or DI are loaded here, before the stack check
        while at(k) and at(k).mnemonic == M.MOV and at(k).op0_register in (R.SI, R.DI) and at(k).memory_base == R.BP:
            s.body0.append(at(k)); k += 1
        # so are those kept in CX, DX or BX. They look like the body's first instructions, so they count
        # as the frame's only when the check does follow
        n = k
        while at(n) and at(n).mnemonic == M.MOV and at(n).op0_kind == OpKind.REGISTER and at(n).op1_kind == OpKind.MEMORY and at(n).memory_base == R.BP: n += 1
        if n > k and at(n) and at(n).mnemonic == M.CMP and at(n).op1_kind == OpKind.REGISTER and at(n).op1_register == R.SP:
            s.body0 += [at(x) for x in range(k, n)]; k = n
        # and the stack check takes __stklen by its segment: mov ax,seg __stklen; mov es,ax; cmp es:[__stklen],sp (cgexpr.c:828)
        for n in range(k, k + 6 if 'ds' in s.saved else k):
            c = at(n + 2)
            if c is not None and c.mnemonic == M.CMP and c.op1_kind == OpKind.REGISTER and c.op1_register == R.SP and at(n + 1).op0_kind == OpKind.REGISTER and at(n + 1).op0_register == R.ES: s.body0 += [at(x) for x in range(k, n)]; k = n + 2; break
        j = at(k)
        if j is not None and j.mnemonic == M.CMP and j.op1_kind == OpKind.REGISTER and j.op1_register == R.SP:
            s.stkchk = True
            if at(k + 1).mnemonic not in (M.JA, M.JB) or at(k + 2).flow_control != FlowControl.CALL: raise NotRead('stack check')
            k += 3
        elif s.body0: pass
        if k >= len(o): raise NotRead('empty')
        s.entry = o[k]
        s.body = [p for p in o if p >= s.entry]
        # a function that falls or jumps into its own prologue is not one of the compiler's
        for p in s.body:
            i = I[p]
            if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH) and s.ctx.near(i) < s.entry:
                raise NotRead('jump into the prologue')

    def is_epilogue(s, p):
        """p starts `pop di; pop si; mov sp,bp; pop bp; ret` (the parts this frame has)"""
        want = list(reversed(s.saved)); st = 0
        while p in s.ins:
            i = s.ins[p]
            if want and i.mnemonic == M.POP and (WORD.get(i.op0_register) or (i.op0_register == R.DS and 'ds')) == want[0]: want.pop(0)
            elif i.mnemonic == M.LEAVE: st = 2
            elif i.mnemonic == M.MOV and i.op0_register == R.SP and i.op1_register == R.BP: st = 1
            elif i.mnemonic == M.POP and i.op0_register == R.BP and s.bp: st = 2
            elif i.mnemonic == M.DEC and i.op0_register == R.BP and s.marked and st == 2: pass
            elif i.flow_control == FlowControl.RETURN: return not want and (st == 2 or not s.bp)
            else: return False
            p = i.next_ip
        return False

    # -------- basic blocks
    def blocks(s):
        lead = {s.entry}; I = s.ins
        for p in s.body:
            i = I[p]
            if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
                lead |= {s.ctx.near(i), i.next_ip}
            elif i.flow_control == FlowControl.INDIRECT_BRANCH: lead |= set(s.targets(i)) | {i.next_ip}
        s.epi = set()
        for p in s.body:
            if s.is_epilogue(p) and not any(q in s.epi for q in s.body if q < p and I[q].next_ip == p): s.epi.add(p)
        for p in list(s.epi): lead.add(p)
        s.blk = {}
        leads = sorted(p for p in lead if p in I)
        for n, p in enumerate(leads):
            nxt = leads[n + 1] if n + 1 < len(leads) else 1 << 30
            L = []; q = p
            while q in I and q < nxt:
                L.append(I[q])
                if q in s.epi: break
                if I[q].flow_control in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.RETURN, FlowControl.INDIRECT_BRANCH): break
                q = I[q].next_ip
            s.blk[p] = L
        s.succ = {}
        for p, L in s.blk.items():
            i = L[-1]; fc = i.flow_control
            if p in s.epi: s.succ[p] = []
            elif fc == FlowControl.CONDITIONAL_BRANCH: s.succ[p] = [s.ctx.near(i), i.next_ip]
            elif fc == FlowControl.UNCONDITIONAL_BRANCH: s.succ[p] = [s.ctx.near(i)]
            elif fc == FlowControl.INDIRECT_BRANCH: s.succ[p] = list(dict.fromkeys(s.targets(i)))
            elif fc == FlowControl.RETURN: s.succ[p] = []
            else: s.succ[p] = [i.next_ip]
            for t in s.succ[p]:
                if t not in s.blk: raise NotRead('a jump into an instruction')

    def targets(s, i):
        return s.tables.get(i.ip, [])

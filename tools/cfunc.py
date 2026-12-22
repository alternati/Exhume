"""One function of a small- or compact-model Turbo C++ 1.01 program as the EXE has it: Fn decodes it
from its entry through its jumps and jump tables, reads the standard frame (locals, saved SI and
DI, stack check), cuts it into basic blocks, and knows which register halves are live and what a
call's caller drops from the stack. It raises NoDraft when the bytes are not such a function.

ctx is the program: ctx.image (the load image), and ctx.helper(i): (name, registers it reads) of
a call to one of the compiler's own library helpers, else None. Used by tools/exeobj.py."""
import struct
from iced_x86 import Decoder, Mnemonic as M, OpKind, Register as R, FlowControl, Code


class NoDraft(Exception):
    pass


LOW = {R.AL: 'ax', R.BL: 'bx', R.CL: 'cx', R.DL: 'dx'}
HIGH = {R.AH: 'ax', R.BH: 'bx', R.CH: 'cx', R.DH: 'dx'}
WORD = {R.AX: 'ax', R.BX: 'bx', R.CX: 'cx', R.DX: 'dx', R.SI: 'si', R.DI: 'di', R.ES: 'es'}
SEG = {R.DS: 'ds', R.SS: 'ss', R.CS: 'cs', R.ES: 'es'}
JCC = {M.JE: '==', M.JNE: '!=', M.JL: '<', M.JLE: '<=', M.JG: '>', M.JGE: '>=', M.JB: '<u', M.JBE: '<=u',
       M.JA: '>u', M.JAE: '>=u', M.JS: '<', M.JNS: '>='}


def halfset(reg):
    if reg in LOW: return {LOW[reg] + 'l'}
    if reg in HIGH: return {HIGH[reg] + 'h'}
    if reg in WORD: return {WORD[reg] + 'l', WORD[reg] + 'h'}
    return set()


class Fn:
    def __init__(s, ctx, start, end):
        s.ctx, s.start, s.end = ctx, start, end
        s.ins = {}; s.tables = {}; s.bpush = {}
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
                if not s.start <= p < s.end: raise NoDraft(f'code leaves the function ({p:X})')
                i = next(iter(Decoder(16, img[p:p + 16], ip=p)))
                if i.code == Code.INVALID: raise NoDraft('undecodable')
                s.ins[p] = i; fc = i.flow_control
                if fc == FlowControl.UNCONDITIONAL_BRANCH: p = i.near_branch_target; continue
                if fc == FlowControl.CONDITIONAL_BRANCH: todo.append(i.near_branch_target)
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
            if j is None or j.flow_control != FlowControl.UNCONDITIONAL_BRANCH or i.near_branch_target != j.next_ip: continue
            T = j.near_branch_target
            if -128 <= T - i.next_ip <= 127: continue
            if any(x.near_branch_target == j.ip for x in s.ins.values() if x.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH)): continue
            del s.ins[j.ip]; n = j.next_ip
            i.negate_condition_code(); i.near_branch16 = T; i.len += j.len; i.next_ip = n
        s.order = sorted(s.ins)

    def jump_table(s, i):
        """targets of `jmp cs:[bx+T]`: Turbo C puts the table after the function's code; its
        length is the bound of the compare before it. Addresses are offsets in the code segment"""
        if i.segment_prefix != R.CS or i.op0_kind != OpKind.MEMORY or i.memory_base != R.BX: raise NoDraft('indirect jump')
        prev = sorted(k for k in s.ins if k < i.ip)[-14:]
        w = lambda a: struct.unpack_from('<H', s.ctx.image, a)[0]
        T = i.memory_displacement
        # a search: `mov cx,n; mov bx,T; ...loop...; jmp cs:[bx+d]`: n values at T (each word of a
        # long's in a table of its own), then n targets at T+d
        near = [s.ins[k] for k in prev]
        if any(j.mnemonic == M.LOOP for j in near):
            bx = next((j for j in reversed(near) if j.mnemonic == M.MOV and j.op0_register == R.BX and j.op1_kind == OpKind.IMMEDIATE16), None)
            cx = next((j for j in reversed(near) if j.mnemonic == M.MOV and j.op0_register == R.CX and j.op1_kind == OpKind.IMMEDIATE16), None)
            if bx is None or cx is None: raise NoDraft('jump table')
            n, T0 = cx.immediate(1), bx.immediate(1)
            s.search[i.ip] = (bx.ip, T0); s.tabat[i.ip] = T0 + T
            s.tables[i.ip] = [w(T0 + T + 2 * q) for q in range(n)]
            return s.tables[i.ip]
        for k in reversed(prev):
            j = s.ins[k]
            if j.mnemonic == M.CMP and j.op1_kind in (OpKind.IMMEDIATE16, OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8):
                n = j.immediate(1) + 1
                s.tables[i.ip] = [w(T + 2 * q) for q in range(n)]; s.tabat[i.ip] = T
                return s.tables[i.ip]
        raise NoDraft('jump table')

    def last(s):
        """where the function ends: past its code and its switch tables"""
        return max([p + i.len for p, i in s.ins.items()] + [s.tabat[j] + 2 * len(t) for j, t in s.tables.items()])

    # -------- the standard frame
    def prologue(s):
        o = s.order; k = 0; I = s.ins
        s.frame = 0; s.saved = []; s.bp = False; s.stkchk = False; s.body0 = []
        def at(n): return I[o[n]] if n < len(o) else None
        if at(0).mnemonic == M.ENTER:
            s.bp = True; s.frame = at(0).immediate(0); k = 1
        elif at(0).mnemonic == M.PUSH and at(0).op0_register == R.BP and at(1).mnemonic == M.MOV and at(1).op0_register == R.BP:
            s.bp = True; k = 2
            while at(k) and at(k).mnemonic == M.DEC and at(k).op0_register == R.SP: s.frame += 1; k += 1
            if at(k) and at(k).mnemonic == M.SUB and at(k).op0_register == R.SP: s.frame += at(k).immediate(1); k += 1
        while at(k) and at(k).mnemonic == M.PUSH and at(k).op0_register in (R.SI, R.DI):
            s.saved.append(WORD[at(k).op0_register]); k += 1
        # parameters kept in SI or DI are loaded here, before the stack check
        while at(k) and at(k).mnemonic == M.MOV and at(k).op0_register in (R.SI, R.DI) and at(k).memory_base == R.BP:
            s.body0.append(at(k)); k += 1
        j = at(k)
        if j is not None and j.mnemonic == M.CMP and j.op1_kind == OpKind.REGISTER and j.op1_register == R.SP:
            s.stkchk = True
            if at(k + 1).mnemonic not in (M.JA, M.JB) or at(k + 2).flow_control != FlowControl.CALL: raise NoDraft('stack check')
            k += 3
        elif s.body0: pass
        if k >= len(o): raise NoDraft('empty')
        s.entry = o[k]
        s.body = [p for p in o if p >= s.entry]
        # a function that falls or jumps into its own prologue is not one of the compiler's
        for p in s.body:
            i = I[p]
            if i.flow_control in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH) and i.near_branch_target < s.entry:
                raise NoDraft('jump into the prologue')

    def is_epilogue(s, p):
        """p starts `pop di; pop si; mov sp,bp; pop bp; ret` (the parts this frame has)"""
        want = list(reversed(s.saved)); st = 0
        while p in s.ins:
            i = s.ins[p]
            if want and i.mnemonic == M.POP and WORD.get(i.op0_register) == want[0]: want.pop(0)
            elif i.mnemonic == M.LEAVE: st = 2
            elif i.mnemonic == M.MOV and i.op0_register == R.SP and i.op1_register == R.BP: st = 1
            elif i.mnemonic == M.POP and i.op0_register == R.BP and s.bp: st = 2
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
                lead |= {i.near_branch_target, i.next_ip}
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
            elif fc == FlowControl.CONDITIONAL_BRANCH: s.succ[p] = [i.near_branch_target, i.next_ip]
            elif fc == FlowControl.UNCONDITIONAL_BRANCH: s.succ[p] = [i.near_branch_target]
            elif fc == FlowControl.INDIRECT_BRANCH: s.succ[p] = list(dict.fromkeys(s.targets(i)))
            elif fc == FlowControl.RETURN: s.succ[p] = []
            else: s.succ[p] = [i.next_ip]
            for t in s.succ[p]:
                if t not in s.blk: raise NoDraft('a jump into an instruction')
        s.pred = {p: [] for p in s.blk}
        for p, ss in s.succ.items():
            for t in ss: s.pred[t].append(p)
        s.reach = {s.entry}; todo = [s.entry]
        while todo:
            for t in s.succ[todo.pop()]:
                if t not in s.reach: s.reach.add(t); todo.append(t)
        for p in s.pred: s.pred[p] = [q for q in s.pred[p] if q in s.reach]
        s.layout = [p for p in sorted(s.blk) if p in s.reach]

    def split(s, p, q):
        """block p in two at instruction q"""
        L = s.blk[p]; k = next(n for n, i in enumerate(L) if i.ip == q)
        s.blk[p], s.blk[q] = L[:k], L[k:]
        s.succ[q] = s.succ[p]; s.succ[p] = [q]; s.pred[q] = [p]; s.reach.add(q)
        for t in s.succ[q]: s.pred[t] = [q if x == p else x for x in s.pred[t]]
        s.layout = sorted(s.layout + [q]); s.liveness(s.exit_live)

    def targets(s, i):
        return s.tables.get(i.ip, [])

    # -------- liveness of register halves
    def usedef(s, i):
        m = i.mnemonic; u, d = set(), set()
        def mem():
            for r in (i.memory_base, i.memory_index):
                if r != R.NONE: u.update(halfset(r))
            if i.memory_segment == R.ES: u.update({'esl', 'esh'})
        kinds = [i.op_kind(k) for k in range(i.op_count)]
        if OpKind.MEMORY in kinds: mem()
        reg = lambda k: i.op_register(k) if k < i.op_count and kinds[k] == OpKind.REGISTER else None
        fc = i.flow_control
        if fc in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
            if fc == FlowControl.INDIRECT_CALL and reg(0): u.update(halfset(reg(0)))
            h = s.ctx.helper(i)
            if h: u.update({r + x for r in h[1] for x in 'lh'})
            d.update({r + x for r in ('ax', 'bx', 'cx', 'dx', 'es') for x in 'lh'})
            return u, d
        if m in (M.MOV, M.LEA, M.POP):
            if reg(0): d.update(halfset(reg(0)))
            if m == M.MOV and reg(1): u.update(halfset(reg(1)))
            return u, d
        if m in (M.LES, M.LDS):
            d.update(halfset(reg(0)) | {'esl', 'esh'}); return u, d
        if m == M.PUSH:
            if reg(0): u.update({WORD[reg(0)] + 'l'} if reg(0) in WORD and s.bytepush(i) else halfset(reg(0)))
            return u, d
        if m in (M.XOR, M.SUB) and reg(0) and reg(0) == reg(1): return u, halfset(reg(0))
        if m in (M.CMP, M.TEST):
            for k in (0, 1):
                if reg(k): u.update(halfset(reg(k)))
            return u, d
        if m == M.CBW: return {'axl'}, {'axh'}
        if m == M.CWD: return {'axl', 'axh'}, {'dxl', 'dxh'}
        if m in (M.MUL, M.IMUL, M.DIV, M.IDIV) and i.op_count == 1:
            if reg(0): u.update(halfset(reg(0)))
            u.update({'axl', 'axh'})
            b = (reg(0) in LOW or reg(0) in HIGH) or (OpKind.MEMORY in kinds and i.memory_size == 1)
            if m in (M.DIV, M.IDIV) and not b: u.update({'dxl', 'dxh'})
            d.update({'axl', 'axh'} | (set() if b else {'dxl', 'dxh'})); return u, d
        if m == M.LOOP: return {'cxl', 'cxh'}, {'cxl', 'cxh'}
        for k in range(i.op_count):
            if reg(k): u.update(halfset(reg(k)))
        if reg(0): d.update(halfset(reg(0)))
        return u, d

    def bytepush(s, i):
        """a push of a byte argument: the register's last load was of its low half alone"""
        if i.ip not in s.bpush:
            s.bpush[i.ip] = False; r = WORD[i.op0_register]; seen = set()
            def back(p, q):
                """the last load of r before instruction q of block p (None: from its start)"""
                for j in reversed([j for j in s.blk[p] if q is None or j.ip < q]):
                    _, d = s.usedef(j)
                    if r + 'h' in d: return False
                    if r + 'l' in d: return True
                if p in seen: return False
                seen.add(p); return any(back(x, None) for x in s.pred[p])
            p = max(p for p in s.blk if p <= i.ip)
            s.bpush[i.ip] = back(p, i.ip)
        return s.bpush[i.ip]

    def liveness(s, exit_live):
        s.exit_live = exit_live
        s.livein = {p: set() for p in s.blk}
        ud = {p: [s.usedef(i) for i in L] for p, L in s.blk.items()}
        chg = True
        while chg:
            chg = False
            for p in reversed(s.layout):
                if p in s.epi: live = set(exit_live)
                else:
                    live = set().union(*[s.livein[t] for t in s.succ[p]]) if s.succ[p] else set()
                    for u, d in reversed(ud[p]): live = (live - d) | u
                if live != s.livein[p]: s.livein[p] = live; chg = True
        s.liveafter = {}
        for p in s.layout:
            if p in s.epi: continue
            live = set().union(*[s.livein[t] for t in s.succ[p]]) if s.succ[p] else set()
            for i, (u, d) in zip(reversed(s.blk[p]), reversed(ud[p])):
                s.liveafter[i.ip] = live; live = (live - d) | u

    # -------- the arguments a call leaves for its caller to drop
    def cleanup(s, ip):
        """bytes dropped after the call at ip (following a jump: the drop may be a shared tail),
        and the addresses of the instructions that drop them"""
        n = 0; at = []; p = ip; hops = 0
        while p in s.ins:
            i = s.ins[p]
            if i.mnemonic == M.INC and i.op0_register == R.SP: n += 1; at.append(p)
            elif i.mnemonic == M.ADD and i.op0_register == R.SP: n += i.immediate(1); at.append(p); break
            elif i.mnemonic == M.POP and i.op0_register == R.CX: n += 2; at.append(p)
            elif i.flow_control == FlowControl.UNCONDITIONAL_BRANCH and not n and hops < 4: p = i.near_branch_target; hops += 1; continue
            else: break
            p = i.next_ip
        return n, at

"""Can Turbo C++ 1.01 have made this function? Asked of a function without a frame (exeobj.py, the rule `frameless`),
and of any that has no right C (foreign), from its own code alone: what is said here is what the compiler's code generator cannot write from C, wherever the
function lies. FILE.C:LINE is the compiler's own source (tcc/src/codegen; the lines are the port's).

registers   of AX, BX, CX, DX and ES an operation takes what an earlier one of the function left there (regalloc.c), and
            nothing comes in a register: parameters are on the stack (frame.c:369), and the convention that passes them
            in registers has no keyword and no option. What a call or an interrupt leaves counts as set
            (cgcall.c:327: a call loses AX, DX, BX, CX and ES), and so does what only some way here sets: C can
            read a variable that it set on another condition. A byte is pushed as a word with its other half as it was
SI and DI   any use of one has the function save it at its entry, SI before DI (regvars.c:109, cgoper.c:105, frame.c:196)
BP          is never handed out (codepass.c:56): it is used only behind a frame
the frame   is taken down in the exit code and nowhere else, which is written once, behind all the function's code (cgdriver.c:62-66). Behind
            its `pop bp` or `leave` come `dec bp` of an overlay's mark and the return, and nothing more; in an interrupt or a _saveregs function
            the other registers of the entry (frame.c:238-317). Behind a `pop ds` come those of DI, SI and BP. So what does anything else there, a call or a jump too, is not the compiler's,
            in any model and with any switch (left). That there is one return is not so: a far call of an address that was computed is a RETF (emitblk.c:338)
DS          is loaded at the entry of a _loadds, an interrupt or a huge function (frame.c:158-217), and nowhere else
flags       a condition is a comparison and its jump, or a carry and its second half, side by side (cgexpr.c). An interrupt
            leaves flags for C (_FLAGS, cgexpr.c:760), and a helper of the library that compares does (cgexpr.c:740):
            a function of the program does not
instructions  those that the code generator makes an op of (INSNS). It has a number for more (codeop.h: movs, cmps, scas, stos,
            rep, std, cld, lahf, rol, ror), and nothing in it uses them; LOOP is only the search of a switch
            (switch.c:166), PUSHF only for _FLAGS and for calling an interrupt (emitblk.c:184, cgcall.c:206, intrins.c:258),
            XCHG only of two registers (emithist.c:37)

What C can still do, and is taken for assembler: read a register it did not set, by its name (_BX, or _FLAGS after a call of
the program's own) or as a variable never set that has one; load _DS; and __emit__ any byte. The other way,
assembler code that does nothing of this cannot be told from the compiler's."""
import cfunc
from iced_x86 import Code, Decoder, FlowControl as FC, InstructionInfoFactory, Mnemonic as M, OpAccess, OpKind, Register as R

HALVES = {R.AX: ('AL', 'AH'), R.BX: ('BL', 'BH'), R.CX: ('CL', 'CH'), R.DX: ('DL', 'DH'), R.ES: ('ES',), R.AL: ('AL',), R.AH: ('AH',), R.BL: ('BL',), R.BH: ('BH',),
          R.CL: ('CL',), R.CH: ('CH',), R.DL: ('DL',), R.DH: ('DH',), R.EAX: ('AL', 'AH'), R.EBX: ('BL', 'BH'), R.ECX: ('CL', 'CH'), R.EDX: ('DL', 'DH')}
SCRATCH = {h for t in HALVES.values() for h in t}
KEPT = {R.SI: 'SI', R.DI: 'DI', R.BP: 'BP'}
READ = (OpAccess.READ, OpAccess.READ_WRITE, OpAccess.COND_READ, OpAccess.READ_COND_WRITE)
WRITE = (OpAccess.WRITE, OpAccess.READ_WRITE, OpAccess.COND_WRITE, OpAccess.READ_COND_WRITE)
JUMPS = (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH)
CARRY = (M.ADC, M.SBB, M.RCL, M.RCR)
# codeop.h, those of its ops that something in the code generator makes; CLI and STI are dos.h's disable() and enable() too
INSNS = {M.NOP, M.ADD, M.ADC, M.SUB, M.SBB, M.IMUL, M.IDIV, M.DIV, M.SHL, M.SHR, M.SAR, M.AND, M.OR, M.XOR, M.NEG, M.NOT, M.RCR, M.RCL, M.INC, M.DEC, M.OUT, M.IN, M.INT, M.INT3,
         M.PUSHF, M.CALL, M.LEAVE, M.POP, M.CMP, M.TEST, M.ENTER, M.PUSH, M.LEA, M.LES, M.XCHG, M.MOV, M.RET, M.RETF, M.IRET, M.CLI, M.STI, M.CBW, M.CWD, M.SAHF, M.LOOP, M.JMP, M.WAIT}
_info = InstructionInfoFactory()


def is_reg(i, op, r): return i.op_count > op and i.op_kind(op) == OpKind.REGISTER and i.op_register(op) == r


def entry(I):
    """(how many of the instructions I, in order, are the entry code of a function, the registers saved there), as
    EMIT_PROLOGUE writes it (frame.c:148), up to the pushes of an interrupt or a _saveregs function: its frame is behind them"""
    def pushes(k, regs): return len(I) >= k + len(regs) and all(I[k + n].mnemonic == M.PUSH and is_reg(I[k + n], 0, r) for n, r in enumerate(regs))
    def loads(k, r): return len(I) > k + 1 and I[k].mnemonic == M.MOV and is_reg(I[k], 0, r) and I[k].op1_kind == OpKind.IMMEDIATE16 and I[k + 1].mnemonic == M.MOV and is_reg(I[k + 1], 0, R.DS) and is_reg(I[k + 1], 1, r)
    every = {'SI', 'DI', 'DS', 'BP'}
    if pushes(0, (R.AX, R.BX, R.CX, R.DX, R.ES, R.DS, R.SI, R.DI, R.BP)): return (11 if loads(9, R.BP) else 9), every         # interrupt
    if pushes(0, (R.AX, R.CX, R.DX, R.BX, R.SP, R.BP, R.SI, R.DI, R.DS, R.ES)): return (12 if loads(10, R.BP) else 10), every  # _saveregs
    k = int(len(I) > 1 and I[0].mnemonic == M.INC and is_reg(I[0], 0, R.BP) and pushes(1, (R.BP,))); saved = set()               # overlays: a mark, and a frame
    if I and I[0].mnemonic == M.ENTER: k = 1; saved.add('BP')
    elif pushes(k, (R.BP,)) and len(I) > k + 1 and I[k + 1].mnemonic == M.MOV and is_reg(I[k + 1], 0, R.BP) and is_reg(I[k + 1], 1, R.SP):
        k += 2; saved.add('BP')
        while len(I) > k and I[k].mnemonic in (M.SUB, M.DEC) and is_reg(I[k], 0, R.SP): k += 1
    for r in (R.SI, R.DI):
        if pushes(k, (r,)): k += 1; saved.add(KEPT[r])
    if pushes(k, (R.DS,)):
        if loads(k + 1, R.AX): return k + 3, saved | {'DS'}
        if pushes(k + 1, (R.AX,)) and loads(k + 2, R.AX) and len(I) > k + 4 and I[k + 4].mnemonic == M.POP and is_reg(I[k + 4], 0, R.AX): return k + 5, saved | {'DS'}
    return k, saved


def why_not(ctx, fn, own):
    """what the function fn (cfunc.py's) does that the compiler does not, or None. own: the starts of the program's
    functions"""
    order = fn.order; ins = fn.ins; k, saved = entry([ins[p] for p in order[:16]])
    def used(i):
        """({what it reads}, {what it writes}) of the registers and the flags, a word read as the pair of its halves"""
        rd = set(); wr = set()
        for u in _info.info(i).used_registers():
            h = HALVES.get(u.register) or ((KEPT[u.register],) if u.register in KEPT else ('DS',) if u.register == R.DS and u.access in WRITE else ())
            if h and u.access in READ: rd.add(h)
            if h and u.access in WRITE: wr |= set(h)
        if i.mnemonic in (M.XOR, M.SUB, M.SBB) and i.op1_kind == OpKind.REGISTER and is_reg(i, 0, i.op1_register): rd.discard(HALVES.get(i.op1_register))
        if i.is_jcc_short_or_near or i.mnemonic in CARRY: rd.add(('flags',))
        if i.rflags_modified: wr.add('flags')
        return rd, wr
    known = {}; todo = []
    def reach(p, have):
        if p in ins and (p not in known or have - known[p]): known[p] = known.get(p, frozenset()) | have; todo.append(p)
    if k >= len(order): return None
    reach(order[k], frozenset()); uses = {p: used(ins[p]) for p in order}
    while todo:
        p = todo.pop(); i = ins[p]; fc = i.flow_control; have = known[p] | uses[p][1]
        if fc in (FC.CALL, FC.INDIRECT_CALL): have = have | SCRATCH; have = have - {'flags'} if fc == FC.INDIRECT_CALL or ctx.callee(i) in own else have | {'flags'}
        elif fc == FC.INTERRUPT: have = have | SCRATCH | {'flags'}
        if fc in (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH): reach(ctx.near(i), have)
        for t in fn.tables.get(p, ()): reach(t, have)
        if fc not in (FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH, FC.RETURN): reach(i.next_ip, have)
    for p in order[k:]:
        i = ins[p]; m = i.mnemonic; rd, wr = uses[p]; n = ins.get(i.next_ip)
        if m not in INSNS and not i.is_jcc_short_or_near and not 0xD8 <= i.op_code().op_code >> (8 if i.op_code().op_code > 0xFF else 0) <= 0xDF: return f'{i}: no instruction of the compiler\'s'
        if m == M.LOOP and not search(ctx, ins, i): return f'{i}: not the search of a switch'
        if m == M.PUSHF and not (n and (n.mnemonic in (M.CALL, M.CLI) or n.mnemonic == M.POP and HALVES.get(n.op0_register) or n.mnemonic == M.PUSH and is_reg(n, 0, R.CS))): return f'{i}: not for _FLAGS, nor to call an interrupt'
        if m == M.XCHG and i.op0_kind == OpKind.MEMORY: return f'{i}: with memory'
        for r in ('SI', 'DI', 'BP', 'DS'):
            if r not in saved and (r in wr or (r,) in rd): return f'{i}: {r}, not saved at the entry'
        if 'DS' in wr and m != M.POP: return f'{i}: DS, behind the entry'
        have = known.get(p)
        if have is None: continue
        for h in rd:
            if h[0] in KEPT.values(): continue
            if not set(h) & have: return f'{i}: {"flags" if h[0] == "flags" else h[0] if len(h) == 1 else h[0][0] + "X"} not set'
    return None


def left(fn):
    """what a function does once it has begun to undo its entry that is not the rest of the exit code, or None. That begins with `pop ds`, if the entry loaded DS,
    and `leave` or `pop bp` take the frame down. Where the function pushes the register again (DS for a far pointer, BP around an interrupt that loses it,
    in inline assembler) a POP can be of that one, and says nothing"""
    I = [fn.ins[p] for p in fn.order]; k, saved = entry(I[:16]); again = {i.op0_register for i in I[k:] if i.mnemonic == M.PUSH and i.op0_kind == OpKind.REGISTER}
    if len(saved) == 4 and I[0].mnemonic == M.PUSH and is_reg(I[0], 0, R.AX):                                             # an interrupt, _saveregs
        begins = (R.BP,); rest = [[(M.POP, r) for r in t] for t in ((R.DI, R.SI, R.DS, R.ES, R.DX, R.CX, R.BX, R.AX), (R.BX, R.BX, R.DX, R.CX, R.AX))]
    else: begins = tuple(r for r, n in ((R.BP, 'BP'), (R.DS, 'DS')) if n in saved); rest = [[], [(M.DEC, R.BP)]]
    for i in I[k:]:
        r = R.BP if i.mnemonic == M.LEAVE else i.op0_register if i.mnemonic == M.POP and i.op0_kind == OpKind.REGISTER and i.op0_register not in again else None
        if r not in begins: continue
        run = []; n = fn.ins.get(i.next_ip); down = r == R.BP
        while n is not None and n.flow_control != FC.RETURN:
            if down: run.append((n.mnemonic, n.op0_register if n.op_count and n.op0_kind == OpKind.REGISTER else None)); ok = any(run == t[:len(run)] for t in rest)
            else:
                down = 'BP' in saved and (n.mnemonic == M.LEAVE or n.mnemonic == M.POP and is_reg(n, 0, R.BP))
                ok = down or n.mnemonic == M.POP and n.op0_kind == OpKind.REGISTER and KEPT.get(n.op0_register) in saved or n.mnemonic == M.MOV and is_reg(n, 0, R.SP) and is_reg(n, 1, R.BP) or n.mnemonic in (M.FSTP, M.WAIT)
            if not ok: return f'{n}: behind {i}, where the compiler has only the rest of the exit code'
            n = fn.ins.get(n.next_ip)
        if n is None or down and run not in rest: return f'{i}: and no exit code behind it'
        if I[-1].ip > n.ip: return f'{I[-1]}: behind the exit code, which is the last of a function'
    return None


def foreign(ctx, fn, own):
    """what shows in its own code that a function is not the compiler's, or None: what the compiler can not write from C (why_not), what it does without its
    frame (left), what it takes from the stack and did not put there (takes), or an end that is none, since the compiler ends each with its return (frame.c). It is for one that has no right C:
    C can have __emit__, _AX and geninterrupt() in it, and then says so by itself"""
    w = why_not(ctx, fn, own) or left(fn)
    if w: return w
    i = takes(fn)
    if i is not None: return f'{i}: takes from the stack what it did not put there'
    last = fn.ins[max(fn.ins)]
    return None if last.flow_control in (FC.RETURN, FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH) else f'{last}: its last, and it runs on into what lies behind it'


def takes(fn):
    """the instruction that takes from the stack what the function has not put there, or None: a caller's register, an argument or the return
    address by a POP. The compiler gives back what it has saved and no more (a routine that removes its own arguments does so by RET n). What a routine
    it calls removes is not known here, so the depth is the most there can be"""
    seen = {}; times = {}; todo = [(fn.order[0], 0, None)]; much = 0x8000          # much: it is not known how deep, or a loop makes it deeper each time
    while todo:
        p, d, bp = todo.pop()
        while p in fn.ins and seen.get(p, -1) < d:
            times[p] = times.get(p, 0) + 1; d = much if times[p] > 3 else d; seen[p] = d; i = fn.ins[p]; m = i.mnemonic; fc = i.flow_control; word = lambda k: i.immediate(k) & 0xFFFF
            if m in (M.PUSH, M.PUSHF): d += 2
            elif m in (M.POP, M.POPF):
                d -= 2 if d < much else 0
                if d < 0: return i
            elif m == M.ENTER: bp = d + 2; d += 2 + word(0)
            elif m == M.LEAVE: d = max(0, (bp or 2) - 2)
            elif m == M.MOV and i.op_count == 2 and i.op1_kind == OpKind.REGISTER and is_reg(i, 0, R.BP) and i.op1_register == R.SP: bp = d
            elif m == M.MOV and i.op_count == 2 and is_reg(i, 0, R.SP): d = bp if i.op1_kind == OpKind.REGISTER and i.op1_register == R.BP and bp is not None else much
            elif m in (M.SUB, M.ADD, M.INC, M.DEC) and is_reg(i, 0, R.SP):
                n = 1 if m in (M.INC, M.DEC) else word(1) if i.op1_kind != OpKind.REGISTER else None; n = n - 0x10000 if n is not None and n >= 0x8000 else n
                d = much if n is None or d >= much else max(0, d + (n if m in (M.SUB, M.DEC) else -n))
            d = min(d, much)
            if fc in (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH) and i.op0_kind == OpKind.NEAR_BRANCH16: todo.append((fn.ctx.near(i), d, bp))
            for t in fn.tables.get(p, ()): todo.append((t, d, bp))
            if fc in (FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH, FC.RETURN): break
            p = i.next_ip
    return None


def search(ctx, ins, i):
    """is the LOOP i the step of LOWER_SWITCH_TABLE_SCAN (switch.c:106): `add bx,2` before it, and back to what takes a value of CS:[BX]?"""
    t = ins.get(ctx.near(i)); b = next((x for x in ins.values() if x.next_ip == i.ip), None)
    return bool(t and b and t.mnemonic in (M.MOV, M.CMP) and t.memory_base == R.BX and t.memory_segment == R.CS and b.op_count and is_reg(b, 0, R.BX) and b.mnemonic in (M.ADD, M.INC))


def cases(img, ins, i, start, org=0):
    """where the indirect jump i goes, when it is of a switch the compiler made, or None. ins: the instructions
    read so far of the function that begins at start; org: where its code segment begins. A switch has a table only in
    two forms (switch.c: LOWER_SWITCH), and compares alone in the others:

        dense   cmp bx,N; ja DEFAULT; shl bx,1; jmp cs:[bx+T]       N + 1 words at T (switch.c:266; the shift and the jump: emitfunc.c:70)
        search  mov cx,N; mov bx,T; L: ... cs:[bx] ...; je J; add bx,2; loop L; jmp DEFAULT; J: jmp cs:[bx+2N]
                N values at T and N words behind them (switch.c:106); of a long, N high words between, and [bx+4N]

    The tables come behind the function's code (cgdriver.c:66), and each word is a label of its own function"""
    before = {x.next_ip: x for x in ins.values()}; b = lambda x: before.get(x.ip) if x else None
    def imm(x, r): return x is not None and x.mnemonic == M.MOV and is_reg(x, 0, r) and x.op1_kind == OpKind.IMMEDIATE16
    got = cfunc.switch_table(img, ins, i, org)
    if not got: return None
    T, to, find = got
    if find is None:
        s = b(i); j = b(s)
        if not (s and s.mnemonic == M.SHL and is_reg(s, 0, R.BX) and s.op1_kind == OpKind.IMMEDIATE8 and s.immediate(1) == 1): return None
        if j and j.mnemonic == M.JMP and j.op0_kind == OpKind.NEAR_BRANCH16: j = b(j); far = True                     # the default too far for a short jump
        else: far = False
        c = b(j)
        if not (j and c and j.mnemonic == (M.JBE if far else M.JA) and c.mnemonic == M.CMP and is_reg(c, 0, R.BX) and len(to) == c.immediate(1) + 1): return None
        first = T
    else:
        x = ins[find[0]]; c = b(x); first = find[1]; n = len(to)
        if not (imm(x, R.BX) and imm(c, R.CX) and i.memory_displacement in (2 * n, 4 * n)): return None
        L = ins.get(x.next_ip)
        if not (L and L.mnemonic in (M.MOV, M.CMP) and L.memory_base == R.BX and L.memory_segment == R.CS): return None
    return to if i.next_ip <= first and all(start <= t < first for t in to) else None


def behind_exit(ctx, fn, limit):
    """where the exit code ends of a function that never comes to it (`for (;;)` with no way out), or None. The compiler
    writes it always, once and behind all the function's code (cgdriver.c:62-66, frame.c:270), without -O what
    nothing reaches before it too (jumpopt.c): the first RET is the function's own. It has to undo the entry:
    `pop ds`, `pop di`, `pop si`, `mov sp,bp` if there are locals, `pop bp`, and RET"""
    if any(i.flow_control == FC.RETURN for i in fn.ins.values()): return None
    p = max(i.next_ip for i in fn.ins.values()); run = []; limit = min([limit] + [t[1] if t else fn.tabat[j] for j in fn.tabat for t in (fn.search.get(j),)])
    while p < limit:
        i = Decoder(16, ctx.image[p:min(p + 16, limit)], ip=p).decode()
        if i.code == Code.INVALID: return None
        run.append(i); p = i.next_ip
        if i.flow_control == FC.RETURN: break
    else: return None
    back = run[-2::-1]; k = 0
    def step(ok):
        nonlocal k
        if k < len(back) and ok(back[k]): k += 1; return True
        return False
    if getattr(fn, 'marked', False) and not step(lambda i: i.mnemonic == M.DEC and is_reg(i, 0, R.BP)): return None
    if fn.bp and not (step(lambda i: i.mnemonic == M.LEAVE) or step(lambda i: i.mnemonic == M.POP and is_reg(i, 0, R.BP)) and (step(lambda i: i.mnemonic == M.MOV and is_reg(i, 0, R.SP) and is_reg(i, 1, R.BP)) or not fn.frame)): return None
    for r in fn.saved:
        if not step(lambda i: i.mnemonic == M.POP and is_reg(i, 0, {'si': R.SI, 'di': R.DI, 'ds': R.DS}[r])): return None
    return p

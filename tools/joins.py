"""What the code of a function shows of line numbers (-y, or -v, which gives the same code). Asked by exeobj.signs.

With them the compiler puts marks, ops that make no code, at the start of what each statement gives (flowblk.c, line_marks). A block with nothing but marks counts
as one with code where -O joins the ends of blocks that go on at one place (crossjmp.c, continuation), and where it takes a jump out (jumpopt.c). So the mark of
the jump behind an `if` with an `else`, of a `break`, `continue` or `goto`, hides an end from the others when a label parts the two:

    if (a) { if (b) f(); } else { g(); f(); }           je T; call f; jmp T; ...; call g; call f; T:

Without marks the first `call f` is a jump to the second. Where nothing parts them, `if (a) { h(); f(); } else { g(); f(); }`, the end and its jump are one block,
and are joined with marks too. So a joined end shows nothing, and two equal ends left apart are the sign. It has other explanations: the two are one only in their
bytes (variables that share a place or a register, 65535 and -1, a call whose value one of them uses), the arms of a `?:`, -G, which compares each end only with
the one that falls into the place, and what is not compared again when another pair was joined there (crossjmp.c, CROSS_JUMP_PASS). Without -O nothing is joined.

state()     0  no jump: nothing of it can be there
            1  a jump: what the source has can come out otherwise with marks, and the code does not say so. Worth a trial only for one that comes near without them
            2  two equal ends apart, that something else can explain: worth a trial
            3  and nothing of the above does: with -O, a proof. The end is a call of one function, or a change of one variable by a number, and stands behind a
               conditional jump that goes where it goes on"""
from iced_x86 import FlowControl as FC, Mnemonic as M, OpKind, Register as R

GOES = (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH, FC.INDIRECT_BRANCH, FC.RETURN)


def same(i, j, near):
    """are two instructions the same bytes, but for the place a near call or jump is written from?"""
    if i.code != j.code or i.op_count != j.op_count or i.segment_prefix != j.segment_prefix: return False
    for k in range(i.op_count):
        a = i.op_kind(k)
        if a != j.op_kind(k): return False
        if a == OpKind.NEAR_BRANCH16: v = [near(x) for x in (i, j)]
        elif a == OpKind.FAR_BRANCH16: v = [(x.far_branch_selector, x.far_branch16) for x in (i, j)]
        elif a == OpKind.REGISTER: v = [x.op_register(k) for x in (i, j)]
        elif a == OpKind.MEMORY: v = [(x.memory_base, x.memory_index, x.memory_displacement) for x in (i, j)]
        else: v = [x.immediate(k) for x in (i, j)]
        if v[0] != v[1]: return False
    return True


def drops(i):
    """does it take words off the stack, as behind a call?"""
    return i.op_count > 0 and i.op0_kind == OpKind.REGISTER and (i.mnemonic == M.POP and i.op0_register == R.CX or i.mnemonic in (M.INC, M.ADD) and i.op0_register == R.SP)


def plain(i):
    """can two of these be equal in their bytes and not be the same to the compiler? Not a direct call, nor a variable of the program's changed by a small number"""
    if i.flow_control == FC.CALL: return True
    if not i.op_count or i.op0_kind != OpKind.MEMORY or i.memory_base != R.NONE or i.memory_index != R.NONE: return False
    return i.op_count == 1 or i.op1_kind == OpKind.IMMEDIATE8 and i.immediate(1) < 0x80 or i.op1_kind in (OpKind.IMMEDIATE16, OpKind.IMMEDIATE8TO16) and i.immediate(1) & 0xFFFF < 0x8000


def state(I, near, speed=None, more=()):
    """I: the function's instructions, in their order; near(i): where one goes; speed: is it compiled with -G? None: not known. more: other places something goes to"""
    at = {i.ip: n for n, i in enumerate(I)}; jumps = [n for n, i in enumerate(I) if i.flow_control == FC.UNCONDITIONAL_BRANCH and i.op0_kind == OpKind.NEAR_BRANCH16]
    if not jumps: return 0
    goes = {near(i) for i in I if i.flow_control in GOES[:2] and i.op0_kind == OpKind.NEAR_BRANCH16} | set(more); to = {}; best = 1
    ends = lambda n, t: n > 0 and I[n - 1].next_ip == t and I[n - 1].flow_control not in GOES
    def begins(n):
        """the first instruction of the run that ends with n"""
        while n and I[n].ip not in goes and I[n - 1].flow_control not in GOES: n -= 1
        return n
    for n in jumps:
        if near(I[n]) in at and ends(n, I[n].ip): to.setdefault(near(I[n]), []).append(n - 1)
    for t, J in to.items():
        fall = [at[t] - 1] if ends(at[t], t) else []; of = {n: begins(n) for n in fall + J}
        joined = any(b and I[b].ip in goes and I[b - 1].flow_control not in GOES for b in of.values())
        for x, y in [(a, b) for a in fall for b in J] + ([(a, b) for k, a in enumerate(J) for b in J[k + 1:]] if speed is not True else []):
            if not same(I[x], I[y], near): continue
            best = 2
            if joined or x not in fall and speed is not False or not any(n not in fall and of[n] and I[of[n] - 1].flow_control == FC.CONDITIONAL_BRANCH and near(I[of[n] - 1]) == t for n in (x, y)): continue
            a, b = x, y
            while a > of[x] and b > of[y] and drops(I[a]) and same(I[a], I[b], near): a -= 1; b -= 1
            # (behind other words dropped the calls are two)
            if same(I[a], I[b], near) and plain(I[a]) and (a == x or I[a].flow_control == FC.CALL): return 3
    return best

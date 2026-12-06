"""Drive tools/rungame.mjs's interactive mode from Python: one DOS session, steps
sent one at a time, dumps returned as bytes, so the next keys can depend on the game's state.

    from rungame_session import Session
    with Session('game/data', 'build/LINK/out/GAME.EXE', 'build/play/', as_name='GAME.EXE') as s:
        s.steps('w:10000', 'k:Enter')
        b = s.dump('st', '@Some marker+100', 0x20)       # bytes
        if b[3] == 2: s.step('h:ArrowRight:300')

Each step is a rungame step (w: k: h: s: d: p: m:); step() returns the lines rungame printed for it.

Breakpoints: two more steps, handled here, so any program can be held at an address:
    b:ADDR       save the 2 bytes at ADDR (physical hex, or @TEXT+HEX as d:) and write `jmp $` (EB FE) there:
                 a CPU that reaches ADDR spins, its stack and registers as they were, while the next steps
                 (w:, d:) run; the timer interrupt still pushes ADDR's offset (IP), CS and flags on its stack
    u:ADDR       put the saved bytes back: the program goes on from ADDR
ADDR must be the first byte of an instruction of 2 bytes or more (or two instructions nothing jumps
between). s.held(ADDR) is a context manager that does both.

Helpers around them, for any real-mode program.
    s.find(TEXT)                       the physical address of TEXT in guest memory (an m: step), or None
    s.is_held(ADDR, STACK, LEN)        is the CPU spinning at the b: at ADDR? The timer interrupt pushes the
                                       held IP and CS on the stack: a word pair (ip, cs) with cs*16 + ip ==
                                       ADDR in the LEN bytes at STACK (physical) says so (no symbols needed)
    s.wait_held(ADDR, STACK, LEN, tries=8, ms=100)   w: steps until is_held, True or False
    s.breaks()                         the breaks now set
    s.set_stack(STACK, LEN)            BUMPY: from then on a b: step zeroes the stale pairs of its address,
                                       so is_held and the helpers below see only pairs pushed with the break set
                                       (the helpers record the area they are given, too)
    b: refuses (ValueError) an address that holds a one-byte ret (C3, CB, CF): the break's second byte would
    overwrite what follows (s.allow_ret_break = True takes the check away)
    s.stopped_at(STACK, LEN, ms=150, tries=8)   (up to TRIES waits of MS for the pair) {ADDR: 'fresh'} for each set break the CPU is held at
                                       now, proved by zeroing the pushed pair and seeing it pushed again
                                       (a stale pair is not reported; 'seen': not zeroed, ADDR follows a call)
    s.step_frame(ADDR, STACK, LEN, ms=20)            from a hold at ADDR: u:, w:MS, b: again and wait
                                       until held once more: the program runs about one pass of its loop
    s.step_loop(A, B, STACK, LEN)      exact: from a hold at A, hold at B (a later point of the same
                                       loop pass), then at A again: one pass, whatever the timing (b:B, u:A,
                                       wait held at B; b:A, u:B, wait held at A)

From the shell, a session another process feeds:

    python3 tools/rungame_session.py --fifo PATH --data DIR [--as NAME] EXE OUTPREFIX [STEP...]

runs STEP... first, then makes PATH a named pipe and reads steps from it, a line each (several
steps on one line, separated by `;` (a step may hold spaces: @TEXT markers), run in turn; `q` ends the session). Each reply goes to
PATH.out, appended: `> LINE`, the lines rungame printed (a dump's `hex NAME BYTES` among them), then
`ok`. So: `echo 'k:Enter; d:c:@MARK+10:1' > PATH; tail -f PATH.out`. A writer that closes the pipe does not
end the session; the next writer goes on where it stopped. PATH.out says `ready` once the first
steps are done.
"""
import os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))


class Session:
    def __init__(self, data, exe, prefix, as_name=None, skip=()):
        cmd = ['node', os.path.join(HERE, 'rungame.mjs'), '--data', os.path.expanduser(data)]
        if as_name: cmd += ['--as', as_name]
        for s in skip: cmd += ['--skip', s]
        # abspath drops a trailing slash, which makes a directory prefix a file-name prefix
        pre = os.path.abspath(os.path.expanduser(prefix)) + (os.sep if prefix.endswith(('/', os.sep)) else '')
        cmd += [os.path.abspath(exe), pre, '-']
        self.p = subprocess.Popen(cmd, cwd=os.path.dirname(HERE), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self._until_ready()                       # the game has been loaded

    def _until_ready(self):
        out = []
        for line in self.p.stdout:
            line = line.rstrip('\n')
            if line == 'ready': return out
            out.append(line)
        raise RuntimeError('rungame ended: ' + ' | '.join(out[-3:]))

    def step(self, st):
        if st.startswith(('b:', 'u:')): return self._brk(st)
        self.p.stdin.write(st + '\n'); self.p.stdin.flush()
        return self._until_ready()

    def _brk(self, st):
        addr = st[2:]; saved = getattr(self, '_saved', None)
        if saved is None: saved = self._saved = {}
        if st[0] == 'b':
            if addr not in saved:
                two = self.dump('brk', addr, 2)
                # A break is two bytes. On a one-byte ret its second byte is the first byte of
                # whatever follows, often the next routine, which may be called before the ret is reached
                # (a break on a walker's retn broke the routine the walker calls)
                if two[0] in self.RETS and not getattr(self, 'allow_ret_break', False):
                    raise ValueError(f'b:{addr}: a one-byte ret ({two[0]:02X}) is there: the break\'s second byte would overwrite '
                                     f'what follows it ({two[1]:02X}); break on an instruction of two bytes or more before it')
                saved[addr] = two
            out = self.step(f'p:{addr}:EBFE') + [f'break {addr} (saved {saved[addr].hex().upper()})']
            area = getattr(self, '_stack', None)
            if area: self.clear_pairs(addr, *area)     # A pair seen from now on was pushed with the break set
            return out
        if addr not in saved: return [f'no break at {addr}']
        return self.step(f'p:{addr}:{saved.pop(addr).hex().upper()}') + [f'unbreak {addr}']

    def find(self, text):
        for l in self.step('m:' + text):
            if l.startswith('memory ') and '0x' in l: return int(l.split(': ')[1].split()[0], 16)
        return None

    RETS = (0xC3, 0xCB, 0xCF)        # retn, retf, iret: one byte each

    def set_stack(self, stack, length):
        """Tell the session where the program's stack is (physical address, length). From then
        on every b: step zeroes the stale IP:CS pairs of its address (clear_pairs), so that is_held,
        wait_held, step_frame and step_loop cannot take a pair left by an earlier hold for a new one. Those
        helpers also record the area they are given."""
        self._stack = (stack, length)

    def _pairs(self, a, stack, length):
        import struct
        d = self.dump('held', '%X' % stack, length)
        return [i for i in range(len(d) - 3) if struct.unpack_from('<H', d, i + 2)[0] * 16 + struct.unpack_from('<H', d, i)[0] == a]

    def _after_far_call(self, a):
        """does a far call end right before A (9A ptr16:16, or FF /3 with a 0-, 1- or 2-byte operand)? Then an
        IP:CS pair for A on the stack may be a live return address and must not be zeroed. (A near call
        pushes the IP only; the word above it would have to equal the code segment by chance.)"""
        pre = self.dump('pre', '%X' % (a - 5), 5) if a >= 5 else b''
        return len(pre) == 5 and (pre[0] == 0x9A or any(pre[k] == 0xFF and (pre[k + 1] >> 3) & 7 == 3 for k in (1, 2, 3)))

    def clear_pairs(self, addr, stack, length):
        """zero every IP:CS pair for ADDR in the stack area; the number zeroed, or None if ADDR follows a far
        call (nothing is touched)"""
        a = int(addr, 16) if isinstance(addr, str) else addr
        if self._after_far_call(a): return None
        at = self._pairs(a, stack, length)
        for i in at: self.step('p:%X:00000000' % (stack + i))
        return len(at)

    def is_held(self, addr, stack, length):
        import struct
        self._stack = (stack, length)
        a = int(addr, 16) if isinstance(addr, str) else addr
        d = self.dump('held', '%X' % stack, length)
        w = [struct.unpack('<H', d[i:i + 2])[0] for i in range(0, len(d) - 1, 2)]
        return any(w[i + 1] * 16 + w[i] == a for i in range(len(w) - 1))

    def wait_held(self, addr, stack, length, tries=8, ms=100):
        for _ in range(tries):
            if self.is_held(addr, stack, length): return True
            self.step(f'w:{ms}')
        return self.is_held(addr, stack, length)

    def breaks(self):
        """the addresses (hex strings, as given to b:) of the breaks now set"""
        return sorted(getattr(self, '_saved', {}))

    def stopped_at(self, stack, length, ms=150, tries=8):
        """Which of the breaks now set holds the CPU, {ADDR: 'fresh' | 'seen'}; {} if none.
        is_held alone cannot tell a hold from a stale interrupt frame left on the stack by an earlier hold
        (or by an interrupt that happened to arrive at ADDR), and a b: step says nothing about being reached.
        Here every (ip, cs) pair for ADDR in the stack area is zeroed (both words), and after MS ms (up to TRIES times MS) the
        area is read again: a pair that is back was pushed by a timer interrupt since, so the CPU is at
        ADDR now ('fresh'); a pair that stays away was stale and is not reported. s.stop_log then
        holds, per break, (ADDR, pairs found, waits made, result). The zeroed words lie under
        the stack pointer of a held program. Not zeroed, and reported as 'seen' only: an ADDR that follows a
        far call (its pair could be a live return address; near calls no longer count). A break in code that runs with
        interrupts off is never seen."""
        out = {}; log = self.stop_log = []             # Per break (ADDR, pairs found, waits made, result)
        for addr in self.breaks():
            a = int(addr, 16); n = len(self._pairs(a, stack, length))
            if not n: log.append((addr, 0, 0, None)); continue
            if self.clear_pairs(a, stack, length) is None: out[addr] = 'seen'; log.append((addr, n, 0, 'seen')); continue
            w = 0
            for _ in range(tries):                     # A slow emulator may take longer than MS to tick;
                self.step(f'w:{ms}'); w += 1           # a stale pair never comes back, so waiting on is safe
                if self._pairs(a, stack, length): out[addr] = 'fresh'; break
            log.append((addr, n, w, out.get(addr)))
        return out

    def step_frame(self, addr, stack, length, ms=20):
        a = addr if isinstance(addr, str) else '%X' % addr
        self.step('u:' + a); self.step(f'w:{ms}'); self.step('b:' + a)
        return self.wait_held(addr if not isinstance(addr, str) else int(addr, 16), stack, length)

    def step_loop(self, a, b, stack, length, tries=20):
        A = a if isinstance(a, str) else '%X' % a; B = b if isinstance(b, str) else '%X' % b
        self.step('b:' + B); self.step('u:' + A)
        if not self.wait_held(int(B, 16), stack, length, tries, 20): return False
        self.step('b:' + A); self.step('u:' + B)
        return self.wait_held(int(A, 16), stack, length, tries, 20)

    def held(self, addr):
        import contextlib
        @contextlib.contextmanager
        def cm():
            self.step('b:' + addr)
            try: yield self
            finally: self.step('u:' + addr)
        return cm()

    def steps(self, *sts):
        return [self.step(s) for s in sts]

    def dump(self, name, addr, length):
        for line in self.step(f'd:{name}:{addr}:{length:X}'):
            if line.startswith(f'hex {name} '): return bytes.fromhex(line.split(' ', 2)[2])
        raise RuntimeError(f'dump {name} at {addr}: no data')

    def close(self):
        if self.p.poll() is None:
            try:
                self.p.stdin.write('q\n'); self.p.stdin.close()
            except BrokenPipeError: pass
            self.p.wait(timeout=60)
        return self.p.returncode

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog='rungame_session.py')
    ap.add_argument('--fifo', required=True); ap.add_argument('--data', required=True)
    ap.add_argument('--as', dest='as_name'); ap.add_argument('--skip', action='append', default=[])
    ap.add_argument('exe'); ap.add_argument('prefix'); ap.add_argument('steps', nargs='*')
    a = ap.parse_args(argv)
    fifo = os.path.abspath(a.fifo); out = fifo + '.out'
    if os.path.exists(fifo): os.remove(fifo)
    os.mkfifo(fifo)
    o = open(out, 'w', buffering=1)
    try:
        with Session(a.data, a.exe, a.prefix, as_name=a.as_name, skip=a.skip) as s:
            for st in a.steps: s.step(st)
            o.write('ready\n')
            while True:
                with open(fifo) as f:                 # blocks until a writer opens it
                    for line in f:
                        line = line.strip()
                        if not line: continue
                        if line == 'q': o.write('> q\nbye\n'); return 0
                        o.write('> ' + line + '\n')
                        for st in (x.strip() for x in line.split(';')):
                            if not st: continue
                            for l in s.step(st): o.write(l + '\n')
                        o.write('ok\n')
    finally:
        o.close()
        if os.path.exists(fifo): os.remove(fifo)


if __name__ == '__main__':
    import sys
    sys.exit(main(sys.argv[1:]))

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
    s.held_now(ADDR, STACK, LEN, ms=10)   BUMPY: the hold proved without writing: a pair for ADDR is on the
                                       stack and the stack reads the same MS ms later (is_held is this)
    s.stopped_at(STACK, LEN, ms=150, tries=8)   {ADDR: 'still'} for each set break the CPU is held at now
                                       (held_now, asked up to TRIES times); s.stop_log says what was seen
    s.set_stack(STACK, LEN)            records the stack area (b: then zeroed stale pairs; no more)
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
            return out     # No write to the stack here (an earlier pass zeroed stale pairs: see held_now)
        if addr not in saved: return [f'no break at {addr}']
        return self.step(f'p:{addr}:{saved.pop(addr).hex().upper()}') + [f'unbreak {addr}']

    def find(self, text):
        for l in self.step('m:' + text):
            if l.startswith('memory ') and '0x' in l: return int(l.split(': ')[1].split()[0], 16)
        return None

    RETS = (0xC3, 0xCB, 0xCF)        # retn, retf, iret: one byte each

    def set_stack(self, stack, length):
        """Tell the session where the program's stack is (physical address, length). From then
        on the helpers know it. (every b: step then zeroed the stale pairs of its address; no
        write is made any more, is_held itself tells a stale pair from a hold: held_now.)"""
        self._stack = (stack, length)

    def _pairs(self, a, stack, length):
        import struct
        d = self.dump('held', '%X' % stack, length)
        return [i for i in range(len(d) - 3) if struct.unpack_from('<H', d, i + 2)[0] * 16 + struct.unpack_from('<H', d, i)[0] == a]

    def held_now(self, addr, stack, length, ms=10):
        """Is the CPU spinning at the break at ADDR, proved without writing: an IP:CS pair for ADDR
        is in the stack area, and the area from the highest such pair up reads the same MS ms later. A held CPU
        changes nothing on its stack (the timer pushes the same words in the same place); a program that
        runs on past a stale pair changes its stack. An earlier pass zeroed the pair instead and waited for it to
        come back; that write could land while the timer handler that pushed the pair was still running, and
        the handler then returned to 0000:0000. A dump taken in the middle of a handler differs
        from the next one: the answer is then False once, so callers ask again (wait_held, stopped_at).
        Not told apart: a stale pair under a program that waits without touching its stack."""
        a = int(addr, 16) if isinstance(addr, str) else addr
        self._stack = (stack, length)
        d1 = self.dump('held', '%X' % stack, length)
        ps = self._pairs_in(d1, a)
        if not ps: return False
        self.step(f'w:{ms}')
        d2 = self.dump('held', '%X' % stack, length)
        # compared from the highest pair up: below it is the room the interrupt handlers use, and what they
        # leave there differs from tick to tick (the whole-area test failed 21 times in a row at the
        # route's pass 427 and made every pass slower); the held program's own stack is at and above the pair
        return d1[ps[-1]:] == d2[ps[-1]:]

    @staticmethod
    def _pairs_in(d, a):
        import struct
        return [i for i in range(len(d) - 3) if struct.unpack_from('<H', d, i + 2)[0] * 16 + struct.unpack_from('<H', d, i)[0] == a]

    def is_held(self, addr, stack, length):
        return self.held_now(addr, stack, length)

    def wait_held(self, addr, stack, length, tries=8, ms=100):
        for _ in range(tries):
            if self.is_held(addr, stack, length): return True
            self.step(f'w:{ms}')
        return self.is_held(addr, stack, length)

    def breaks(self):
        """the addresses (hex strings, as given to b:) of the breaks now set"""
        return sorted(getattr(self, '_saved', {}))

    def stopped_at(self, stack, length, ms=150, tries=8):
        """Which of the breaks now set holds the CPU, {ADDR: 'still'}; {} if none.
        A b: step says nothing about being reached, and a pair on the stack may be a stale one. For every
        set break with a pair in the stack area, held_now is asked up to TRIES times (MS ms between its two
        dumps): the pair is there and the stack does not change. Nothing is written (an earlier pass zeroed the
        pair: see held_now). s.stop_log holds, per break, (ADDR, pairs found, tries made, result). A break
        in code that runs with interrupts off is never seen."""
        out = {}; log = self.stop_log = []             # Per break (ADDR, pairs found, tries made, result)
        for addr in self.breaks():
            a = int(addr, 16); n = len(self._pairs(a, stack, length))
            if not n: log.append((addr, 0, 0, None)); continue
            w = 0
            for _ in range(tries):                     # a dump in the middle of the timer's handler: ask again
                w += 1
                if self.held_now(a, stack, length, ms): out[addr] = 'still'; break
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

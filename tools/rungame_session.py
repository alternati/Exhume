"""Drive tools/rungame.mjs's interactive mode from Python: one DOS session, steps
sent one at a time, dumps returned as bytes, so the next keys can depend on the game's state.

    from rungame_session import Session
    with Session('game/data', 'build/LINK/out/GAME.EXE', 'build/play/', as_name='GAME.EXE') as s:
        s.steps('w:10000', 'k:Enter')
        b = s.dump('st', '@Some marker+100', 0x20)       # bytes
        if b[3] == 2: s.step('h:ArrowRight:300')

Each step is a rungame step (w: k: h: s: d: p: m:); step() returns the lines rungame printed for it.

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
        self.p.stdin.write(st + '\n'); self.p.stdin.flush()
        return self._until_ready()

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

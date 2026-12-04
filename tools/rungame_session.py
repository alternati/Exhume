"""Drive tools/rungame.mjs's interactive mode from Python: one DOS session, steps
sent one at a time, dumps returned as bytes, so the next keys can depend on the game's state.

    from rungame_session import Session
    with Session('game/data', 'build/LINK/out/GAME.EXE', 'build/play/', as_name='GAME.EXE') as s:
        s.steps('w:10000', 'k:Enter')
        b = s.dump('st', '@Some marker+100', 0x20)       # bytes
        if b[3] == 2: s.step('h:ArrowRight:300')

Each step is a rungame step (w: k: h: s: d: p: m:); step() returns the lines rungame printed for it.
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

"""Classify every row of a C file's target table from the last build, without compiling.

    python3 tools/progress.py SRC [--names]

Each row is one of:
  exact       the function's bytes equal the original (fixups masked, as match.py does);
  call-only   the only differing bytes are the rel16 operands of near calls (E8) in the original:
              the callee sits elsewhere in this build because other functions are missing or
              have the wrong size. These usually become exact as the file fills in;
  differing   any other difference, or the wrong size;
  missing     no public of that name in the object (not written yet, or static).
It prints counts and bytes per class, and with --names the rows that are not exact. match.py's
own count is the `exact` bytes. Use it on a large file to measure progress; the match is
still decided by match.py (WHOLE SEGMENT MATCHES) and verify.py.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from omf import module_masked, publics


def main(argv):
    path, a = config.pop_config(argv)
    if not a or a[0].startswith('-'):
        print(__doc__); return 2
    cfg = config.load(path)
    src = a[0]; stem = cfg.stem(src); seg, _ = cfg.directives(src)
    obj = open(cfg.obj(stem), 'rb').read()
    _, segs, data, mask, _ = module_masked(obj)
    ci = [i for i, (sn, cn, ln) in enumerate(segs, 1) if ln and cfg.is_code_class(cn)][0]
    pubs = publics(obj); code = data[ci]; cm = mask[ci]
    starts = sorted(p[1] for p in pubs.values() if p[0] == ci)
    base, size, rows, org = cfg.load_targets(seg); exe = cfg.exe
    from iced_x86 import Decoder
    cls = {'exact': [], 'call-only': [], 'differing': [], 'missing': []}
    for c, ida, off, sz in rows:
        p = pubs.get(cfg.mangle(c))
        if not p or p[0] != ci:
            cls['missing'].append((c, sz, '')); continue
        o = p[1]; nxt = min([q for q in starts if q > o] + [len(code)])
        if nxt - o != sz:
            cls['differing'].append((c, sz, f'size 0x{nxt - o:X} want 0x{sz:X}')); continue
        mine = code[o:nxt]; m = cm[o:nxt]; orig = exe[base + off:base + off + sz]
        diffs = [k for k in range(sz) if not m[k] and mine[k] != orig[k]]
        if not diffs:
            cls['exact'].append((c, sz, '')); continue
        calls = set()
        for ins in Decoder(16, bytes(orig), ip=0):
            if orig[ins.ip] == 0xE8 and ins.len == 3: calls |= {ins.ip + 1, ins.ip + 2}
        if all(k in calls for k in diffs): cls['call-only'].append((c, sz, ''))
        else: cls['differing'].append((c, sz, f'{len(diffs)} bytes differ'))
    for k, v in cls.items():
        print(f'{k:10} {len(v):4d} functions {sum(s for _, s, _ in v):6d} bytes')
    if '--names' in a:
        for k in ('call-only', 'differing', 'missing'):
            for c, s, why in cls[k]: print(f'  {k:10} {c} 0x{s:X} {why}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

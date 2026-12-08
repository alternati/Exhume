"""Redistribute a project's existing shared headers to a new headergen plan.

    python3 tools/headermove.py [--config PATH] PLAN.toml --dissolve A.h,B.h [--loop N] [--write | --check]
    python3 tools/headermove.py [--config PATH] --all [--write | --check]

--all: the plan is [rename] headers_plan and every header of [project] include but [rename]
headers_keep is dissolved, as tools/rename.py does after a rename. --check writes nothing: it
exits 1, listing the files, when the result differs from the project's tree (BUMPY: the
gate's check that the tree is at the header pass's fixed point, so a rename gives it back).

tools/headergen.py's normal mode moves declarations that sources make themselves; headers that
already exist are taken as given, so a new plan (one header per subsystem instead of two) finds
almost nothing to move. This does what was done by hand for BUMPY:
  1. copy [project] src (with its include directory) to <build>/headermove/src, under a config
     of its own (src and build there; root, symbols and the rest as the project's);
  2. in the copy, replace each `#include "A.h"` of a dissolved header by the header's text, at
     the same place (so every name is first seen where it was: the order ties do not move),
     without its include guard and its own #include lines of other project headers that the
     source includes anyway, its column-0 comments and `struct X;` lines (headergen writes them
     again); then delete the dissolved headers;
  3. run headergen on the copy with PLAN (--base: a second copy of step 2's result, --write,
     --loop N: the fast gate under the copy's config);
  4. with --write, and only when headergen's loop ended with the fast gate passing, copy the
     copy's sources and headers back into [project] src and delete the dissolved headers there.
Then run the full gate. The order-tie list usually changes (names first seen in other headers):
when the exact link is identical, record it (gate.py ties --write, `make ties`).
"""
import os, re, sys, shutil, subprocess, glob
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config


def main(argv):
    path, a = config.pop_config(argv)
    cfg = config.load(path)
    def take(flag, default=None):
        if flag in a: i = a.index(flag); v = a[i + 1]; del a[i:i + 2]; return v
        return default
    dissolve = [h for h in (take('--dissolve') or '').split(',') if h]
    loop = take('--loop', '4'); write = '--write' in a; check = '--check' in a
    rest = [x for x in a if not x.startswith('--')]
    if '--all' in a:
        rc = cfg.raw.get('rename', {})
        if rest or dissolve or not rc.get('headers_plan'): sys.exit(__doc__ + '\n--all: needs [rename] headers_plan, and no PLAN or --dissolve')
        rest = [os.path.join(cfg.root, rc['headers_plan'])]
        keep = set(rc.get('headers_keep', []))
        dissolve = sorted(h for h in os.listdir(cfg.include) if h.upper().endswith('.H') and h not in keep)
    if len(rest) != 1 or not dissolve or (write and check): sys.exit(__doc__)
    plan = os.path.abspath(rest[0])
    inc_rel = os.path.relpath(cfg.include, cfg.src)
    if inc_rel.startswith('..'): sys.exit('[project] include must be inside [project] src')
    work = os.path.join(cfg.build, 'headermove'); shutil.rmtree(work, ignore_errors=True)
    src = os.path.join(work, 'src'); shutil.copytree(cfg.src, src)
    inc = os.path.join(src, inc_rel)
    for h in dissolve:
        if not os.path.exists(os.path.join(inc, h)): sys.exit(f'{h}: not in {cfg.include}')
    texts = {}
    for h in dissolve:
        t = open(os.path.join(inc, h), encoding='latin1').read()
        t = re.sub(r'^\s*#\s*(ifndef|define|endif)\b.*\n', '', t, flags=re.M)      # the guard
        t = re.sub(r'^\s*#\s*include\s+"[^"]+"\s*\n', '', t, flags=re.M)          # project headers
        # headergen writes the headers' own comments and `struct X;` lines again: inline only the
        # declarations (with their trailing comments), or the leftovers stay in the sources
        t = re.sub(r'(?ms)^/\*.*?\*/[ \t]*\n', '', t)
        t = re.sub(r'(?m)^(struct|union)\s+\w+\s*;[ \t]*\n', '', t)
        t = re.sub(r'\n{3,}', '\n\n', t).strip('\n') + '\n'
        texts[h] = t
    n = 0
    for p in glob.glob(os.path.join(src, '**', '*'), recursive=True):     # Subdirectories of src
        if not p.upper().endswith(('.C', '.H')) or os.path.isdir(p): continue
        if os.path.commonpath([os.path.abspath(p), os.path.abspath(inc)]) == os.path.abspath(inc): continue
        r = os.path.relpath(p, src)   # [project] exclude (a port's own C) is not the DOS build's: left alone
        if any(r == x or r.startswith(x + os.sep) for x in [os.path.relpath(e, cfg.src) for e in cfg.exclude]): continue
        s = open(p, encoding='latin1').read(); t = s
        for h, body in texts.items():
            t = re.sub(r'^\s*#\s*include\s+"%s"\s*\n' % re.escape(h), lambda m: body, t, flags=re.M)
        if t != s: open(p, 'w', encoding='latin1', newline='').write(t); n += 1
    for h in dissolve: os.remove(os.path.join(inc, h))
    left = [h for h in os.listdir(inc) for b in texts if f'"{b}"' in open(os.path.join(inc, h), encoding='latin1').read()]
    if left: sys.exit(f'headers that include a dissolved one: {left} (dissolve them too)')
    base = os.path.join(work, 'base'); shutil.copytree(src, base)
    toml = open(cfg.file).read()
    toml = re.sub(r'(?m)^src = .*$', f'src = "{src}"', toml)
    toml = re.sub(r'(?m)^build = .*$', f'build = "{os.path.join(work, "build")}"', toml)
    toml = re.sub(r'(?m)^root = .*$', f'root = "{cfg.root}"', toml)
    wcfg = os.path.join(work, 'exhume.toml'); open(wcfg, 'w').write(toml)
    print(f'{n} sources inlined {", ".join(dissolve)}; headergen on {os.path.relpath(src, cfg.root)}')
    r = subprocess.run([sys.executable, os.path.join(here, 'headergen.py'), '--config', wcfg, plan,
                        '--base', base, '--write', '--loop', loop], capture_output=True, text=True, cwd=cfg.root)
    out = r.stdout + r.stderr
    print('\n'.join(l for l in out.splitlines() if re.search(r'round|names to headers|wrote|Error|Traceback', l)))
    if 'the fast gate passes' not in out:
        print('headergen did not end with the fast gate passing; nothing written to the project'); return 1
    if check:
        def files(top):
            return {os.path.relpath(p, top) for p in glob.glob(os.path.join(top, '**', '*'), recursive=True)
                    if os.path.isfile(p) and p.upper().endswith(('.C', '.H'))}
        ex = [os.path.relpath(e, cfg.src) for e in cfg.exclude]
        mine = {r for r in files(cfg.src) if not any(r == x or r.startswith(x + os.sep) for x in ex)}
        theirs = {r for r in files(src) if not any(r == x or r.startswith(x + os.sep) for x in ex)}
        diff = sorted(r for r in mine | theirs if r not in mine or r not in theirs or
                      open(os.path.join(cfg.src, r), 'rb').read() != open(os.path.join(src, r), 'rb').read())
        if diff:
            print(f'the header pass changes {len(diff)} files: {", ".join(diff[:8])}' + (' ...' if len(diff) > 8 else '') +
                  f' (its result: {os.path.relpath(src, cfg.root)})'); return 1
        print(f'the header pass leaves the tree as it is ({len(dissolve)} headers)'); return 0
    if not write:
        print(f'not written (--write copies {os.path.relpath(src, cfg.root)} back)'); return 0
    for p in glob.glob(os.path.join(src, '**', '*'), recursive=True):
        if os.path.isfile(p) and os.path.commonpath([os.path.abspath(p), os.path.abspath(inc)]) != os.path.abspath(inc):
            shutil.copy2(p, os.path.join(cfg.src, os.path.relpath(p, src)))
    for p in glob.glob(os.path.join(inc, '*')):
        shutil.copy2(p, os.path.join(cfg.include, os.path.basename(p)))
    for h in dissolve:
        if not os.path.exists(os.path.join(inc, h)) and os.path.exists(os.path.join(cfg.include, h)):
            os.remove(os.path.join(cfg.include, h))
    print('written; now run the full gate (and record the order ties if only they changed)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

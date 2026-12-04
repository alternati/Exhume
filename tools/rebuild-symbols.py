"""Rebuild symbols.tsv from scratch from every source with a target line.

    python3 tools/rebuild-symbols.py [--config PATH]      (build them all first: build.py --all)

Use it after any rename: a name changed in one file and left in symbols.tsv makes the next
merge refuse a conflict, or worse, keeps two names for one address. Names marked 'library'
by hand keep that mark. The old file is kept as symbols.tsv.bak.

Sources are merged overlays first and then by target, and the ones that fail are tried again
after the rest until a round adds nothing: a file can need a name another file merges first
(a far address it refers to by its offset alone, data placed only by its publics), so a
fixed order in which every file passes may not exist once files move between directories.
Objects older than their source or a header it includes are refused: a rebuild from
them records the names of before the last edit.
The gate (tools/gate.py check) does the same into a scratch file and compares. If any
source still fails, symbols.tsv is left as it was."""
import subprocess, sys, os, shutil
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config
from gate import Gate


def main(argv):
    path, a = config.pop_config(argv); cfg = config.load(path)
    g = Gate(cfg)
    srcs = [s for _, s, _, _ in g.sources() if os.path.exists(cfg.obj(s))]
    keep = {n: (v, l) for n, (v, l) in cfg.load_symbols().items() if l == 'library'}
    # An object older than its source or one of the headers it includes was built
    # before the last edit (a rename made, nothing compiled yet), and rebuilding from it records the
    # old names: refuse, and say what to build
    # A source copied back unchanged is newer but not edited: the object is fresh when the
    # gate's state records it as built from the same source and headers (source_hash)
    from srcdeps import headers, source_hash
    import json, hashlib
    try: known = json.load(open(g.state_path)).get('sources', {})
    except Exception: known = {}
    stale = []
    for s in srcs:
        t = os.path.getmtime(cfg.obj(s))
        newer = [p for p in [s] + list(headers(s, cfg)) if os.path.getmtime(p) > t]
        if newer:
            k = known.get(os.path.splitext(os.path.basename(s))[0]) or {}
            if k.get('src') == source_hash(s, cfg) and k.get('obj') == hashlib.sha1(open(cfg.obj(s), 'rb').read()).hexdigest():
                continue
            stale.append((s, newer))
    if stale:
        for s, newer in stale:
            print(f'stale object for {os.path.relpath(s, cfg.root)}: older than '
                  + ', '.join(os.path.relpath(p, cfg.root) for p in newer[:3]) + (' ...' if len(newer) > 3 else ''))
        print('build them first (tools/build.py, or `gate.py check --fast`); symbols.tsv is unchanged')
        return 1
    if os.path.exists(cfg.symbols): shutil.copyfile(cfg.symbols, cfg.symbols + '.bak')
    tmp = cfg.symbols + '.new'
    failed = g.rebuild_symbols(tmp, srcs, keep)
    if failed:
        os.remove(tmp)
        print('verify --update fails for: ' + ' '.join(os.path.relpath(s, cfg.root) for s in failed))
        print('run verify.py on each to see why; symbols.tsv is unchanged')
        return 1
    os.replace(tmp, cfg.symbols)
    # cross-check: every merged file must still verify (without --update) against the new file;
    # otherwise the old symbols.tsv comes back (a name one file records in another form than the
    # file defining it, as BUMPY's sub_17111, shows up here and not at the next merge)
    merged = set(l.strip() for l in open(cfg.matched)) if os.path.exists(cfg.matched) else set()
    bad = []
    for _, src, _, target in g.sources():
        if target not in merged: continue
        r = subprocess.run([sys.executable, os.path.join(here, 'verify.py'), src] + argv,
                           capture_output=True, text=True)
        last = (r.stdout.strip().splitlines() or [''])[-1]
        if r.returncode != 0 or 'fixups and data verified' not in last:
            bad.append((src, [l for l in r.stdout.splitlines() if 'PROBLEM' in l][:3]))
    if bad:
        if os.path.exists(cfg.symbols + '.bak'): shutil.copyfile(cfg.symbols + '.bak', cfg.symbols)
        for src, probs in bad:
            print(f'verify fails against the rebuilt symbols.tsv: {os.path.relpath(src, cfg.root)}')
            for l in probs: print('    ' + l)
        print('symbols.tsv restored from symbols.tsv.bak')
        return 1
    print(f'symbols.tsv rebuilt from {len(srcs)} sources: {len(cfg.load_symbols())} names; '
          f'{len(merged)} merged files verify against it')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

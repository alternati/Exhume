"""Rename names across a matched tree, in one command, and prove the build did not move.

    python3 tools/rename.py [--config PATH] RENAMES.tsv [--dry-run] [--keep]

RENAMES.tsv: one `old<TAB>new[<TAB>evidence...]` per line ('#' lines and blank lines skipped).
The steps (what was done by hand for BUMPY after every rename):
  1. check the list: old names exist in [project] src as words, new names are valid
     identifiers of at most 31 characters, used nowhere in src (as `new` or `_new`), no name
     twice;
  2. replace each old name as a word (and `_old` by `_new`, assembly's underscore) in every
     .C/.H/.ASM/.INC of src and its include directory, and in the files [rename] also names
     (globs from the root: frozen control sources, the messages controls expect);
  3. with [rename] rows (a project's function-name table, `address<TAB>name<TAB>evidence`, as
     BUMPY's map/row_names.tsv): a renamed listing placeholder `<prefix><hex>` ([rename]
     placeholder, default `sub_`, its hex minus [rename] base, default 0x10000) gets a row,
     a renamed row its new name; then [rename] tables, a shell command (BUMPY's tools/tables.py)
     that regenerates the target tables from it;
  4. rename them in symbols.tsv too (verify compares with it); compile, match and verify the changed sources (gate.py check --fast);
  5. symbols.tsv from scratch (rebuild-symbols.py);
  6. with [rename] headers_plan (a headergen plan): headermove --write, dissolving every header
     of the include directory but [rename] headers_keep (renames free declaration-order ties,
     so the headers come out differently);
  7. the full gate; when it fails only on the order ties and the exact link is identical,
     record them (gate.py ties --write) and run the gate again.
When a step fails, src, symbols, the [rename] rows file and [gate] ties are put back as they were (step 1's copy in
<build>/rename/before) unless --keep; the target tables are regenerated too. --dry-run does
steps 1 and 2 on nothing and prints what each old name would touch.
"""
import os, re, sys, shutil, subprocess, glob
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config

EXTS = ('.C', '.H', '.ASM', '.INC')
IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*$')


def files(cfg):
    out = []
    for d in sorted({cfg.src, cfg.include}):           # Sources may sit in subdirectories of src
        out += [p for p in sorted(glob.glob(os.path.join(d, '**', '*'), recursive=True))
                if os.path.isfile(p) and p.upper().endswith(EXTS)]
    return sorted(set(os.path.normpath(p) for p in out))


def also_files(cfg, rc):
    """[rename] also: globs (from the root) of files outside src that name the tree's symbols and
    must follow a rename (frozen control sources and the messages a control expects)"""
    out = []
    for g in rc.get('also', []):
        out += [p for p in sorted(glob.glob(os.path.join(cfg.root, g), recursive=True)) if os.path.isfile(p)]
    return list(dict.fromkeys(out))


def read_list(path):
    pairs = []
    for n, line in enumerate(open(path, encoding='utf-8'), 1):
        if not line.strip() or line.startswith('#'): continue
        f = line.rstrip('\n').split('\t')
        if len(f) < 2: sys.exit(f'{path}:{n}: want old<TAB>new')
        pairs.append((f[0].strip(), f[1].strip(), ' '.join(x for x in f[2:] if x).strip(), n))
    return pairs


def check_list(pairs, texts):
    errs = []
    olds = [p[0] for p in pairs]; news = [p[1] for p in pairs]
    everything = '\n'.join(texts.values())
    words = set(re.findall(r'\b\w+\b', everything))
    for old, new, _, n in pairs:
        if not IDENT.match(old): errs.append(f'line {n}: {old!r} is not an identifier')
        if not IDENT.match(new) or new.startswith('_'): errs.append(f'line {n}: {new!r} is not an identifier without a leading underscore')
        if len(new) > 31: errs.append(f'line {n}: {new} is longer than 31 characters')
        if old not in words and '_' + old not in words: errs.append(f'line {n}: {old} is used nowhere in src')
        if (new in words or '_' + new in words) and new not in olds: errs.append(f'line {n}: {new} is already used in src')
    for xs, what in ((olds, 'old'), (news, 'new')):
        for x in sorted({x for x in xs if xs.count(x) > 1}): errs.append(f'{what} name {x} is listed twice')
    return errs


def apply(pairs, texts, escaped=()):
    """{path: new text} for the files that change, and {old: count of replacements}.
    escaped: the paths ([rename] also files: scripts) where a name may follow a regex word-boundary
    escape, as in sed's `s/\\bNAME\\b/.../`: there `bNAME` reads as one word and \\b(NAME)\\b misses it
    (BUMPY: controls/run18.sh's \\blinku1\\b). Only \\b, \\B and \\< count, not \\n or \\t:
    `\\next` must not rename `ext`."""
    m = {old: new for old, new, _, _ in pairs}
    alt = '|'.join(sorted(map(re.escape, m), key=len, reverse=True))
    rx = re.compile(r'\b(_?)(' + alt + r')\b')
    rxe = re.compile(r'(?<=\\[bB<])(_?)(' + alt + r')(?=\\[bB>]|\b)')
    counts = {o: 0 for o in m}
    def sub(mo):
        counts[mo.group(2)] += 1; return mo.group(1) + m[mo.group(2)]
    out = {}
    for p, t in texts.items():
        u = rx.sub(sub, t)
        if p in escaped: u = rxe.sub(sub, u)
        if u != t: out[p] = u
    return out, counts


def update_rows(path, pairs, prefix, base):
    lines = open(path, encoding='utf-8').read().splitlines(keepends=True) if os.path.exists(path) else []
    byname = {}
    for i, l in enumerate(lines):
        if l.startswith('#') or not l.strip(): continue
        f = l.rstrip('\n').split('\t')
        if len(f) >= 2: byname[f[1]] = i
    added = changed = 0
    for old, new, ev, _ in pairs:
        if old in byname:
            f = lines[byname[old]].rstrip('\n').split('\t'); f[1] = new
            lines[byname[old]] = '\t'.join(f) + '\n'; changed += 1
        elif old.startswith(prefix) and re.fullmatch(r'[0-9A-Fa-f]+', old[len(prefix):]):
            addr = int(old[len(prefix):], 16) - base
            lines.append(f'{addr:04X}\t{new}\t{ev or "tools/rename.py"}\n'); added += 1
    if lines and not lines[-1].endswith('\n'): lines[-1] += '\n'
    open(path, 'w', encoding='utf-8').write(''.join(lines))
    return added, changed


def run(cmd, cwd, show=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, shell=isinstance(cmd, str))
    out = r.stdout + r.stderr
    tail = [l for l in out.splitlines() if l.strip()][-1:] or ['']
    print(f'  {show or (cmd if isinstance(cmd, str) else " ".join(os.path.basename(x) if i < 2 else x for i, x in enumerate(cmd)))}: '
          f'{"ok" if r.returncode == 0 else "FAILED"}  {tail[0][:200]}')
    return r.returncode, out


def main(argv):
    path, a = config.pop_config(argv); cfg = config.load(path)
    dry = '--dry-run' in a; keep = '--keep' in a
    rest = [x for x in a if not x.startswith('--')]
    if len(rest) != 1: sys.exit(__doc__)
    rc = cfg.raw.get('rename', {})
    R = lambda k: os.path.join(cfg.root, rc[k]) if rc.get(k) else None
    rows, tables, plan = R('rows'), rc.get('tables'), R('headers_plan')
    keep_h = set(rc.get('headers_keep', []))
    prefix = rc.get('placeholder', 'sub_'); base = int(str(rc.get('base', 0x10000)), 0)
    py = sys.executable; cf = ['--config', cfg.file]
    gate = [py, os.path.join(here, 'gate.py')] + cf

    pairs = read_list(rest[0])
    paths = files(cfg)
    texts = {p: open(p, encoding='latin1', newline='').read() for p in paths}   # keep CRLF
    errs = check_list(pairs, texts)
    others = [p for p in also_files(cfg, rc) if p not in texts]
    for p in others: texts[p] = open(p, encoding='latin1', newline='').read()
    paths += others
    if errs: print('\n'.join(errs)); print(f'{len(errs)} problems; nothing renamed'); return 2
    new, counts = apply(pairs, texts, escaped=set(others))
    print(f'{len(pairs)} renames: {sum(counts.values())} replacements in {len(new)} files'
          + (f' ({len([p for p in new if p in others])} outside src: [rename] also)' if others else ''))
    if dry:
        for o, n, _, _ in pairs: print(f'  {o} -> {n}: {counts[o]}')
        return 0

    work = os.path.join(cfg.build, 'rename'); before = os.path.join(work, 'before')
    shutil.rmtree(work, ignore_errors=True); os.makedirs(before)
    saved = {}
    for p in paths: saved[p] = texts[p]
    rows_before = open(rows, encoding='utf-8').read() if rows and os.path.exists(rows) else None
    ties = os.path.join(cfg.root, cfg.raw.get('gate', {}).get('ties', '')) if cfg.raw.get('gate', {}).get('ties') else None
    ties_before = open(ties, 'rb').read() if ties and os.path.exists(ties) else None
    for p, t in saved.items():
        d = os.path.join(before, os.path.relpath(p, cfg.root)); os.makedirs(os.path.dirname(d), exist_ok=True)
        open(d, 'w', encoding='latin1', newline='').write(t)
    if rows_before is not None: open(os.path.join(before, 'rows.tsv'), 'w', encoding='utf-8').write(rows_before)
    hdr_before = set(os.listdir(cfg.include))

    def undo(why):
        print(f'FAILED: {why}')
        if keep: print(f'--keep: the tree is left as it is (the copy from before is in {os.path.relpath(before, cfg.root)})'); return 1
        for h in set(os.listdir(cfg.include)) - hdr_before:
            os.remove(os.path.join(cfg.include, h))
        for p, t in saved.items(): open(p, 'w', encoding='latin1', newline='').write(t)
        if ties_before is not None: open(ties, 'wb').write(ties_before)
        open(cfg.symbols, 'w', encoding='latin1', newline='').write(sym_before)
        if rows_before is not None:
            open(rows, 'w', encoding='utf-8').write(rows_before)
            if tables: run(tables, cfg.root)
        print('the tree is back as it was (src, symbols, rows, target tables, order ties); the build objects are stale until the next check')
        return 1

    for p, t in new.items(): open(p, 'w', encoding='latin1', newline='').write(t)
    # verify (in check --fast) compares each object's names with symbols.tsv: rename them there
    # too; step 5 rebuilds it from scratch and proves it
    sym_before = open(cfg.symbols, encoding='latin1', newline='').read()
    open(cfg.symbols, 'w', encoding='latin1', newline='').write(apply(pairs, {0: sym_before})[0].get(0, sym_before))
    if rows:
        added, changed = update_rows(rows, pairs, prefix, base)
        print(f'  {os.path.relpath(rows, cfg.root)}: {added} rows added, {changed} renamed')
        if tables:
            c, _ = run(tables, cfg.root)
            if c: return undo('the target tables')
    c, _ = run(gate + ['check', '--fast'], cfg.root, 'compile, match, verify (check --fast)')
    if c: return undo('the changed sources do not match (see gate.py check --fast)')
    c, _ = run([py, os.path.join(here, 'rebuild-symbols.py')] + cf, cfg.root, 'symbols.tsv from scratch')
    if c: return undo('rebuild-symbols')
    if plan:
        hs = sorted(h for h in os.listdir(cfg.include) if h.upper().endswith('.H') and h not in keep_h)
        c, out = run([py, os.path.join(here, 'headermove.py')] + cf + [plan, '--dissolve', ','.join(hs), '--write'],
                     cfg.root, f'headermove --write ({len(hs)} headers)')
        if c or 'written;' not in out: return undo('headermove')
    c, out = run(gate + ['check'], cfg.root, 'the full gate')
    if c:
        last = out.strip().splitlines()[-1]
        m = re.search(r'steps fail: (.*)$', last)
        only_ties = m and m.group(1).strip() == 'order ties' and re.search(r'^pass\s+exact link', out, re.M)
        if not only_ties: return undo(last)
        c, _ = run(gate + ['ties', '--write'], cfg.root, 'order ties recorded after an identical link')
        if c: return undo('gate.py ties --write')
        c, out = run(gate + ['check'], cfg.root, 'the full gate again')
        if c: return undo(out.strip().splitlines()[-1])
    print(f'renamed {len(pairs)} names; the gate passes')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

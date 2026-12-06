"""Every function's locals (BP offset or register) from Turbo C objects compiled with -v.

    python3 tclocals.py OBJ [BASE]           each scope's start (module offset + BASE, hex) and its locals
    python3 tclocals.py --build CONFIG [SRC.C...]   (cached by the source tree's digest) compile a copy of [project] src with -v added to each
                                             `/* opts: */` line into <build>/debug-v; print the objects

    from tclocals import obj_locals, debug_objects
    obj_locals('T0BF9.OBJ', 0x0BF9)     # {IP: [('tab2', 'bp', -54), ('k', 'reg', 'si'), ...]}

Turbo C's -v writes Borland debug COMENTs (record 88h): class E5 opens a scope, its last word the scope's
offset in the module's code (+ the unit's offset in the code segment = an IP for a near-code model);
the E6 records after it list the scope's locals, `[len][name][type][storage]...` with storage 2 = BP-relative
(an int16 follows), 4 = a register (one byte: 0 AX .. 6 SI, 7 DI), 6 = static (2 bytes, skipped). An entry
can run on into the next E6 record, so a scope's E6 bodies are joined before parsing. Inner blocks are
scopes of their own: a function's locals are the scopes from its start to the next function's.
Checked on BUMPY's copy_protect: tab2 BP-54, want BP-4, val BP-2 (found in play), k SI, fd DI.
-v changes no code byte the matched objects have (it only adds records); the copy keeps the tree untouched.
"""
import os, re, sys, glob, struct, shutil, subprocess

REGS = {0: 'ax', 1: 'cx', 2: 'dx', 3: 'bx', 4: 'sp', 5: 'bp', 6: 'si', 7: 'di'}


def obj_locals(obj, base=0):
    """{IP of a scope's start: [(name, 'bp', offset) | (name, 'reg', register)]}"""
    d = open(obj, 'rb').read(); i = 0; cur = None; buf = {}; out = {}
    while i + 3 <= len(d):
        t = d[i]; n = struct.unpack('<H', d[i + 1:i + 3])[0]; b = d[i + 3:i + 2 + n]; i += 3 + n
        if t != 0x88 or len(b) < 2: continue
        if b[1] == 0xE5 and len(b) >= 5:
            cur = base + struct.unpack('<H', b[-2:])[0]; buf.setdefault(cur, b'')
        elif b[1] == 0xE6 and cur is not None:
            buf[cur] += b[2:]
    for cur, b in buf.items():
        out[cur] = []; p = 0
        while p < len(b):
            L = b[p]
            if L == 0 or p + 3 + L > len(b): break
            name = b[p + 1:p + 1 + L].decode('latin1'); cls = b[p + 2 + L]; p += 3 + L
            if cls == 2: out[cur].append((name, 'bp', struct.unpack('<h', b[p:p + 2])[0])); p += 2
            elif cls == 4: out[cur].append((name, 'reg', REGS.get(b[p], b[p]))); p += 1
            elif cls == 6: p += 2
            else: break
    return out


def tree_digest(d):
    """SHA-1 of every file under D (names and bytes): the -v objects' cache key"""
    import hashlib
    h = hashlib.sha1()
    for root, _, fs in sorted(os.walk(d)):
        for f in sorted(fs):
            p = os.path.join(root, f); h.update(os.path.relpath(p, d).encode() + b'\0' + open(p, 'rb').read())
    return h.hexdigest()


def debug_objects(config, sources=None, exhume=None, force=False):
    """compile a copy of CONFIG's [project] src with -v into <build>/debug-v; {stem: OBJ}. Cached:
    <build>/debug-v/stamp holds the source tree's digest and the stems built; when both match and every
    object exists nothing is compiled (FORCE compiles anyway)"""
    exhume = exhume or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    sys.path.insert(0, os.path.join(exhume, 'tools')); import config as C
    cfg = C.load(config)
    work = os.path.join(cfg.build, 'debug-v'); src = os.path.join(work, 'src')
    # Sources may sit in subdirectories of src (tools/sources.py); a stem is still unique
    paths = sources or glob.glob(os.path.join(cfg.src, '**', '*.C'), recursive=True)
    rel = {os.path.basename(p)[:-2]: os.path.relpath(p, cfg.src) for p in paths}
    stems = sorted(rel)
    objs = {st: os.path.join(work, 'build', st, st + '.OBJ') for st in stems}
    stamp = os.path.join(work, 'stamp'); key = tree_digest(cfg.src) + ' ' + ','.join(stems)
    if not force and os.path.exists(stamp) and open(stamp).read() == key and all(map(os.path.exists, objs.values())):
        return objs
    shutil.rmtree(src, ignore_errors=True); shutil.copytree(cfg.src, src)
    for st in stems:
        p = os.path.join(src, rel[st]); t = open(p, encoding='latin1', newline='').read()
        if '/* opts: ' not in t: continue
        open(p, 'w', encoding='latin1', newline='').write(t.replace('/* opts: ', '/* opts: -v ', 1))
    raw = open(cfg.file).read()
    raw = re.sub(r'(?m)^src = .*$', f'src = "{src}"', raw)
    raw = re.sub(r'(?m)^build = .*$', f'build = "{os.path.join(work, "build")}"', raw)
    raw = re.sub(r'(?m)^root = .*$', f'root = "{cfg.root}"', raw)
    open(os.path.join(work, 'exhume.toml'), 'w').write(raw)
    py = os.path.join(exhume, '.venv', 'bin', 'python')
    subprocess.run([py if os.path.exists(py) else sys.executable, os.path.join(exhume, 'tools', 'build.py'),
                    '--config', os.path.join(work, 'exhume.toml')] + [os.path.join(src, rel[st]) for st in stems],
                   capture_output=True, text=True)
    if all(map(os.path.exists, objs.values())): open(stamp, 'w').write(key)
    return objs


def main(argv):
    if argv[:1] == ['--build']:
        for st, o in debug_objects(argv[1], argv[2:] or None).items():
            print(st, o if os.path.exists(o) else '(not built)')
        return 0
    if not argv: sys.exit(__doc__)
    for ip, ls in sorted(obj_locals(argv[0], int(argv[1], 16) if len(argv) > 1 else 0).items()):
        print('%04X  ' % ip + ' '.join(f'{n}:BP{v:+d}' if k == 'bp' else f'{n}:{v}' for n, k, v in ls))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

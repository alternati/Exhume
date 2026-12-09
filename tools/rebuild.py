"""Rebuild a DOS program's exact link from its inputs alone: the original EXE, the IDA listing,
exhume.toml and the matched C sources. Everything else the link needs is generated here, by
tools, with no hand-edited file: the library's place, each C source's code, data and BSS
place, the target tables, the names, the assembly modules for every byte no C source or
library module covers (written as instructions, from the listing and the EXE), the data
modules for the rest of DGROUP, the link order, the header, and the comparison.

    python3 tools/rebuild.py [--config PATH] [STEP ...]

Steps, in order (all when none is named):
    place     compile the C sources, find each one's code in the EXE with fixups masked, write
              its target table, and place its data and BSS and resolve its externs with
              verify.py --update into a fresh symbols.tsv; place the C library (mapsmall.py)
              and name its publics
    units     everything the C sources and the library leave: code ranges (asm units) and
              DGROUP ranges (data units), each with its target table
    gen       an assembly source for each asm unit (asmgen.py --fix: instructions, assembled
              in DOS and compared with the EXE until they match) and each data unit
    link      the module order from the addresses, TLINK, the header in the original's style,
              exediff
    report    per unit: bytes, the share written as data directives and why

Every output goes to [rebuild] out (default <build>/rebuild), which is deleted first by
`place`: a run starts from nothing but the inputs. The tools it calls see a derived config
(<out>/exhume.toml) whose generated paths (targets, symbols, map, matched, build, src) point
there, so none of them writes into the project.

[rebuild] in exhume.toml:
    c_sources = ["src/*.C"]     the matched C sources (inputs), globs relative to the root
    out = "build/rebuild"        where everything goes
Everything else comes from [binary], [toolchain] and the toolchain profile.
"""
import os, re, sys, glob, json, shutil, struct, subprocess, hashlib
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config, omf

PY = sys.executable


# ---------------------------------------------------------------- the derived config
def toml_value(v):
    if isinstance(v, bool): return 'true' if v else 'false'
    if isinstance(v, int): return str(v)
    if isinstance(v, float): return repr(v)
    if isinstance(v, str): return json.dumps(v)
    if isinstance(v, list): return '[' + ', '.join(toml_value(x) for x in v) + ']'
    if isinstance(v, dict): return '{' + ', '.join(f'{json.dumps(k)} = {toml_value(x)}' for k, x in v.items()) + '}'
    raise TypeError(type(v))


def toml_dump(d, prefix=''):
    out = []; tables = []
    for k, v in d.items():
        if isinstance(v, dict) and v and all(isinstance(x, dict) for x in v.values()) and prefix == '':
            tables.append((k, v))
        elif isinstance(v, dict) and prefix == '':
            tables.append((k, v))
        else:
            out.append(f'{k} = {toml_value(v)}')
    for k, v in tables:
        out.append(''); out.append(f'[{prefix}{k}]')
        sub = []; subt = []
        for k2, v2 in v.items():
            (subt if isinstance(v2, dict) and v2 and all(isinstance(x, dict) for x in v2.values()) else sub).append((k2, v2))
        for k2, v2 in sub: out.append(f'{k2} = {toml_value(v2)}')
        for k2, v2 in subt:
            for k3, v3 in v2.items():
                out.append(''); out.append(f'[{prefix}{k}.{k2}.{k3}]' if isinstance(v3, dict) else f'{k2}.{k3} = {toml_value(v3)}')
                if isinstance(v3, dict):
                    for k4, v4 in v3.items(): out.append(f'{k4} = {toml_value(v4)}')
    return '\n'.join(out) + '\n'


class Rebuild:
    def __init__(s, path):
        s.cfg = config.load(path)
        r = s.cfg.raw.get('rebuild', {})
        s.root = s.cfg.root
        s.out = os.path.normpath(os.path.join(s.root, r.get('out', os.path.join(s.cfg.build, 'rebuild'))))
        s.c_globs = r.get('c_sources', ['src/*.C'])
        s.dcfg_path = os.path.join(s.out, 'exhume.toml')

    def c_sources(s):
        out = []
        for g in s.c_globs:
            out += sorted(glob.glob(os.path.join(s.root, g)))
        return out

    def write_config(s):
        """The project's config with every generated path pointing into <out>."""
        raw = json.loads(json.dumps(s.cfg.raw))
        p = raw.setdefault('project', {})
        p['root'] = s.root
        for k, d in (('src', 'src'), ('targets', 'targets'), ('symbols', 'symbols.tsv'), ('matched', 'matched.txt'),
                     ('map', 'map'), ('build', 'obj')):
            p[k] = os.path.join(s.out, d)
        p.pop('exclude', None)
        for k in ('exe', 'listing'):
            if k in raw.get('binary', {}): raw['binary'][k] = os.path.join(s.root, raw['binary'][k])
        t = raw.get('toolchain', {})
        if t.get('home'): t['home'] = os.path.join(s.root, t['home'])
        if t.get('stage'): t['stage'] = [os.path.join(s.root, x) for x in t['stage']]
        raw.pop('rebuild', None)
        for d in ('src', 'targets', 'map', 'obj'): os.makedirs(os.path.join(s.out, d), exist_ok=True)
        open(s.dcfg_path, 'w').write('# generated by tools/rebuild.py from ' + s.cfg.file + '\n' + toml_dump(raw))
        open(os.path.join(s.out, 'symbols.tsv'), 'w').write(
            '# name\taddress\tname source\n# generated by tools/rebuild.py: verify.py --update of each C source, then the library\n')
        open(os.path.join(s.out, 'matched.txt'), 'w').write('')

    def tool(s, name, *args, check=True, quiet=False):
        cmd = [PY, os.path.join(here, name), '--config', s.dcfg_path] + list(args)
        r = subprocess.run(cmd, cwd=s.root, capture_output=True, text=True, errors='replace')
        if check and r.returncode:
            sys.stdout.write(r.stdout[-4000:]); sys.stderr.write(r.stderr[-4000:])
            sys.exit(f'rebuild: {name} {" ".join(args)} failed ({r.returncode})')
        return r

    # ------------------------------------------------------------ the EXE
    def exe_facts(s):
        e = s.cfg.exe; w = lambda i: struct.unpack_from('<H', e, i)[0]
        s.hdr = w(8) * 16
        cblp, cp = w(2), w(4)
        s.end = (cp - 1) * 512 + cblp if cblp else cp * 512
        s.image = e[s.hdr:s.end]
        s.rel = {}                                    # image offset of a relocated word -> its value
        for i in range(w(6)):
            o, sg = struct.unpack_from('<HH', e, w(0x18) + 4 * i)
            a = sg * 16 + o; s.rel[a] = struct.unpack_from('<H', s.image, a)[0]
        s.dgroup = s.cfg.dgroup_para
        # code segments: the paragraphs below DGROUP that relocations name, and the entry's
        s.paras = sorted({v for v in s.rel.values() if v < s.dgroup} | {w(0x16)})

    def seg_end(s, para):
        nxt = [p for p in s.paras if p > para] + [s.dgroup]
        return min(nxt) * 16

    # ------------------------------------------------------------ step: place
    def step_place(s):
        if os.path.exists(s.out): shutil.rmtree(s.out)
        os.makedirs(s.out)
        s.write_config()
        s.exe_facts()
        srcs = s.c_sources()
        if not srcs: sys.exit('rebuild: no C sources ([rebuild] c_sources)')
        # the sources are inputs: copy them, so that the derived config's src holds only what
        # this run built from
        for p in srcs: shutil.copy(p, os.path.join(s.out, 'src', os.path.basename(p)))
        csrc = [os.path.join(s.out, 'src', os.path.basename(p)) for p in srcs]
        print(f'place: {len(csrc)} C sources')
        s.tool('build.py', *csrc, '--batch', '12')
        # the C library's code (mapsmall.py: the start-up module and the library's code blocks)
        s.tool('mapsmall.py')
        s.name_library()
        import listing
        s.lst = listing.walk(config.load(s.dcfg_path))
        funcs = {int(l.split('\t')[0], 16) for l in open(os.path.join(s.out, 'map', 'functions.tsv'))
                 if l.strip() and not l.startswith('#')}
        places = {}
        text_end = s.seg_end(0)
        for src in csrc:
            stem = s.cfg.stem(src)
            obj = open(os.path.join(s.out, 'obj', stem, stem + '.OBJ'), 'rb').read()
            name, segs, data, mask, _ = omf.module_masked(obj)
            code = [i for i, sg in enumerate(segs, 1) if s.cfg.is_code_class(sg[1]) and sg[2]]
            tgt = s.target_of(src)
            if not code:
                s.write_table(tgt, 0, 0, 0, [], f'data-only C source {os.path.basename(src)}')
                places[stem] = None; print(f'  {stem:10} data only'); continue
            if len(code) > 1: sys.exit(f'rebuild: {stem}: more than one code segment')
            ci = code[0]; b = bytes(data[ci]); m = bytes(mask[ci])
            hits = masked_find(s.image[:text_end], b, m)
            if len(hits) != 1:
                sys.exit(f'rebuild: {stem}: its code is found {len(hits)} times in the first code segment '
                         f'({", ".join(f"{h:04X}" for h in hits[:5])})')
            at = hits[0]
            # function rows: the object's publics, mapsmall's functions and the listing's procs
            # inside the code (verify decodes each row from its start, so a static function or
            # one after a jump table needs its own row)
            starts = {o: n.lstrip('_') for n, (sg, o) in omf.publics(obj).items() if sg == ci}
            for a in sorted(funcs | set(s.lst.procs)):
                if at <= a < at + len(b): starts.setdefault(a - at, f'sub_{a:X}')
            starts.setdefault(0, f'{stem}_0')
            rows = sorted(starts.items())
            s.write_table(tgt, s.hdr + at, len(b), at, rows, f'C source {os.path.basename(src)}: code found at 0000:{at:04X}')
            places[stem] = (0, at, at + len(b))
            print(f'  {stem:10} 0000:{at:04X}-{at + len(b) - 1:04X} {len(b):6d} bytes')
        # data, BSS and names: verify.py --update, in rounds until a round adds nothing (a
        # source may need a name another one gives first)
        todo = list(csrc); rounds = 0
        while todo:
            rounds += 1; left = []
            for src in todo:
                r = s.tool('verify.py', src, '--update', check=False)
                if r.returncode: left.append((src, r.stdout))
            if len(left) == len(todo):
                for src, out in left: print(out[-3000:])
                sys.exit(f'rebuild: verify fails for {", ".join(os.path.basename(x) for x, _ in left)}')
            todo = [x for x, _ in left]
        print(f'  verify --update: every C source, {rounds} round(s)')
        json.dump({k: v for k, v in places.items()}, open(os.path.join(s.out, 'map', 'c_places.json'), 'w'), indent=1)

    def lib_file(s, name):
        home = s.cfg.home
        for d in (os.path.join(home, 'LIB'), home):
            if os.path.isdir(d):
                for f in os.listdir(d):
                    if f.upper() == name.upper(): return os.path.join(d, f)
        sys.exit(f'rebuild: {name} is not in the toolchain ({home})')

    def library_modules(s):
        """[(offset in the first code segment, size, file, module name, object bytes)] of every
        library code block mapsmall placed."""
        out = []; libs = {}
        for l in open(os.path.join(s.out, 'map', 'library.tsv')):
            if l.startswith('#') or not l.strip(): continue
            f = l.rstrip('\n').split('\t')
            if len(f) < 3 or not re.match(r'^[0-9A-F]+$', f[0]): continue
            off, size, what = int(f[0], 16), int(f[1]), f[2]
            if ':' in what:
                lib, mod = what.split(':', 1)
                if lib not in libs:
                    d = open(s.lib_file(lib), 'rb').read()
                    libs[lib] = {}
                    page = struct.unpack_from('<H', d, 1)[0] + 3; p = page
                    while p < len(d) and d[p] == 0x80:
                        r = omf.module_masked(d, p); end = r[4]
                        libs[lib][r[0].upper()] = d[p:end]
                        p = ((end + page - 1) // page) * page
                objb = next((v for k, v in libs[lib].items() if k.split('.')[0] == mod.upper()), None)
                if objb is None: sys.exit(f'rebuild: {what}: no such module')
            else:
                objb = open(s.lib_file(what), 'rb').read()
            out.append((off, size, what, objb))
        return out

    def name_library(s):
        """Every code public of the placed library modules, into symbols.tsv as library names
        (a C source that takes a library function's address needs it there to be checked)."""
        at = {}
        for off, size, what, objb in s.library_modules():
            _, segs, data, mask, _ = omf.module_masked(objb)
            ci = next((i for i, sg in enumerate(segs, 1) if s.cfg.is_code_class(sg[1])), None)
            for n, (sg, o) in sorted(omf.publics(objb).items()):
                if sg == ci: at.setdefault(off + o, []).append(n)
        # an address with several publics (aliases: STACK's N_, F_ and OVERFLOW@) is left to the
        # sources that use one of them: symbols.tsv keeps one name per address
        rows = [f'{v[0]}\t0000:{a:04X}\tlibrary\n' for a, v in sorted(at.items()) if len(v) == 1]
        open(os.path.join(s.out, 'symbols.tsv'), 'a').write(''.join(rows))
        print(f'  library: {len(rows)} code publics named')

    def target_of(s, src):
        t = s.cfg.directives(src)[0]
        if not t: sys.exit(f'rebuild: {src}: no /* target: */ line')
        return t

    def write_table(s, tgt, base, size, org, rows, note):
        with open(os.path.join(s.out, 'targets', tgt + '.tsv'), 'w') as f:
            f.write(f'# segment {tgt} base 0x{base:X} size 0x{size:X} org 0x{org:X}\n')
            f.write(f'# generated by tools/rebuild.py: {note}\n')
            for k, (o, n) in enumerate(rows):
                nxt = rows[k + 1][0] if k + 1 < len(rows) else size
                rel = o
                f.write(f'{n}\t{n}\t0x{rel:X}\t0x{nxt - o:X}\n')


def masked_find(hay, needle, mask):
    """Every offset where needle occurs in hay, bytes under mask ignored."""
    if not needle: return []
    # anchor on the longest unmasked run
    best = (0, 0); k = 0
    while k < len(needle):
        if mask[k]: k += 1; continue
        j = k
        while j < len(needle) and not mask[j]: j += 1
        if j - k > best[1] - best[0]: best = (k, j)
        k = j
    lo, hi = best
    if hi - lo == 0: return []
    anchor = needle[lo:hi]; out = []; p = hay.find(anchor)
    while p >= 0:
        st = p - lo
        if 0 <= st and st + len(needle) <= len(hay) and all(mask[i] or hay[st + i] == needle[i] for i in range(len(needle))):
            out.append(st)
        p = hay.find(anchor, p + 1)
    return out


def main(argv):
    path, a = config.pop_config(argv)
    rb = Rebuild(path)
    steps = [x for x in a if not x.startswith('-')] or ['place', 'units', 'gen', 'link', 'report']
    for st in steps:
        getattr(rb, 'step_' + st)()


if __name__ == '__main__':
    main(sys.argv[1:])

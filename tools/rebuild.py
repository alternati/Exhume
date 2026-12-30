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
    link_opts = "/c /m /s"      TLINK's switches (the original link's: /i when the image holds
                                 the uninitialised segments)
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
        s.end = min((cp - 1) * 512 + cblp if cblp else cp * 512, len(e))          # (DOS loads what there is, whatever the header says)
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
                if at <= a < at + len(b): starts.setdefault(a - at, f'sub_{s.lst.base + a:X}')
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

    # ------------------------------------------------------------ the linker
    def tlink(s, objs, outdir, name, libs, opts, overlaid=()):
        """TLINK in DOS: objs (paths, in order) and libs into outdir/NAME.EXE and NAME.MAP."""
        os.makedirs(outdir, exist_ok=True)
        stems = [os.path.splitext(os.path.basename(o))[0] for o in objs]
        # an overlaid object stands between /o and /o-
        on = [x in overlaid for x in stems]; stems = [('/o ' if on[k] and not (k and on[k - 1]) else '/o- ' if k and on[k - 1] and not on[k] else '') + x + (' /o-' if on[k] and k == len(on) - 1 else '') for k, x in enumerate(stems)]
        lines = [' '.join(stems[i:i + 8]) + (' +' if i + 8 < len(stems) else '') for i in range(0, len(stems), 8)]
        rsp = f'{opts} ' + '\r\n'.join(lines) + f'\r\n{name}.EXE\r\n{name}.MAP\r\n' + ' '.join(libs) + '\r\n'
        open(os.path.join(outdir, 'LINK.RSP'), 'w', newline='').write(rsp)
        cmd = ['node', os.path.join(here, 'dosrun.mjs'), outdir, '-t', '300']
        for st in s.cfg.stage: cmd += ['--stage', st]
        for o in objs: cmd += ['-f', o]
        cmd += ['-f', os.path.join(outdir, 'LINK.RSP'), '-c', 'TLINK @LINK.RSP', '-o', name + '.EXE', '-o', name + '.MAP']
        r = subprocess.run(cmd, capture_output=True, text=True)
        log = open(os.path.join(outdir, 'RUN.LOG'), encoding='latin1').read() if os.path.exists(os.path.join(outdir, 'RUN.LOG')) else ''
        errs = [l for l in log.splitlines() if re.search(r'Error|Fatal|Undefined|Warning', l) and 'messages' not in l]
        return r.returncode, errs

    def link_opts(s):
        return s.cfg.raw.get('rebuild', {}).get('link_opts', '/c /m /s')

    def libraries(s):
        """The C library the start-up module and the library code blocks came from."""
        libs = []
        for off, size, what, objb in s.library_modules():
            if ':' in what:
                lib = what.split(':', 1)[0]
                if lib not in libs: libs.append(lib)
        return libs

    def startup(s):
        return next(what for off, size, what, objb in s.library_modules() if ':' not in what)

    # ------------------------------------------------------------ step: units
    def step_units(s):
        import listing
        s.exe_facts()
        dcfg = config.load(s.dcfg_path)
        s.lst = listing.walk(dcfg)
        places = json.load(open(os.path.join(s.out, 'map', 'c_places.json')))
        syms = dcfg.load_symbols()
        csrc = sorted(glob.glob(os.path.join(s.out, 'src', '*.C')) + glob.glob(os.path.join(s.out, 'src', '*.c')))
        cobj = {s.cfg.stem(p): open(os.path.join(s.out, 'obj', s.cfg.stem(p), s.cfg.stem(p) + '.OBJ'), 'rb').read() for p in csrc}
        lib = s.library_modules()
        dg = s.dgroup * 16
        # ---- the probe link: the start-up module, the C objects and a stub defining every name
        # they import that neither they nor the library define, with the library. Its map gives
        # the library's DGROUP span (its _DATA and what follows up to the first C _BSS piece)
        cpubs = set()
        for b in cobj.values(): cpubs |= set(omf.publics(b))
        libpubs = set()
        for lb in s.libraries():
            d = open(s.lib_file(lb), 'rb').read()
            for r in omf.lib_modules(d):
                pass
            page = struct.unpack_from('<H', d, 1)[0] + 3; pp = page
            while pp < len(d) and d[pp] == 0x80:
                r = omf.module_masked(d, pp); end = r[4]
                libpubs |= set(omf.publics(d[pp:end]))
                pp = ((end + page - 1) // page) * page
        libpubs |= set(omf.publics(open(s.lib_file(s.startup()), 'rb').read()))
        need = {n: v[0] for n, v in syms.items() if n not in cpubs and n not in libpubs}
        st = ['; generated by tools/rebuild.py: the probe link\'s stub', '_TEXT segment byte public \'CODE\'']
        far = []; near = []; dat = []
        for n, a in sorted(need.items()):
            if a.startswith('DS:'): dat.append(n)
            elif a.startswith('0000:'): near.append(n)
            else: far.append(n)
        st += [f'public {n}\n{n} label near' for n in near] + ['_TEXT ends']
        st += ['_DATA segment word public \'DATA\''] + [f'public {n}\n{n} label byte' for n in dat] + ['_DATA ends', 'DGROUP group _DATA']
        st += ['PROBEF segment para public \'CODE\''] + [f'public {n}\n{n} label far' for n in far] + ['db 0', 'PROBEF ends', 'end', '']
        pd = os.path.join(s.out, 'probe'); os.makedirs(pd, exist_ok=True)
        open(os.path.join(pd, 'PROBE.ASM'), 'w', newline='').write('\r\n'.join(st))
        s.tool('build.py', os.path.join(pd, 'PROBE.ASM'))
        objs = [s.lib_file(s.startup())] + [os.path.join(s.out, 'obj', st_, st_ + '.OBJ') for st_ in sorted(cobj, key=lambda k: s.c_order_key(k, places))] \
            + [os.path.join(s.out, 'obj', 'PROBE', 'PROBE.OBJ')]
        rc, errs = s.tlink(objs, pd, 'PROBE', s.libraries(), s.link_opts())
        if rc or errs: print('\n'.join(errs[:20])); sys.exit('rebuild: the probe link failed')
        pm = read_map(os.path.join(pd, 'PROBE.MAP'))
        ours = {k.upper() for k in cobj} | {'PROBE'}
        modname = lambda m: os.path.splitext(m)[0].upper()
        startup_mod = None
        first_lib = next(((p, o) for p, o, l, c, sg, m in pm if c == 'DATA' and sg == '_DATA' and modname(m) not in ours
                          and (startup_mod := startup_mod or m) and o > 0 and l), None)
        bss = [(o, modname(m)) for p, o, l, c, sg, m in pm if sg == '_BSS' and modname(m) in ours and l]
        if not first_lib or not bss: sys.exit('rebuild: the probe map has no library _DATA or no C _BSS')
        span = bss[0][0] - first_lib[1]
        real_bss = next(int(l.split('\t')[2], 16) for l in open(os.path.join(s.out, 'dgroup.tsv'))
                        if not l.startswith('#') and l.split('\t')[0].upper() == bss[0][1] and l.split('\t')[1] == '_BSS')
        s.lib_data = real_bss - span
        print(f'units: the library\'s DGROUP data DS:{s.lib_data:04X}-{real_bss - 1:04X} ({span:#x} bytes, measured by the probe link)')
        # ---- what is covered, segment by segment: (start, end, alignment, owner)
        cover = {}          # segment key -> [(start, end, align, owner)]
        csegs = {k: segdefs(b) for k, b in cobj.items()}
        for k, pl in places.items():
            if pl:
                al = next(a for n, c, l, a in csegs[k] if s.cfg.is_code_class(c) and l)
                cover.setdefault('_TEXT', []).append((pl[1], pl[2], al, k))
        for off, size, what, objb in lib:
            al = next((a for n, c, l, a in segdefs(objb) if s.cfg.is_code_class(c) and l), 'byte')
            cover.setdefault('_TEXT', []).append((off, off + size, al, what))
        for l in open(os.path.join(s.out, 'dgroup.tsv')):
            if l.startswith('#') or not l.strip(): continue
            f = l.rstrip('\n').split('\t')
            al = next((a for n, c, ln, a in csegs[f[0].upper()] if n == f[1]), 'word')
            cover.setdefault(f[1], []).append((int(f[2], 16), int(f[2], 16) + int(f[3], 16), al, f[0]))
        st_size = next(l for n, c, l, a in segdefs(open(s.lib_file(s.startup()), 'rb').read()) if n == '_DATA')
        cover.setdefault('_DATA', []).append((0, st_size, 'para', s.startup()))
        cover['_DATA'].append((s.lib_data, real_bss, 'word', 'library'))
        # ---- the units: each uncovered stretch, split at the listing's zero alignment gaps
        code_segs = [(n, st_, en) for n, c, st_, en in s.lst.segments if c.upper().endswith('CODE')]
        units = []
        def stretches(lo, hi, covered):
            cv = sorted(covered); out = []; p = lo
            for a, b, al, ow in cv:
                if a > p: out.append((p, a))
                p = max(p, b)
            if p < hi: out.append((p, hi))
            return out
        def split(lo, hi, base, prev_end, first_align):
            """Cut [lo, hi) (image offsets) at zero-filled align gaps: [(start, end, align)]."""
            pieces = []; cur = lo; al = first_align; pe = prev_end
            for a, n in sorted(s.lst.aligns.items()):
                if not (lo <= a < hi) or a + n > hi: continue
                if any(s.image[a:a + n]):     # not zeros: the assembler's even/align, inside a module
                    continue
                nal = align_for(a, a + n, True)
                if nal is None: continue      # no alignment the linker has explains it: data
                if a > cur: pieces.append((cur, a, al))
                al = nal; cur = a + n
            if cur < hi: pieces.append((cur, hi, al))
            return pieces
        # _TEXT
        tlo, thi = 0, s.seg_end(0)
        for a, b in stretches(tlo, thi, cover.get('_TEXT', [])):
            prev = max((e for st_, e, al, ow in cover['_TEXT'] if e <= a), default=0)
            # a stretch of zeros only that alignment of the next piece explains needs no module;
            # one the next piece's own alignment does not explain is an empty module's alignment
            nxt = min((st_ for st_, e, al, ow in cover['_TEXT'] if st_ >= b), default=None)
            nal = next((al for st_, e, al, ow in cover['_TEXT'] if st_ == nxt), 'byte')
            if not any(s.image[a:b]) and nxt == b and align_for(a, b, True):
                if ALIGN_BYTES[nal] < ALIGN_BYTES[align_for(a, b, True)]:
                    units.append(dict(kind='pad', seg='_TEXT', para=0, start=b, end=b, align=align_for(a, b, True)))
                continue
            for pa, pb, al in split(a, b, 0, a, None):
                units.append(dict(kind='asm', seg='_TEXT', para=0, start=pa, end=pb, align=al or 'byte'))
        # the far code segments
        for n, lo, hi in code_segs:
            if lo == 0: continue
            para = lo // 16
            # trailing zero alignment before the next paragraph: the next segment's alignment
            end = hi
            ta = [(a, k) for a, k in s.lst.aligns.items() if a + k == hi and not any(s.image[a:a + k])]
            if ta: end = ta[0][0]
            for pa, pb, al in split(lo, end, lo, lo, 'para'):
                units.append(dict(kind='asm', seg=f'S{para:04X}_TEXT', para=para, start=pa, end=pb, align=al or 'para'))
        # DGROUP _DATA
        for a, b in stretches(0, s.lib_data, cover.get('_DATA', [])):
            prev = max((e for st_, e, al, ow in cover['_DATA'] if e <= a), default=0)
            nxt = min((st_ for st_, e, al, ow in cover['_DATA'] if st_ >= b), default=None)
            nal = next((al for st_, e, al, ow in cover['_DATA'] if st_ == nxt), 'byte')
            if not any(s.image[dg + a:dg + b]) and nxt == b and align_for(a, b, True) and ALIGN_BYTES[nal] >= ALIGN_BYTES[align_for(a, b, True)]:
                continue
            for pa, pb, al in split(dg + a, dg + b, dg, dg + a, None):
                units.append(dict(kind='data', seg='_DATA', para=s.dgroup, start=pa - dg, end=pb - dg, align=al or 'byte'))
        # name them, and write their tables
        for u in units:
            if u['kind'] == 'pad':
                u['name'] = f'P{u["start"]:04X}'
            elif u['kind'] == 'asm':
                u['name'] = (f'A{u["start"]:04X}' if u['para'] == 0 else f'S{u["para"]:04X}' + (f'_{u["start"] - u["para"] * 16:04X}' if u['start'] != u['para'] * 16 else ''))
            else:
                u['name'] = f'D{u["start"]:04X}'
        s.write_unit_tables(units)
        json.dump(units, open(os.path.join(s.out, 'map', 'units.json'), 'w'), indent=1)
        print(f'units: {sum(u["kind"] == "asm" for u in units)} assembly, {sum(u["kind"] == "data" for u in units)} data')
        for u in units:
            print(f'  {u["name"]:12} {u["kind"]:4} {u["seg"]:12} {u["start"]:05X}-{u["end"] - 1:05X} {u["end"] - u["start"]:6d} bytes, align {u["align"]}')

    # ------------------------------------------------------------ step: gen
    def step_gen(s):
        import listing
        s.exe_facts()
        dcfg = config.load(s.dcfg_path)
        s.lst = listing.walk(dcfg)
        units = json.load(open(os.path.join(s.out, 'map', 'units.json')))
        syms = dcfg.load_symbols()
        names = {}; dsn = {}
        for n, (a, lab) in syms.items():
            if a.startswith('DS:'): dsn[int(a[3:], 16)] = n
            elif re.match(r'^[0-9A-F]{4}:[0-9A-F]{4}$', a): names[(int(a[:4], 16), int(a[5:], 16))] = n
        asm = [u for u in units if u['kind'] == 'asm']
        rows = {}
        for u in asm:
            base, size, rw, org = dcfg.load_targets(u['name'])
            rows[u['name']] = {org + r[2] for r in rw}
            for r in rw: names.setdefault((u['para'], org + r[2]), '_' + r[0])
        pd = os.path.join(s.out, 'map', 'plan'); os.makedirs(pd, exist_ok=True)
        def plan(u, full):
            P = dict(segment=u['seg'], align=u['align'], **{'class': 'CODE'})
            if full:
                lo, hi = u['start'] - u['para'] * 16, u['end'] - u['para'] * 16
                P['names'] = {f'{p:04X}:{o:04X}': n for (p, o), n in sorted(names.items())}
                P['segsyms'] = {f'{p:04X}': n for p, n in sorted(segsyms.items())}
                P['exports'] = {f'{o:04X}': n for (p, o), n in sorted(names.items())
                                if p == u['para'] and lo <= o < hi and o not in rows[u['name']]}
            f = os.path.join(pd, u['name'] + '.json'); json.dump(P, open(f, 'w'), indent=1); return f
        # 1. what each unit refers to outside itself
        refs = {'near': set(), 'far': set(), 'seg': set()}
        segsyms = {}
        for u in asm:
            r = s.tool('asmgen.py', u['name'], '--plan', plan(u, False), '--refs')
            d = json.loads(r.stdout.strip().splitlines()[-1])
            for k in refs: refs[k] |= set(d[k])
        # 2. a name for every address referred to: symbols.tsv's, else the table's, else the listing's label
        for t in sorted(refs['near'] | refs['far']):
            p, o = int(t[:4], 16), int(t[5:], 16)
            if (p, o) in names: continue
            lin = p * 16 + o
            lab = s.lst.labels.get(lin)
            names[(p, o)] = '_' + (lab if lab and listing.ADDR_NAME.match(lab) else f'L_{s.lst.base + lin:X}')
        # every relocated word in a data unit takes a segment's value too
        dg = s.dgroup * 16
        for u in units:
            if u['kind'] != 'data': continue
            for a in range(dg + u['start'], dg + u['end']):
                if a in s.rel: refs['seg'].add(f'{s.rel[a]:04X}')
        for t in sorted(refs['seg']):
            p = int(t, 16)
            if p in (0, s.dgroup): continue
            first = [u for u in asm if u['para'] == p]
            if not first: sys.exit(f'rebuild: segment {p:04X} is referred to but no unit is in it')
            u0 = min(first, key=lambda u: u['start'])
            segsyms[p] = names[(p, u0['start'] - p * 16)]
        # 3. the sources
        gen = []
        for u in asm:
            src = os.path.join(s.out, 'src', u['name'] + '.ASM')
            r = s.tool('asmgen.py', u['name'], '--plan', plan(u, True), '--fix', '--items', os.path.join(pd, u['name'] + '.items.json'))
            open(src, 'w').write(r.stdout)
            notes = [l for l in r.stderr.splitlines() if l.startswith('round')]
            print(f'  {u["name"]:12} {notes[-1] if notes else ""}')
            gen.append(src)
        for u in units:
            if u['kind'] not in ('data', 'pad'): continue
            src = os.path.join(s.out, 'src', u['name'] + '.ASM')
            if u['kind'] == 'pad':
                open(src, 'w').write(f'; /* target: {u["name"]} */\n; /* opts: /ml */\n;\n; Generated by tools/rebuild.py: '
                                     f'an empty {u["seg"]} piece whose {u["align"]} alignment makes the linker write\n'
                                     f'; the zero padding before {u["seg"]}:{u["start"]:04X}, which the next module does not align.\n'
                                     f"{u['seg']}   segment {u['align']} public 'CODE'\n{u['seg']}   ends\n        end\n")
            else:
                open(src, 'w').write(s.data_source(u, dsn, segsyms))
            gen.append(src)
        r = s.tool('build.py', *gen, '--batch', '12', check=False)
        if r.returncode:
            sys.stdout.write(r.stdout[-3000:]); sys.exit('rebuild: a generated source does not assemble')
        print(f'gen: {len(gen)} sources generated and assembled')

    def data_source(s, u, dsn, segsyms):
        """A data unit as TASM: the EXE's bytes, a segment fixup for each relocated word, a public
        label for each name the C sources import from it."""
        dg = s.dgroup * 16
        lo, hi = u['start'], u['end']
        labels = {o: n for o, n in dsn.items() if lo <= o < hi}
        body = []; ext = set(); uses_text = False
        row = []
        def flush():
            if row: body.append('        db      ' + ','.join(row)); row.clear()
        a = lo
        while a < hi:
            if a in labels: flush(); body.append(f'{labels[a]} label byte')
            if dg + a in s.rel and a + 2 <= hi and not any(x in labels for x in (a + 1,)):
                flush(); v = s.rel[dg + a]
                if v == s.dgroup: body.append('        dw      DGROUP')
                elif v == 0: body.append('        dw      _TEXT'); uses_text = True
                else: body.append(f'        dw      seg {segsyms[v]}'); ext.add(segsyms[v])
                a += 2; continue
            # a printable run as a string
            z = a
            while z < hi and 0x20 <= s.image[dg + z] < 0x7F and s.image[dg + z] != 0x27 \
                    and dg + z not in s.rel and dg + z - 1 not in s.rel and (z == a or z not in labels):
                z += 1
            if z - a >= 4:
                flush(); body.append("        db      '" + s.image[dg + a:dg + z].decode('latin1') + "'"); a = z; continue
            z = a
            while z < hi and s.image[dg + z] == 0 and dg + z not in s.rel and (z == a or z not in labels): z += 1
            if z - a >= 8:
                flush(); body.append(f'        db      {hexv(z - a)} dup (0)'); a = z; continue
            row.append(hexv(s.image[dg + a])); a += 1
            if len(row) == 12 or a in labels: flush()
        flush()
        out = [f'; /* target: {u["name"]} */', '; /* opts: /ml */', ';',
               f'; Generated by tools/rebuild.py: DGROUP data DS:{lo:04X}-{hi - 1:04X} ({hi - lo} bytes) that no C',
               '; source or library module defines. Never edited by hand: rebuild.py writes it again.', '']
        if uses_text: out += ["_TEXT   segment byte public 'CODE'", '_TEXT   ends']
        for n in sorted(ext): out.append(f'        extrn   {n}:far')
        out += [f"_DATA   segment {u['align']} public 'DATA'"]
        for o, n in sorted(labels.items()): out.append(f'        public  {n}')
        out += body + ['_DATA   ends', 'DGROUP  group   _DATA', '        end', '']
        return '\n'.join(out)

    # ------------------------------------------------------------ step: link
    def module_order(s, units, places):
        """Every module in an order that puts each segment's pieces where the EXE has them:
        TLINK lays out a segment's pieces in link order, and segments of one class in the order
        it first meets them. Each sequence (_TEXT; the far code segments together; _DATA; _BSS)
        is a chain of constraints; a topological sort over all of them, ties by address."""
        dg = s.dgroup * 16
        pieces = {}            # module -> [(sequence, position)]
        for u in units:
            seqk = '_TEXT' if u['seg'] == '_TEXT' else ('_DATA' if u['seg'] == '_DATA' else 'FAR')
            pos = u['start'] + (dg if seqk == '_DATA' else 0)
            pieces.setdefault(u['name'], []).append((seqk, pos))
        for l in open(os.path.join(s.out, 'dgroup.tsv')):
            if l.startswith('#') or not l.strip(): continue
            f = l.rstrip('\n').split('\t')
            pieces.setdefault(f[0].upper(), []).append((f[1], dg + int(f[2], 16)))
        for k, pl in places.items():
            if pl: pieces.setdefault(k, []).append(('_TEXT', pl[1]))
        seqs = {}
        for m, ps in pieces.items():
            for k, pos in ps: seqs.setdefault(k, []).append((pos, m))
        after = {m: set() for m in pieces}; before = {m: set() for m in pieces}
        for k, lst in seqs.items():
            lst.sort()
            for (p1, m1), (p2, m2) in zip(lst, lst[1:]):
                if m1 != m2: after[m1].add(m2); before[m2].add(m1)
        key = {m: min(pos for k, pos in ps) for m, ps in pieces.items()}
        import heapq
        ready = [(key[m], m) for m in pieces if not before[m]]; heapq.heapify(ready); order = []
        while ready:
            _, m = heapq.heappop(ready); order.append(m)
            for n in after[m]:
                before[n].discard(m)
                if not before[n]: heapq.heappush(ready, (key[n], n))
        if len(order) != len(pieces): sys.exit('rebuild: the segments\' piece orders contradict each other')
        return order

    def step_link(s):
        s.exe_facts()
        units = json.load(open(os.path.join(s.out, 'map', 'units.json')))
        places = json.load(open(os.path.join(s.out, 'map', 'c_places.json')))
        order = s.module_order(units, places)
        objs = [s.lib_file(s.startup())] + [os.path.join(s.out, 'obj', m, m + '.OBJ') for m in order]
        ld = os.path.join(s.out, 'link')
        if os.path.exists(ld): shutil.rmtree(ld)
        name = os.path.splitext(os.path.basename(s.cfg.exe_path))[0].upper()
        rc, errs = s.tlink(objs, ld, name, s.libraries(), s.link_opts())
        if rc or errs: print('\n'.join(errs[:40])); sys.exit('rebuild: the link failed')
        tl = os.path.join(ld, name + '.TLINK.EXE'); os.replace(os.path.join(ld, name + '.EXE'), tl)
        notes = restyle_header(open(tl, 'rb').read(), s.cfg.exe, os.path.join(ld, name + '.EXE'))
        json.dump({'order': ['C0'] + order, 'header': notes}, open(os.path.join(ld, 'link.json'), 'w'), indent=1)
        print(f'link: {len(objs)} objects and {", ".join(s.libraries())}; header: ' + '; '.join(notes))
        r = subprocess.run([PY, os.path.join(here, 'exediff.py'), '--config', s.dcfg_path, os.path.join(ld, name + '.EXE')],
                           cwd=s.root, capture_output=True, text=True)
        sys.stdout.write(r.stdout[-3000:])
        got = hashlib.sha1(open(os.path.join(ld, name + '.EXE'), 'rb').read()).hexdigest()
        want = hashlib.sha1(s.cfg.exe).hexdigest()
        print(f'link: sha1 {got} ({"the original" if got == want else "NOT the original " + want})')
        if got != want: sys.exit(1)

    def step_report(s):
        """Per unit: its bytes, how many are written as instructions and how many as data
        directives, and for each data stretch inside a code unit why it is data. Written to
        <out>/report.json and <out>/report.md."""
        s.exe_facts()
        import listing
        s.lst = listing.walk(config.load(s.dcfg_path))
        units = json.load(open(os.path.join(s.out, 'map', 'units.json')))
        rows = []; stretches = []
        for u in units:
            if u['kind'] == 'pad': continue
            n = u['end'] - u['start']
            if u['kind'] == 'data':
                rows.append(dict(unit=u['name'], kind='data', bytes=n, instr=0, data=n, why={'DGROUP data no C source defines': n}))
                continue
            d = json.load(open(os.path.join(s.out, 'map', 'plan', u['name'] + '.items.json')))
            items = d['items']; base = u['para'] * 16
            why = {}; ins = 0
            k = 0
            while k < len(items):
                it = items[k]
                if it['how'] == 'instruction': ins += it['len']; k += 1; continue
                if it['how'] == 'directive':
                    why['alignment directive'] = why.get('alignment directive', 0) + it['len']; k += 1; continue
                if it['how'].startswith('bytes: '):
                    r = it['how'][7:]
                    why[r] = why.get(r, 0) + it['len']
                    stretches.append(dict(unit=u['name'], off=it['off'], len=it['len'], why=r,
                                          detail=f"TASM {it['evidence'][1]} for the original {it['evidence'][0]}" if it.get('evidence') else ''))
                    k += 1; continue
                j = k
                while j < len(items) and items[j]['how'] == 'data': j += 1
                lo = items[k]['off']; hi = items[j - 1]['off'] + items[j - 1]['len']
                refs = sorted({r for x in items[k:j] for r in x.get('refs', [])})
                if items[k].get('what') == 'offset table' and j == k + 1:
                    n2 = items[k]['len'] // 2
                    r = ('offset table', f'{n2} words, each 0 or the offset of an instruction in this unit'
                         + (f'; read by {len(refs)} instruction{"s" if len(refs) > 1 else ""} (first at {refs[0]:04X})' if refs else ''))
                else:
                    r = s.data_reason(base, lo, hi, items[k - 1] if k else None, refs)
                why[r[0]] = why.get(r[0], 0) + hi - lo
                stretches.append(dict(unit=u['name'], off=lo, len=hi - lo, why=r[0], detail=r[1]))
                k = j
            rows.append(dict(unit=u['name'], kind='asm', bytes=n, instr=ins, data=n - ins, why=why))
        json.dump({'units': rows, 'stretches': stretches}, open(os.path.join(s.out, 'report.json'), 'w'), indent=1)
        md = ['| unit | kind | bytes | instructions | data directives | share | why |', '|---|---|---|---|---|---|---|']
        for r in rows:
            md.append(f"| {r['unit']} | {r['kind']} | {r['bytes']} | {r['instr']} | {r['data']} | {100 * r['data'] / r['bytes']:.1f}% | "
                      + '; '.join(f'{k} {v}' for k, v in sorted(r['why'].items(), key=lambda x: -x[1])) + ' |')
        ti = sum(r['instr'] for r in rows if r['kind'] == 'asm'); td = sum(r['data'] for r in rows if r['kind'] == 'asm')
        md.append(f'\nCode units: {ti} bytes as instructions, {td} as data directives ({100 * td / max(1, ti + td):.1f}%).')
        md.append('\n| unit | offset | bytes | why | detail |\n|---|---|---|---|---|')
        for x in stretches: md.append(f"| {x['unit']} | {x['off']:04X} | {x['len']} | {x['why']} | {x['detail']} |")
        open(os.path.join(s.out, 'report.md'), 'w').write('\n'.join(md) + '\n')
        print('\n'.join(md[:len(rows) + 3]))

    def data_reason(s, base, lo, hi, prev, refs):
        """Why a stretch of a code unit is data: the listing defines it as data, and what it holds."""
        b = s.image[base + lo:base + hi]; n = hi - lo
        rel = [x for x in s.rel if base + lo <= x < base + hi]
        code = s.lst.code
        words = [struct.unpack_from('<H', b, i)[0] for i in range(0, n - 1, 2)]
        after = ''
        if prev is not None and prev['how'] == 'instruction':
            last = s.image[base + prev['off']]
            if last in (0xC3, 0xCB, 0xC2, 0xCA, 0xCF, 0xE9, 0xEB, 0xEA): after = ', after an unconditional transfer'
        if not any(b): return 'zeros', f'{n} zero bytes the listing defines as data{after}'
        if n % 2 == 0 and words and all(w and base + w in code for w in words):
            return 'offset table', f'{len(words)} words, each the offset of an instruction in this segment{after}'
        if rel and n % 4 == 0 and all((base + lo + i + 2) in rel for i in range(0, n, 4)):
            return 'far pointers', f'{n // 4} relocated far pointers{after}'
        if refs:
            after += f'; named by {len(refs)} instruction{"s" if len(refs) > 1 else ""} (first at {refs[0]:04X})'
        else:
            after += '; no instruction in the unit names it'
        txt = sum(0x20 <= c < 0x7F for c in b)
        if n >= 4 and txt * 10 >= n * 8: return 'text', repr(b[:24].decode('latin1')) + ('...' if n > 24 else '') + after
        return 'listing data', f'defined as data in the listing ({len(rel)} relocated words){after}'

    def c_order_key(s, stem, places):
        pl = places.get(stem)
        if pl: return (0, pl[1])
        # a data-only source: by its _DATA
        for l in open(os.path.join(s.out, 'dgroup.tsv')):
            f = l.rstrip('\n').split('\t')
            if f[0].upper() == stem and f[1] == '_DATA': return (1, int(f[2], 16))
        return (2, 0)

    def write_unit_tables(s, units):
        procs = s.lst.procs
        funcs = set()
        fp = os.path.join(s.out, 'map', 'functions.tsv')
        if os.path.exists(fp):
            funcs = {int(l.split('\t')[0], 16) for l in open(fp) if l.strip() and not l.startswith('#')}
        for u in units:
            lo = u['start'] if u['kind'] == 'asm' else 0
            if u['kind'] == 'pad':
                s.write_table(u['name'], 0, 0, 0, [], f'empty module: {u["align"]} alignment before {u["seg"]}:{u["start"]:04X}')
                continue
            if u['kind'] == 'data':
                s.write_table(u['name'], 0, 0, 0, [], f'data unit DS:{u["start"]:04X}-{u["end"] - 1:04X}')
                continue
            seglin = u['para'] * 16
            rows = {a for a in procs if u['start'] <= a < u['end']}
            if u['para'] == 0: rows |= {a for a in funcs if u['start'] <= a < u['end']}
            rows.add(u['start'])
            rows = sorted(rows)
            org = u['start'] - seglin
            # a unit that starts inside the listing's data starts with a table, not a routine
            tab = [(r - u['start'], procs.get(r, f'{"sub" if r in s.lst.code else "byte"}_{s.lst.base + r:X}')) for r in rows]
            s.write_table(u['name'], s.hdr + u['start'], u['end'] - u['start'], org, tab,
                          f'assembly unit {u["para"]:04X}:{org:04X}-{u["end"] - seglin - 1:04X} in {u["seg"]}')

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


ALIGN = {1: 'byte', 2: 'word', 3: 'para', 4: 'page', 5: 'dword'}
ALIGN_BYTES = {'byte': 1, 'word': 2, 'dword': 4, 'para': 16, 'page': 256}


def segdefs(objb):
    """[(name, class, length, alignment name)] of an object's SEGDEFs, in index order."""
    lnames = ['']; out = []
    for t, b, p in omf.records(objb):
        if t == 0x96:
            i = 0
            while i < len(b): l = b[i]; lnames.append(b[i + 1:i + 1 + l].decode('latin1')); i += 1 + l
        elif t in (0x98, 0x99):
            attr = b[0]; i = 1
            if (attr >> 5) == 0: i += 3
            ln = struct.unpack_from('<H', b, i)[0]; i += 2
            if attr & 2 and ln == 0: ln = 0x10000
            sn, i = omf.idx(b, i); cn, i = omf.idx(b, i)
            out.append((lnames[sn], lnames[cn], ln, ALIGN.get(attr >> 5, 'byte')))
        elif t in (0x8A, 0x8B): break
    return out


def align_for(prev_end, start, zero_gap):
    """The smallest segment alignment that makes the linker place a piece at start when the
    previous one ends at prev_end (the gap between being zeros the linker writes)."""
    if start == prev_end: return 'byte'
    if not zero_gap: return None
    # no 'dword': TLINK 3.0 puts a dword-aligned segment on a paragraph (BUMPY's D56EC
    # landed at DS:56F0, not 56EC), so a gap only dword alignment explains is data
    for a in ('word', 'para', 'page'):
        n = ALIGN_BYTES[a]
        if (prev_end + n - 1) // n * n == start: return a
    return None


def read_map(path):
    """TLINK's detailed map (/s): [(segment paragraph, offset, length, class, segment, module)]."""
    out = []
    for l in open(path, encoding='latin1'):
        m = re.match(r'^\s*([0-9A-F]{4}):([0-9A-F]{4}) ([0-9A-F]{4,5}) C=(\S+)\s+S=(\S+)\s+G=\S+\s+M=(\S+)', l)
        if m: out.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16), m.group(4), m.group(5), m.group(6)))
    return out


def hexv(v):
    if v < 10: return str(v)
    h = f'{v:X}h'
    return '0' + h if h[0] in 'ABCDEF' else h


def restyle_header(tl, orig, dst, table=None):
    """TLINK's EXE with its header laid out as the original's: the relocation table at the
    original's offset, its entries in the original's order and form (sorted by address,
    normalised to offsets 0-F, as UNLZEXE writes them, or as TLINK wrote them), the header as
    many paragraphs as the original's, zero-filled. The relocations must be the same set. Any
    other field that still differs is taken from the original, and said (UNLZEXE's min alloc,
    computed from a packed header that is not an input, is the case this was written for).
    table: what reltable.py says of the original's. Where it shows that not the linker wrote it, its entries are written as they are there, in
    the order of the link, sorted, or, when no linker's order is denied for it, in its own. Such an original can have zeros behind the image too, up to a paragraph
    or a page, and a mark in front of its table: they are written, and said."""
    W = lambda b, i: struct.unpack_from('<H', b, i)[0]
    def rels(b):
        t = W(b, 0x18)
        return [struct.unpack_from('<HH', b, t + 4 * i) for i in range(W(b, 6))]
    ro, rt = rels(orig), rels(tl)
    lin = lambda r: r[1] * 16 + r[0]
    if sorted(map(lin, ro)) != sorted(map(lin, rt)): raise SystemExit('rebuild: the link\'s relocations differ from the original\'s')
    notes = []
    norm = all(o < 16 for o, sg in ro); srt = [lin(r) for r in ro] == sorted(lin(r) for r in ro)
    denied = table.denied if table else set(); same = [lin(r) for r in ro] == [lin(r) for r in rt]
    if table and not (srt and norm) and (denied and (srt or same or 'order' in denied) or srt and not same and not table.header):
        new = ro; notes.append('relocations as the EXE has them, which no linker wrote: ' + ('sorted by address' if srt else 'in the order of the link' if same else 'in an order of their own') + (', offsets 0-F' if norm else f', under {len({g for _, g in ro})} paragraphs'))
    elif srt and norm:
        new = [(x & 15, x >> 4) for x in sorted(map(lin, rt))]; notes.append('relocations sorted by address, offsets 0-F')
    elif [lin(r) for r in ro] == [lin(r) for r in rt]:
        new = rt
    else:
        raise SystemExit('rebuild: the original\'s relocation order is neither TLINK\'s nor sorted')
    hdr = W(orig, 8) * 16; at = W(orig, 0x18)
    image = tl[W(tl, 8) * 16:]; end = min((W(orig, 4) - 1) * 512 + W(orig, 2) if W(orig, 2) else W(orig, 4) * 512, len(orig)); more = end - hdr - len(image)
    if table and 0 < more <= table.padded: image += bytes(more); notes.append(f'{more} zeros behind the image, which fill it up')
    h = list(struct.unpack('<14H', tl[:28]))
    h[12] = at; h[4] = hdr // 16
    total = hdr + len(image); h[1] = total & 0x1FF; h[2] = (total + 0x1FF) >> 9
    head = bytearray(struct.pack('<14H', *h)); head += tl[len(head):at] if at == W(tl, 0x18) else bytes(at - len(head))
    head += b''.join(struct.pack('<HH', o, sg) for o, sg in new); head += bytes(hdr - len(head))
    if at != W(tl, 0x18): notes.append(f'relocation table at {at:#x}')
    names = ['last page', 'pages', 'relocations', 'header paragraphs', 'min alloc', 'max alloc', 'SS', 'SP',
             'checksum', 'IP', 'CS', 'relocation table', 'overlay']
    for k in range(1, 14):
        a, b = W(head, 2 * k), W(orig, 2 * k)
        if a != b:
            struct.pack_into('<H', head, 2 * k, b); notes.append(f'{names[k - 1]} {b:#x} from the original (the link gives {a:#x})')
    if denied and bytes(head[0x1C:at]) != orig[0x1C:at]: head[0x1C:at] = orig[0x1C:at]; notes.append(f'{at - 0x1C} bytes in front of the table from the original')
    if bytes(head[0x1C:at]) != orig[0x1C:at] or orig[at + 4 * len(new):hdr].strip(b'\0'):
        raise SystemExit('rebuild: the original\'s header has bytes this does not write')
    open(dst, 'wb').write(bytes(head) + image)
    return notes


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

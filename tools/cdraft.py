"""A first draft of a Turbo C++ 1.01 program's C, without an agent: every function the compiler
made is found in the EXE, drafted from its machine code (tools/clift.py), compiled, and judged
by match.py and verify.py; the drafts that compile and do not match then go to permute.py.

    python3 tools/cdraft.py [--config PATH] [--rules LIST] [--only NAME,...] [STEP ...]

Steps, in order (all when none is named):
    find      the C functions, where each starts and ends, the modules they fall into and each
              module's switches: from the EXE and the listing (map/draft-functions.tsv)
    draft     a C source per function, in the variants of VARIANTS; the in-process compiler
              scores them (permute.py's score against the EXE) and the best is kept
    judge     each kept draft compiled by the project's toolchain (build.py; in DOS unless
              [toolchain] native says otherwise), then match.py and verify.py: a match is both
    permute   permute.py on each draft that compiles and is not a match, with a fixed seed,
              worker count and iteration limit ([draft] permute_*), and the same judge on every
              source it calls a match (score 0 is only a candidate)
    control   the judge's own test: in each matching source two globals of one type change
              places; no such source may be accepted
    report    <out>/report.md and report.json: the result of every function

It reads only the EXE ([binary] exe), the IDA listing ([binary] listing), exhume.toml and the
toolchain; it never opens the project's C sources, target tables or symbols.tsv. Every output
goes to [draft] out (default <build>/draft), deleted first by `find`; the tools it calls see a
derived config there (as rebuild.py's), so nothing is written into the project.

What it needs of a project: a small or compact model program (one _TEXT for every C file, which
is what mapsmall.py maps), [binary] dgroup_para, [toolchain] c_opts with the model, the
borland-tc101 profile with the toolchain's LIB directory, and the tc101 port's library
(tools/tcc101.py says where it is looked for) for the scores and the permuter. Of the listing it
needs only the procs named by address (tools/listing.py); functions IDA missed are found by
their frames.

How a function is taken for the compiler's: it is outside the C library (mapsmall.py), and opens
with `push bp; mov bp,sp` (Turbo C's frame), or stands between two that do. The switches: -N when
functions check the stack, -k- when some have no frame, and -Z by trial: the module gets it when
more of its drafts match with it. The model and the rest come from c_opts.

Where a name comes from: the address the instruction holds. symbols.tsv is written from the
names (g_25AE is DS:25AE), not from the compiled drafts, so verify.py checks each address a
draft's object asks for against the EXE's.

[draft] in exhume.toml (all optional):
    out = "build/draft"
    permute_iterations = 20000    a limit in variants, so that a run repeats
    permute_seconds = 120         a safety stop; a function it stops is counted in the report
    permute_seed = 1
    permute_jobs = 8              variants per round: part of the search's path, so fixed
"""
import os, re, sys, json, shutil, struct, subprocess, time, concurrent.futures as cf
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import config, omf, clift, rebuild
from iced_x86 import FlowControl, OpKind, Register

PY = sys.executable
# what a draft is tried with, the first that scores best kept: what it returns (first the bytes
# its callers read); the declaration order of two register variables; an early exit as `return`
# or as a block round the rest; the switch that lets the compiler keep a pointer over a store
VARIANTS = ('returns', 'register order', 'exits', '-Z')


class Ctx:
    """What the lifter asks of the program"""
    def __init__(s, D):
        s.D = D; s.image = D.r.image; s.para = 0
        s.data = s.image[D.r.dgroup * 16:]
        s.reldata = {a - D.r.dgroup * 16 for a in D.r.rel if a >= D.r.dgroup * 16}
        m = re.search(r'-m([tsmclh])', D.r.cfg.c_opts); s.model = m.group(1) if m else 's'
        s.near_data = s.model in 'tsm'; s.far_code = s.model in 'mlh'

    def helper(s, i):
        """(name, registers it reads) of a call to a compiler helper of the library"""
        if i.flow_control != FlowControl.CALL or i.op0_kind != OpKind.NEAR_BRANCH16: return None
        n = s.D.lib.get(i.near_branch_target)
        if not n or not n.endswith('@'): return None
        b = n.split('_', 1)[-1]
        regs = {'LXMUL@': ('ax', 'bx', 'cx', 'dx'), 'PCMP@': ('ax', 'bx', 'cx', 'dx'), 'PADD@': ('ax', 'bx', 'cx', 'dx'),
                'PSUB@': ('ax', 'bx', 'cx', 'dx'), 'LXLSH@': ('ax', 'cx', 'dx'), 'LXRSH@': ('ax', 'cx', 'dx'),
                'LXURSH@': ('ax', 'cx', 'dx'), 'SCOPY@': ('cx',)}.get(b, ())
        return n, regs

    def target(s, i): return i.near_branch_target

    def fname(s, a):
        n = s.D.lib.get(a)
        return n.lstrip('_') if n else f'sub_{s.D.lst.base + a:X}'

    def address(s, a): return f'0000:{a:04X}'


class Drafter:
    def __init__(s, path, rules):
        s.r = rebuild.Rebuild(path); s.cfg = s.r.cfg; s.rules = rules
        o = s.cfg.raw.get('draft', {})
        s.opt = dict(permute_iterations=20000, permute_seconds=120, permute_jobs=8, permute_seed=1); s.opt.update(o)
        s.out = os.path.normpath(os.path.join(s.r.root, o.get('out', os.path.join(s.cfg.build, 'draft'))))
        s.r.out = s.out; s.r.dcfg_path = os.path.join(s.out, 'exhume.toml')
        s.map = os.path.join(s.out, 'map')

    # ---------------------------------------------------------------- find
    def facts(s):
        """the EXE, the library and the listing"""
        import listing
        s.r.exe_facts(); s.lst = listing.walk(config.Config(s.r.dcfg_path))
        s.lib = {}; s.libspans = []; own = 'F_' if re.search(r'-m[mlh]', s.cfg.c_opts) else 'N_'
        for off, size, what, objb in s.r.library_modules():
            _, segs, data, mask, _ = omf.module_masked(objb); s.libspans.append((off, off + size))
            ci = next((i for i, sg in enumerate(segs, 1) if s.cfg.is_code_class(sg[1])), None)
            for n, (sg, o) in sorted(omf.publics(objb).items()):
                # an address with several names: the one the compiler calls a helper by (N_ in a
                # near-code model, F_ in a far one), else the shortest
                if sg == ci:
                    a = off + o; k = lambda x: (not x.startswith(own), not x.endswith('@'), len(x), x)
                    if a not in s.lib or k(n) < k(s.lib[a]): s.lib[a] = n
        s.ctx = Ctx(s)

    def step_find(s):
        if os.path.exists(s.out): shutil.rmtree(s.out)
        os.makedirs(s.out); s.r.write_config(); s.r.exe_facts(); s.r.tool('mapsmall.py'); s.facts()
        end = s.r.seg_end(0); img = s.r.image
        inlib = lambda a: any(x <= a < y for x, y in s.libspans)
        rows = [l.split('\t') for l in open(os.path.join(s.map, 'functions.tsv')) if l.strip() and not l.startswith('#')]
        found = {int(f[0], 16) for f in rows}
        starts = sorted(a for a in found | set(s.lst.procs) if a < end and not inlib(a))
        bounds = sorted(set(starts) | {x for x, _ in s.libspans} | {end})
        fr = lambda a: img[a:a + 3] in (b'\x55\x8b\xec', b'\x55\x89\xe5')
        # a listed proc that the code before it runs or jumps into, and that has no frame, is a
        # label inside that function
        fns = {}
        for a in list(starts):
            if a not in starts or not fr(a): continue
            while True:
                nxt = next(b for b in bounds if b > a)
                if nxt not in starts or fr(nxt): break
                try: clift.Fn(s.ctx, a, nxt); break
                except clift.NoDraft as x:
                    if 'leaves the function' not in str(x): break
                bounds.remove(nxt); starts.remove(nxt)
        real = []
        for a in starts:
            nxt = next(b for b in bounds if b > a)
            try: f = clift.Fn(s.ctx, a, nxt)
            except clift.NoDraft as x: f = str(x)
            except Exception as x: f = f'{type(x).__name__}: {x}'
            fns[a] = (f, nxt); real.append(a)
        framed = [a for a in real if fr(a)]
        out = []
        for k, a in enumerate(real):
            f, nxt = fns[a]
            c = fr(a) or (0 < k < len(real) - 1 and fr(real[k - 1]) and fr(real[k + 1]) and fns[real[k - 1]][1] >= a - 1 and nxt >= real[k + 1] - 1)
            if not c: continue
            last = nxt
            if isinstance(f, clift.Fn):
                last = max(p + i.len for p, i in f.ins.items())
                for j, t in f.tables.items(): last = max(last, f.ins[j].memory_displacement + 2 * len(t))
            if isinstance(f, clift.Fn):
                # a frame nothing uses: the file was compiled without -k-
                idle = f.bp and not f.frame and not f.saved and not any(i.memory_base == Register.BP for i in f.ins.values())
            out.append(dict(start=a, end=last, next=nxt, framed=fr(a), check=isinstance(f, clift.Fn) and f.stkchk, idle=isinstance(f, clift.Fn) and idle, problem=None if isinstance(f, clift.Fn) else f))
        # modules: a run of functions with nothing but a padding byte between them and the same
        # stack checking (a switch is a file's)
        mods = []
        for f in out:
            prev = mods[-1][-1] if mods else None
            if prev is None or f['start'] - prev['end'] > 1 or (f['problem'] is None and prev['problem'] is None and f['framed'] and prev['framed'] and f['check'] != prev['check']): mods.append([])
            mods[-1].append(f)
        base = re.sub(r'\s*-(N|k|Z)-?(?=\s|$)', '', ' ' + s.cfg.c_opts).strip()
        with open(os.path.join(s.map, 'draft-functions.tsv'), 'w') as o:
            o.write('# module\tstart\tend\tname\tswitches\tnote\n# generated by tools/cdraft.py from the EXE and the listing\n')
            for m in mods:
                opts = base + (' -N' if sum(f['check'] for f in m) * 2 > len(m) else '') + (' -k-' if sum(not f['framed'] for f in m) > sum(f['idle'] for f in m) else '')
                for f in m:
                    o.write(f"M{m[0]['start']:04X}\t{f['start']:04X}\t{f['end']:04X}\t{s.ctx.fname(f['start'])}\t{opts}\t{f['problem'] or ''}\n")
        print(f'find: {len(out)} functions of the compiler in {len(mods)} modules, {sum(f["end"] - f["start"] for f in out)} bytes; '
              f'{len(starts) - len(out)} other routines outside the library')
        for m in mods: print(f"  M{m[0]['start']:04X} {m[0]['start']:04X}-{m[-1]['end'] - 1:04X} {len(m):4d} functions")

    def functions(s):
        out = []
        for l in open(os.path.join(s.map, 'draft-functions.tsv')):
            if l.startswith('#'): continue
            m, a, b, n, o, note = l.rstrip('\n').split('\t')
            out.append(dict(module=m, start=int(a, 16), end=int(b, 16), name=n, opts=o, note=note))
        return out

    # ---------------------------------------------------------------- draft
    def returns(s, fns):
        """{start: bytes of the return value its callers read}, to a fixed point"""
        F = {}
        for f in fns:
            try: F[f['start']] = clift.Fn(s.ctx, f['start'], f['end'])
            except Exception: pass
        ret = {a: 0 for a in F}
        live = {0: set(), 1: {'axl'}, 2: {'axl', 'axh'}, 4: {'axl', 'axh', 'dxl', 'dxh'}}
        while True:
            chg = False
            for a, fn in F.items():
                fn.liveness(live[ret[a]])
                for p in fn.layout:
                    if p in fn.epi: continue
                    for i in fn.blk[p]:
                        if i.flow_control != FlowControl.CALL or i.near_branch_target not in ret: continue
                        l = fn.liveafter[i.ip]; t = i.near_branch_target
                        w = 4 if 'dxl' in l else 2 if 'axh' in l else 1 if 'axl' in l else 0
                        if w > ret[t]: ret[t] = w; chg = True
            if not chg: return ret

    def step_draft(s, only=None):
        import tcc101, permute
        s.facts(); fns = s.functions(); s.permute = permute
        ret = s.returns(fns)
        if only: fns = [f for f in fns if f['name'] in only]
        cands = []                       # (function index, variant label, text, opts)
        for k, f in enumerate(fns):
            f['why'] = f['note'] or None; f['cand'] = []; f['names'] = {}
            seen = set()
            r0 = ret.get(f['start'], 0)
            for r in [r0] + [x for x in (0, 1, 2, 4) if x != r0]:
                try: d = clift.lift(s.ctx, f['start'], f['end'], s.rules, r)
                except clift.NoDraft as x:
                    if r == r0 and not f['why']: f['why'] = str(x)
                    continue
                except Exception as x:
                    if r == r0 and not f['why']: f['why'] = f'{type(x).__name__}: {x}'
                    if os.environ.get('CDRAFT_DEBUG'): raise
                    continue
                for v, t in d.text.items():
                    if t in seen: continue
                    seen.add(t); f['names'].update(d.names)
                    for z in ('', ' -Z'): f['cand'].append((f'ret{r} {v}{z}', t, f['opts'] + z))
        jobs = [(k, c) for k, f in enumerate(fns) for c in f['cand']]
        home = s.cfg.home
        with tcc101.Pool(workers=tcc101.default_workers(), root=home) as pool:
            res = pool.map([(['-c', *c[2].split(), 'T.C'], {'T.C': c[1].encode('latin1')}) for k, c in jobs])
        for f in fns: f['scores'] = []
        for (k, c), r in zip(jobs, res):
            f = fns[k]; obj = r.outputs.get('T.OBJ') if r.status == 0 else None
            sc = None
            if obj:
                code, mask = permute.function_code(obj, f['name'])
                want = s.r.image[f['start']:f['end']]
                if code is not None: sc = permute.score(code, mask, want, [0] * len(want))
            f['scores'].append(sc)
            if sc is None and 'error' not in f: f['error'] = (r.console or '').strip().splitlines()[-3:]
        # -Z is a file's switch: each module takes the setting with more exact drafts
        for m in dict.fromkeys(f['module'] for f in fns):
            mine = [f for f in fns if f['module'] == m]
            cnt = {z: sum(any(sc == 0 and c[2].endswith(' -Z') == z for c, sc in zip(f['cand'], f['scores'])) for f in mine) for z in (False, True)}
            Z = cnt[True] > cnt[False]
            print(f'  {m}: {cnt[False]} exact drafts without -Z, {cnt[True]} with: {"-Z" if Z else "no -Z"}')
            for f in mine:
                best = None
                for c, sc in zip(f['cand'], f['scores']):
                    if sc is None or c[2].endswith(' -Z') != Z: continue
                    if best is None or sc < best[1]: best = (c, sc)
                f['best'] = best
        for d in ('src', 'targets', 'obj'):
            shutil.rmtree(os.path.join(s.out, d), ignore_errors=True); os.makedirs(os.path.join(s.out, d))
        names = {}
        for f in fns:
            names.update(f['names'])
            stem = f['stem'] = f"F{f['start']:04X}"
            c = f['best'][0] if f['best'] else f['cand'][0] if f['cand'] else None
            f['opts'] = c[2] if c else f['opts']; f['variant'] = c[0] if c else None
            f['score'] = f['best'][1] if f['best'] else None
            if c: s.write_source(f, c[1])
        s.write_symbols(names)
        keep = ('module', 'start', 'end', 'name', 'opts', 'why', 'stem', 'variant', 'score', 'error')
        s.save([{k: f.get(k) for k in keep} for f in fns])
        n = [f for f in fns if f['cand']]; ok = [f for f in fns if f['best']]
        size = lambda L: sum(f['end'] - f['start'] for f in L)
        ex = [f for f in ok if f['score'] == 0]
        print(f'draft: {len(fns)} functions; {len(n)} drafted, {len(ok)} compile, {len(ex)} score 0 ({size(ex)} of {size(fns)} bytes, {100 * size(ex) / size(fns):.1f}%)')

    def write_source(s, f, text, src='src'):
        head = f"/* target: {f['stem']} */\n/* opts: {f['opts']} */\n/* draft of {f['name']} by tools/cdraft.py */\n"
        p = os.path.join(s.out, src, f['stem'] + '.C'); os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'w', encoding='latin1').write(head + text)
        s.r.write_table(f['stem'], s.r.hdr + f['start'], f['end'] - f['start'], f['start'], [(0, f['name'])],
                        'one function, found by tools/cdraft.py')
        return p

    def write_symbols(s, names):
        pre = s.cfg.profile.get('c', {}).get('public_prefix', '_')
        lib = {n.lstrip('_'): (n, a) for a, n in s.lib.items()}
        with open(os.path.join(s.out, 'symbols.tsv'), 'w') as o:
            o.write('# name\taddress\tname source\n# generated by tools/cdraft.py: each name is the address an instruction holds, or the library\'s\n')
            done = set()
            for n, a in sorted(names.items()): o.write(f'{pre}{n}\t{a}\tdraft\n'); done.add(a)
            for a, n in sorted(s.lib.items()):
                if f'0000:{a:04X}' not in done: o.write(f'{n}\t0000:{a:04X}\tlibrary\n')

    def save(s, fns): json.dump(fns, open(os.path.join(s.out, 'draft.json'), 'w'), indent=1)
    def load(s): return json.load(open(os.path.join(s.out, 'draft.json')))

    # ---------------------------------------------------------------- judge
    def judge(s, files):
        """{path: (match, why)}: each source built by build.py, then match.py and verify.py"""
        if not files: return {}
        s.r.tool('build.py', *files, '--batch', '12', check=False)
        def one(p):
            m = s.r.tool('match.py', p, '--no-build', check=False)
            if 'WHOLE SEGMENT MATCHES' not in m.stdout:
                t = [l for l in (m.stdout + m.stderr).strip().splitlines() if l.strip()]
                return p, (False, 'match: ' + (t[-1].strip() if t else 'no output'))
            v = s.r.tool('verify.py', p, check=False)
            if v.returncode or 'fixups and data verified' not in v.stdout:
                t = [l for l in (v.stdout + v.stderr).strip().splitlines() if l.strip()]
                return p, (False, 'verify: ' + ' / '.join(x.strip() for x in t[-3:]))
            return p, (True, '')
        with cf.ThreadPoolExecutor(os.cpu_count() or 2) as ex: return dict(ex.map(one, files))

    def step_judge(s):
        fns = s.load(); s.r.exe_facts()
        src = {f['stem']: os.path.join(s.out, 'src', f['stem'] + '.C') for f in fns if f['score'] is not None}
        res = s.judge(list(src.values()))
        for f in fns:
            f['match'], f['judge'] = res.get(src.get(f['stem']), (False, 'does not compile' if f['variant'] else 'no draft'))
        s.save(fns); s.summary(fns, 'judge', 'match')

    # ---------------------------------------------------------------- permute
    def step_permute(s):
        fns = s.load(); s.r.exe_facts(); o = s.opt; d = os.path.join(s.out, 'permuted')
        shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        todo = [f for f in fns if f['score'] is not None and not f['match']]; cand = {}
        for f in fns: f['permuted'] = None
        for f in todo:
            src = os.path.join(s.out, 'src', f['stem'] + '.C'); out = os.path.join(d, f['stem'] + '.C')
            tgt = os.path.join(d, f['stem'] + '.BIN'); open(tgt, 'wb').write(s.r.image[f['start']:f['end']])
            cmd = [PY, os.path.join(here, 'permute.py'), src, f['name'], '--compiler', 'tcc101', '--target-bin', tgt, '--opts', f['opts'],
                   '--root', s.cfg.home, '--jobs', str(o['permute_jobs']), '--iterations', str(o['permute_iterations']), '--seed', str(o['permute_seed']), '--out', out]
            t0 = time.time(); stopped = False
            q = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', start_new_session=True)
            try: txt, _ = q.communicate(timeout=o['permute_seconds'])
            except subprocess.TimeoutExpired:
                os.killpg(q.pid, 15); txt, _ = q.communicate(); stopped = True       # its own compile servers with it
            best = [int(x) for x in re.findall(r'score (\d+)', txt or '')]
            f['permuted'] = dict(score=min(best + [f['score']]), stopped=stopped)
            print(f"  {f['name']}: {f['score']} -> {f['permuted']['score']} in {time.time() - t0:.0f} s{' (stopped)' if stopped else ''}", flush=True)
            if f['permuted']['score'] == 0 and os.path.exists(out): cand[out] = f
        res = s.judge(list(cand))
        for p, f in cand.items(): f['permuted']['match'], f['permuted']['judge'] = res[p]
        s.save(fns); n = sum(bool((f['permuted'] or {}).get('match')) for f in fns)
        print(f'permute: {len(todo)} functions tried, {len(cand)} reach score 0, {n} of them match; {sum(f["permuted"]["stopped"] for f in todo)} stopped by the {o["permute_seconds"]} s limit')

    # ---------------------------------------------------------------- control
    def step_control(s):
        """two globals of one declared type change places in each matching source"""
        fns = s.load(); s.r.exe_facts(); d = os.path.join(s.out, 'control'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        files = {}; none = 0
        for f in fns:
            if not f.get('match'): continue
            t = open(os.path.join(s.out, 'src', f['stem'] + '.C'), encoding='latin1').read()
            k = t.index('\n{\n'); head, body = t[:k], t[k:]; kinds = {}
            for m in re.finditer(r'^extern (.*?)(g_[0-9A-F]{4})(.*);$', head, re.M): kinds.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
            pair = next((v[:2] for v in kinds.values() if len(v) > 1), None)
            if not pair: none += 1; continue
            swap = dict(zip(pair, pair[::-1]))
            p = os.path.join(d, f['stem'] + '.C'); files[p] = f
            open(p, 'w', encoding='latin1').write(head + re.sub(r'\bg_[0-9A-F]{4}\b', lambda m: swap.get(m.group(0), m.group(0)), body))
        res = s.judge(list(files)); ok = [p for p in files if res[p][0]]
        by = {k: sum(res[p][1].startswith(k) for p in files) for k in ('match', 'verify')}
        json.dump(dict(tried=len(files), accepted=len(ok), match=by['match'], verify=by['verify'], none=none), open(os.path.join(s.out, 'control.json'), 'w'))
        print(f'control: {len(files)} sources with two globals exchanged: {by["match"]} refused by match.py, {by["verify"]} by verify.py, {len(ok)} accepted; {none} matching functions have no two globals of one type')
        if ok: sys.exit('control: accepted: ' + ' '.join(os.path.basename(p) for p in ok))

    # ---------------------------------------------------------------- report
    def step_report(s):
        fns = s.load(); size = lambda L: sum(f['end'] - f['start'] for f in L); tot = max(1, size(fns))
        A = [f for f in fns if f.get('match')]; B = [f for f in fns if (f.get('permuted') or {}).get('match')]
        near = [f for f in fns if f['score'] is not None and f not in A and f not in B]
        bad = [f for f in fns if f['variant'] and f['score'] is None]; none = [f for f in fns if not f['variant']]
        rows = [('match, the draft alone', A), ('match, after the permuter', B), ('compile, no match', near), ('do not compile', bad), ('no draft', none)]
        L = [f'# Drafts of {s.cfg.raw["project"]["name"]}', '', '| result | functions | bytes | share |', '|---|---|---|---|']
        L += [f'| {n} | {len(x)} | {size(x)} | {100 * size(x) / tot:.1f}% |' for n, x in rows] + [f'| all | {len(fns)} | {size(fns)} | 100% |', '']
        L += ['Rules: ' + (', '.join(s.rules) or 'none'), '']
        c = os.path.join(s.out, 'control.json')
        if os.path.exists(c): c = json.load(open(c)); L += [f"Control: {c['tried']} matching sources with two globals exchanged, {c['match']} refused by match.py, {c['verify']} by verify.py, {c['accepted']} accepted.", '']
        L += ['| function | module | bytes | result | bytes that differ | why |', '|---|---|---|---|---|---|']
        for f in fns:
            q = f.get('permuted') or {}
            what = 'match' if f in A else 'match (permuter)' if f in B else 'near' if f in near else 'does not compile' if f in bad else 'no draft'
            d = '' if f['score'] is None else f['score'] if not q or f in A else f"{f['score']} -> {q['score']}"
            L.append(f"| {f['name']} | {f['module']} | {f['end'] - f['start']} | {what} | {d} | {f['why'] or ''} |")
        open(os.path.join(s.out, 'report.md'), 'w').write('\n'.join(L) + '\n')
        print('\n'.join(L[2:9])); print('report: ' + os.path.relpath(os.path.join(s.out, 'report.md'), s.r.root))

    def summary(s, fns, what, key):
        size = lambda L: sum(f['end'] - f['start'] for f in L)
        ok = [f for f in fns if f.get(key)]
        print(f'{what}: {len(ok)} of {len(fns)} functions match ({size(ok)} of {size(fns)} bytes, {100 * size(ok) / max(1, size(fns)):.1f}%)')
        for f in fns:
            if f['score'] == 0 and not f['match']: print(f"  score 0 and no match: {f['name']}: {f['judge']}")


def main(argv):
    path, a = config.pop_config(argv)
    rules = clift.RULES; only = None; steps = []
    while a:
        x = a.pop(0)
        if x == '--rules':
            v = a.pop(0); rules = tuple(t for t in v.split(',') if t and t != 'none')
            bad = [t for t in rules if t not in clift.RULES]
            if bad: sys.exit(f'cdraft: no such rule: {", ".join(bad)}')
        elif x == '--only': only = set(a.pop(0).split(','))
        else: steps.append(x)
    D = Drafter(path, rules)
    for st in steps or ('find', 'draft', 'judge', 'permute', 'control', 'report'):
        f = getattr(D, 'step_' + st, None)
        if not f: sys.exit(f'cdraft: no step {st}')
        f(only) if st == 'draft' else f()


if __name__ == '__main__':
    main(sys.argv[1:])

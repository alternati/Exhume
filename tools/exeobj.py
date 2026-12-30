"""From a stripped Turbo C++ 1.01 EXE (small, medium, compact, large or huge model) to the objects it was linked from: one
OBJ for each module found, with the module's functions, data, fixups and names, as a decompiler
that works from objects wants them (tools/exe2c.py joins the two).

    python3 tools/exeobj.py [--config PATH] [--no-listing] [--out DIR]

It reads [binary] exe, whose start-up says the memory model, [toolchain] c_opts and the toolchain's libraries and
headers; [binary] listing (IDA's) and dgroup_para when the project gives them, and nothing else.
Written into DIR (default <build>/objects, deleted first):

    objects/M<start>.OBJ a module: _TEXT, _DATA, _BSS, their publics, externs and fixups
    objects/M<start>.strings  the offsets in its _DATA where a string surely begins, one per line
    objects/M<start>.constants  the same of the 8087's constants, each with its size
    limits.tsv           where each file begins: the functions it could begin with, whether that is shown, likely
                         or only tried, and by what; and where another could begin that nothing shows
    data.tsv             what each file has in _DATA and _BSS, in its order: where its parts begin and end and how
                         sure that is, sizes, names, and which of them another file uses
    modules.tsv          module, first and last byte in _TEXT, _DATA and _BSS, the switches its code
                         shows, and between which functions each of its limits could also lie
    functions.tsv        module, start, end, name, switches, note
    names.tsv            every name given: address, how many instructions hold it, what it is
    doubts.tsv           each value that could be an address or a number, a string or a variable:
                         where it is, what it was taken for, and why
    summary.json         the counts of all these

What a stripped EXE still says, and what is made of it:

functions   mapsmall.py's (a descent from the entry through calls and the compiler's switches, `push bp;
            mov bp,sp`), the listing's procs, and what stands behind a function of the compiler: it leaves no
            byte between two. The exit code is a function's own, also when nothing in it comes there.
library     mapsmall.py's modules. A library module names the functions it calls and the variables
            it uses: at each such place of the EXE is the address, so they have their names.
addresses   a relocation marks a segment, never an offset. The offset of a direct operand is an
            address. So is a constant the compiler wrote as a word though it fits in a byte: with
            no fixup it writes the byte. In far data an address goes with DS (`push ds; mov ax,X;
            push ax`). In near data it is seen by its use: what the constant is loaded into is
            used as a pointer, or passed where the callee, or the toolchain's header, has one, and
            when that does not tell, by where the value goes in the whole program (typeflow.py).
floats      tcfloat.py: the emulator's interrupts back to the 8087's instructions, and the constants.
strings     the compiler puts a file's strings after all its initialised variables, end to end, in
            the order the file has them. So strings come in the order of the functions using them,
            and a variable between two strings means two files.
modules     besides that: a switch is a file's, so two functions that show different ones are of two
            files. What the data shows is filecuts.py's.

Names: _sub_1XXXX and _g_XXXX (capitals and no underscore for a pascal function), the library's own
where it is the library's. A string has no name, nor have the values a local array begins with.

In medium, large and huge each file has a code segment, and what follows from that is in farcode.py; in huge each
has a data segment too: hugedata.py.

Limits: no tiny model. In small and compact two files side by side with the same switches, no
strings and no variable between them are taken for one: limits.tsv says where that can be."""
import bisect, glob, json, os, re, shutil, struct, sys
from collections import Counter, defaultdict
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, here)
import functools
import ovlflat
import config, omf, fixups as omffix, rebuild, tcfloat, filecuts, filedata, libplace, rulebook, compiled, joins, reltable
from rulebook import N
from farcode import FarCode
from hugedata import HugeData
from handcode import HandCode
from cfunc import Fn, NotRead, WORD
import objwrite
from iced_x86 import CpuidFeature, Decoder, Code, FlowControl, Mnemonic as M, OpKind, Register as R

FC = FlowControl
BRANCH = (FC.CONDITIONAL_BRANCH, FC.UNCONDITIONAL_BRANCH)
IMM16 = (OpKind.IMMEDIATE16,)
SWITCHES = ('N', 'k', 'G', 'O', 'Z', '1', 'Y', 'y')     # -N; k: -k-; the rest as they are written. 1, Y and y only where the code shows them
RULES = ('float', 'constants', 'odd', 'pool', 'gaps', 'use', 'headers', 'data', 'pairs', 'records', 'lonely', 'flow', 'words', 'zeta', 'before', 'letters', 'empty', 'proof', 'cases', 'stack', 'cuts', 'pads', 'joined', 'sides', 'after', 'parts', 'places', 'bare', 'dxbx', 'settle', 'tail', 'listed', 'unused', 'blocks', 'emulator', 'inside', 'called', 'held', 'firm', 'agree', 'argv', 'relocs', 'between', *rulebook.MORE)


def w16(b, a): return struct.unpack_from('<H', b, a)[0]


# a setting that is tried: (-G, -O, -Z), and a fourth, True, with line numbers (-y), which show only with -O (joins.py)
def setting(sw): return (sw['G'], sw['O'], sw['Z']) + (True,) * bool(sw['O'] and sw.get('y'))
def switched(c): return {**dict(zip('GOZ', c)), 'y': len(c) > 3}


class Ref:
    """a word of the EXE that is an address (or may be): at (image offset), val, space ('data',
    'code', 'seg', 'num'), form, sure, why, fn (start of its function, None in data), ip"""
    __slots__ = ('at', 'val', 'space', 'form', 'sure', 'why', 'fn', 'ip', 'size', 'name', 'add', 'loc')

    def __init__(s, at, val, space, form, sure, why, fn=None, ip=None, size=0, name=None, add=0, loc=1):
        s.at, s.val, s.space, s.form, s.sure, s.why, s.fn, s.ip, s.size = at, val, space, form, sure, why, fn, ip, size
        s.name, s.add, s.loc = name, add, loc


class Function:
    __slots__ = ('start', 'end', 'name', 'fn', 'note', 'framed', 'code', 'code_end', 'pascal', 'sw', 'signs', 'hint', 'module', 'joins')

    def __init__(s, start, end, fn, note, framed):
        s.start, s.end, s.fn, s.note, s.framed = start, end, fn, note, framed
        s.code, s.code_end, s.pascal, s.sw, s.signs, s.hint, s.module, s.name, s.joins = [], end, 0, {}, {}, {}, None, None, 0


class Module:
    __slots__ = ('name', 'fns', 'start', 'end', 'data', 'bss', 'sw', 'open', 'against', 'early', 'why', 'range', 'ties', 'leans', 'apart', 'row', 'sure', 'likely')

    def __init__(s, fns):
        s.fns = fns; s.start, s.end = fns[0].start, fns[-1].end; s.name = f'M{s.start:04X}'
        s.data = s.bss = (0, 0); s.sw = {}; s.open = []; s.against = []; s.early = None; s.why = ''; s.range = None; s.ties = []; s.leans = []; s.apart = []; s.row = None; s.sure = {}; s.likely = {}


def seen_model(cfg):
    """the memory model's letter, from the start-up module the image begins with: TLINK is given C0x.OBJ first, each model has
    its own, and its code is in the EXE as it is in the object but for the fixups. None if it is none of the toolchain's"""
    e = cfg.exe; img = e[w16(e, 8) * 16:]; got = []
    for d in (os.path.join(cfg.home, 'LIB'), cfg.home):
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else ():
            if not re.fullmatch(r'C0[TSCMLH]\.OBJ', f.upper()): continue
            m = omf.module_masked(open(os.path.join(d, f), 'rb').read()); k = max(m[2], key=lambda k: len(m[2][k])); code, mask = bytes(m[2][k]), m[3][k]
            if len(img) >= len(code) and all(x or a == b for a, b, x in zip(img, code, mask)): got.append(f[2].lower())
    return got[0] if len(set(got)) == 1 else None


@functools.lru_cache(8)
def library_code(r, e):
    """where in the image of an EXE with overlays the library's own segments of code begin, which the linker lays behind the
    files': the overlay manager's _OVRTEXT_, or the emulator's when it was linked first. By their bytes, at the beginning of a
    segment of the linker's table; None if there is none"""
    f = ovlflat.facts(e)
    if not f: return None
    rows = sorted({p * 16 + st for p, en, flags, st in f[2] if flags == 1 and en - st >= N['emulator_bytes']}); out = []
    for lib in ('OVERLAY.LIB', 'EMU.LIB', 'FP87.LIB'):
        try: d = open(r.lib_file(lib), 'rb').read()
        except (OSError, SystemExit): continue
        for name, segs, blocks, masks, end in omf.lib_modules(d):
            for k in blocks:
                code, mask = bytes(blocks[k]), masks[k]
                if len(code) < N['emulator_bytes'] or segs[k - 1][0] == '_TEXT': continue
                out += [a for a in rows if all(m or x == y for x, y, m in zip(code[:N['emulator_bytes']], e[f[0] + a:], mask))]
    return min(out, default=None)


class Program(FarCode, HugeData, HandCode):
    def __init__(s, path, out=None, listing=True, rules=RULES, before=None):
        s.r = rebuild.Rebuild(path); s.cfg = s.r.cfg; s.rules = rules; s.init_args = (path, out, listing, rules)
        # an EXE with overlays is read as the program it is without them (ovlflat). The configuration is one for its path: it
        # keeps the EXE as it was, and every tool gets the other
        if not hasattr(s.cfg, 'whole'): s.cfg.whole = s.cfg.exe; s.cfg.whole_path = s.cfg.exe_path
        fl = ovlflat.flat(s.cfg.whole, before, library_code(s.r, s.cfg.whole)) if 'overlays' in rules and 'overlaid' in rules else None; s.flat = fl[1] if fl else None; s.source = None      # objasm.Assembly: the assembler of what the link would copy
        s.out = os.path.abspath(out) if out else os.path.join(s.r.root, s.cfg.build, 'objects')
        if fl:
            p = os.path.join(s.out, 'FLAT.EXE')           # (load() writes it)
            s.cfg._exe = fl[0]; s.cfg.exe_path = p; s.cfg.raw['binary']['exe'] = p
        else: s.cfg._exe = s.cfg.whole; s.cfg.exe_path = s.cfg.whole_path; s.cfg.raw['binary']['exe'] = s.cfg.whole_path
        if getattr(s.cfg, 'found_dgroup', False): s.cfg.dgroup_para = None; s.cfg.raw.get('binary', {}).pop('dgroup_para', None)      # (found in the EXE that was read then)
        s.r.out = s.out; s.r.dcfg_path = os.path.join(s.out, 'exhume.toml')
        s.use_listing = listing and bool(s.cfg.raw.get('binary', {}).get('listing')) and os.path.exists(s.cfg.listing or '')
        m = re.search(r'-m([tsmclh])', s.cfg.c_opts); s.model = m.group(1) if m else 's'; seen = seen_model(s.cfg) if 'model' in s.rules else None; s.told = None
        if seen and seen != s.model:              # the EXE says it: the compiles and the libraries are that model's
            s.told = s.model if m else ''; s.model = seen; print(f'exeobj: the EXE begins with the start-up of model {seen}: ' + (f'-m{s.told} of the configuration is not followed' if m else 'the configuration names none'), file=sys.stderr); s.cfg.c_opts = (re.sub(r'-m[tsmclh]', '', s.cfg.c_opts) + ' -m' + seen).strip()
        if s.model not in 'scml' + 'h' * ('huge' in rules): sys.exit(f'exeobj: the {s.model} model is not handled: ' + ('small, compact, medium, large and huge only' if 'huge' in rules else 'small, compact, medium and large only'))
        s.far_data = s.model in 'clh'; s.far_code = s.model in 'mlh'; s.huge = s.model == 'h'
        s.doubts = []; s.trial = {}; s.firm = set(); s.new = {}
        s.ovl = ovlflat.stubs(s.cfg.whole) if 'overlays' in s.rules else []

    # ================================================================ the EXE and the library
    def load(s, fresh=True):
        if fresh and os.path.exists(s.out): shutil.rmtree(s.out)
        os.makedirs(s.out, exist_ok=True)
        if s.flat: open(s.cfg.exe_path, 'wb').write(s.cfg.exe)
        if s.cfg.dgroup_para is None: s.find_dgroup()
        s.r.write_config(); s.r.exe_facts()
        s.image = s.r.image; s.dg = s.r.dgroup * 16; s.rel = s.r.rel; s.table = reltable.Table(s)
        # the segments a relocation names above _TEXT: _TEXT ends at the first
        s.text_end = s.r.seg_end(0); s.marks = s.find_marks(); s.find_segments(); s.data_segments(); s.restore(); s.map()
        s.base = 0x10000; s.procs = {}
        if s.use_listing:
            import listing
            s.lst = listing.walk(config.Config(s.r.dcfg_path)); s.base = s.lst.base; s.procs = s.lst.procs
        s.library(); s.table.ordered(s); s.headers()

    def restore(s):
        """the instructions of the 8087 as the compiler wrote them; s.fp {place: name}: their fixups"""
        s.fp = {}; end = s.text_end
        if 'float' not in s.rules: return
        seeds = [0] + [m.start() for m in re.finditer(b'\x55\x8b\xec', s.image[:end])]
        old = s.image; s.image, s.fp = tcfloat.restore(s.image, seeds, end, s.near, s.origin if 'cases' in s.rules else None)
        # linked with FP87.LIB the bytes are the compiler's own; verify.py has to know which it was
        own = sum(s.image[a:a + 2] == old[a:a + 2] for a in s.fp)
        if 'ownfpu' in s.rules and own * N['fpu_share'] > len(s.fp) and 'fpu' not in s.cfg.raw.get('toolchain', {}): s.cfg.raw['toolchain']['fpu'] = '8087'; s.r.write_config()

    def map(s):
        """mapsmall.py's functions and library modules, from the EXE as the compiler wrote its code:
        what the emulator's interrupts leave of an instruction reads as another"""
        how = ('--model', s.model) + (() if 'switchcalls' in s.rules else ('--no-switches',))
        if not s.fp: s.r.tool('mapsmall.py', *how); return
        e = s.cfg.exe; old = s.r.dcfg_path; exe = os.path.join(s.out, 'map', 'WAIT.EXE'); toml = os.path.join(s.out, 'map', 'exhume.toml')
        open(exe, 'wb').write(e[:s.r.hdr] + s.image + e[s.r.hdr + len(s.image):])
        c = open(old).read(); was = 'exe = ' + json.dumps(json.loads(re.search(r'^exe = (.*)$', c, re.M).group(1)))
        open(toml, 'w').write(c.replace(was, 'exe = ' + json.dumps(exe))); s.r.dcfg_path = toml
        try: s.r.tool('mapsmall.py', *how)
        finally: s.r.dcfg_path = old

    def find_dgroup(s):
        """C0 begins with `mov dx,DGROUP`"""
        e = s.cfg.exe; hdr = w16(e, 8) * 16; ent = hdr + (w16(e, 0x16) * 16 + w16(e, 0x14) & 0xFFFFF)
        if e[ent] != 0xBA: sys.exit('exeobj: the entry is not C0\'s: give [binary] dgroup_para')
        s.cfg.dgroup_para = w16(e, ent + 1); s.cfg.raw.setdefault('binary', {})['dgroup_para'] = s.cfg.dgroup_para; s.cfg.found_dgroup = True

    def place(s, off, what, objb):
        """a library module whose code is at off: its publics' and externs' addresses"""
        o = omffix.fixups(objb)
        ci = next(i for i, g in enumerate(o['segs']) if g and s.cfg.is_code_class(g[1]) and g[2])
        size = o['segs'][ci][2]; bases = defaultdict(Counter); code = {}; data = {}
        for n, (sg, a) in o['pubs'].items():
            if sg == ci: code.setdefault(off + a, []).append(n)
        for f in o['fixups']:
            if f['seg'] == ci and f['loc'] == 2 and f['target'][0] == 2: s.libseg.setdefault(o['ext'][f['target'][1]], w16(s.image, off + f['off']))       # the paragraph of something far
            if f['seg'] == ci and f['loc'] == 3 and f['target'][0] == 2 and s.far_code:
                a = off + f['off']; code.setdefault((w16(s.image, a + 2) * 16 + w16(s.image, a) - w16(o['data'][ci], f['off']) - f['disp']), []).append(o['ext'][f['target'][1]]); continue
            if f['seg'] != ci or f['loc'] not in (1, 5): continue
            at = off + f['off']; held = w16(o['data'][ci], f['off']); v = w16(s.image, at); m, t = f['target']
            if not f['rel']: v = (v + f['off'] + 2 + off) & 0xFFFF
            v = (v - held - f['disp']) & 0xFFFF
            if m == 2:
                near = f['frame'] and f['frame'][0] == 1 and o['groups'][f['frame'][1]][0] == 'DGROUP'          # through the group of the data (the overlay manager has one of its own)
                if f['rel'] and near: data.setdefault(v, o['ext'][t])
                elif f['rel']: s.loose.append((v, o['ext'][t]))    # the start-up's `mov di,_stklen` is through no group
                elif not f['rel']: code.setdefault(v, []).append(o['ext'][t])
            elif m == 0 and f['rel']: bases[t][v] += 1
        segs = {}
        for t, c in bases.items():
            name, cls, n = o['segs'][t]; b = c.most_common(1)[0][0]; segs[name] = (b, n)
            if not s.cfg.is_code_class(cls):
                for p, (sg, a) in o['pubs'].items():
                    if sg == t: data[b + a] = p
        s.libmods[off] = (size, what, segs, o)
        for a, ns in code.items():
            for n in ns: s.libcode.setdefault(a, set()).add(n)
        for a, n in data.items(): s.libdata.setdefault(a, n)
        for n, (sg, a) in o['pubs'].items(): s.libpubs.add(n)
        return code

    def library(s):
        s.libmods = {}; s.libcode = {}; s.libdata = {}; s.libpubs = set(); s.loose = []; s.libseg = {}; s.only_data = []
        end = s.segments[1][0] if s.far_code and len(s.segments) > 1 else s.text_end
        found = libplace.found(s); s.more_libs = [x for x in dict.fromkeys(m[2].split(':')[0] for m in found) if x in libplace.others(s)]
        if 'within' in s.rules and s.far_code and len(s.segments) > 1 and s.segments[1][1] not in s.unseen:
            # a module of the library is there whole: what looks like the first file's first instruction inside the last one is its
            last = next((a + n for a, n, _, _ in found if a < end < a + n), 0)
            if last and last <= s.segments[1][1] * 16 + 16 and not any(end <= a < last for a in s.called): s.begins_behind(1, last); end = s.segments[1][0]
        for off, size, what, objb in found:
            if off + size <= end or not s.far_code or what.startswith('OVERLAY.LIB:'): s.place(off, what, objb)
            elif 'uncalled' in s.rules and len(s.segments) > 1 and s.segments[1][1] in s.unseen and off + size < end + 16:
                # nothing shows the first file's first function: the file begins where the library's last module ends
                s.place(off, what, objb); end = off + size; s.segments[1] = end, s.segments[1][1]
        for off, size, what, objb in libplace.gaps(s):
            s.place(off, what, objb)
            if s.far_code and len(s.segments) > 1 and off + size > s.segments[1][0]: s.segments[1] = off + size, s.segments[1][1]
        if 0 not in s.libmods: sys.exit(f'exeobj: the start-up module is not found whole at the beginning of the image: something names a segment inside it, at {s.r.seg_end(0) >> 4:04X}, or the EXE was changed there')
        s.found_by = {'mapsmall': len(s.libmods)}
        # the variables every module of the C and mathematics libraries defines
        holds = {}; s.manager = set()
        for lib in [f'C{s.model.upper()}.LIB', f'MATH{s.model.upper()}.LIB'] + s.more_libs:
            d = open(s.r.lib_file(lib), 'rb').read(); page = w16(d, 1) + 3; p = page
            while p < len(d) and d[p] == 0x80:
                name, segs, data, mask, end = omf.module_masked(d, p); objb = d[p:end]
                pubs = omf.publics(objb)
                if lib.upper() == 'OVERLAY.LIB': s.manager |= set(pubs)
                for n, (sg, a) in pubs.items():
                    if sg and segs[sg - 1][0] in ('_DATA', '_BSS'): holds.setdefault(n, (a, segs[sg - 1][2], sg, pubs, data.get(sg), mask.get(sg)))
                p = ((end + page - 1) // page) * page
        s.holds = holds
        for v, n in s.loose:
            # (in huge what the library takes from another module has its own segment there: a variable that the program defines for it)
            if s.huge and s.libseg.get(n) in s.data_paras - {s.r.dgroup}: s.libdata.setdefault((s.libseg[n] - s.r.dgroup) * 16 + v, n)
            elif n in holds: s.libdata.setdefault(v, n)
        # an address with several names: the one the compiler calls a helper by (N_ in near code),
        # then the shortest
        helper = 'F_' if s.far_code else 'N_'
        def key(n): return (not n.startswith(helper), not n.endswith('@'), len(n), n)
        s.lib = {a: min(ns, key=key) for a, ns in s.libcode.items()}
        s.libspans = sorted((a, a + v[0]) for a, v in s.libmods.items())
        # the library's variables: a name one module uses gives the place of the module that defines
        # it, and so of the others there; what lies outside those has no name. A program can define one of a
        # module's variables itself (`_fmode`), and then what is beside it is not the module's: its bytes tell
        s.ranges = []
        for v, n in sorted(s.libdata.items()):
            if n not in holds: continue
            a, size, sg, pubs, data, mask = holds[n]; b = v - a
            if data and not libplace.same(s.image[s.dg + b:s.dg + b + len(data)], data, mask): continue
            if (b, b + size) in s.ranges: continue
            s.ranges.append((b, b + size))
            for p, (g, o) in pubs.items():
                if g == sg: s.libdata.setdefault(b + o, p)
        # a module that has only data, and that only the program asked for (`isalpha` reads `_ctype`): by its bytes
        for n, b, pubs in libplace.data_modules(s):
            s.libpubs |= set(pubs); s.only_data.append(n); s.ranges.append((b, b + holds[n][1]))
            for p, (g, o) in pubs.items(): s.libdata.setdefault(b + o, p)
        for off, (_, _, segs, o) in s.libmods.items():
            s.ranges += [(b, b + n) for g, (b, n) in segs.items() if g in ('_DATA', '_BSS') and n]
        s.regions()

    def regions(s):
        """DGROUP: C0's data, the C files' _DATA, the library's, _BSS. C0 names the last two's limits"""
        c0 = s.libmods[0]; segs = c0[3]['segs']
        # (its _DATA is DGROUP's first segment, and at its start: but for a program with overlays in a model of near data, where the
        # linker lays it right behind the last stub, at the next multiple of four, and DGROUP begins in the paragraph that holds
        # it: C0's own references say where it is)
        s.c0_data = (c0[2].get('_DATA', (0, 0))[0] or 0 if 'overlays' in s.rules else 0) + next(g[2] for g in segs if g and g[0] == '_DATA')
        s.bss_start = c0[2].get('_BSS', (None, 0))[0]
        s.bss_end = c0[2].get('_BSSEND', (None, 0))[0]
        img_end = len(s.image) - s.dg
        if s.bss_start is None: s.bss_start = img_end
        if s.bss_end is None: s.bss_end = 0x10000
        lib = [(off, v) for off, v in sorted(s.libmods.items()) if off]
        d = [v[2]['_DATA'][0] for _, v in lib if v[2].get('_DATA', (0, 0))[1]]
        b = [v[2]['_BSS'][0] for _, v in lib if v[2].get('_BSS', (0, 0))[1]]
        # the linker lays every segment in the order of the modules: one whose data is out of the order of the code disagrees with the rest
        if 'agree' in s.rules: d, b = libplace.rising(d), libplace.rising(b)
        # a base outside its segment is of a module that only looks like the library's
        s.lib_data = min((x for x in d if s.c0_data <= x < s.bss_start), default=s.bss_start)
        s.lib_bss = min((x for x in b if s.bss_start <= x < s.bss_end), default=s.bss_end)
        s.data_end = min(s.bss_start, img_end)
        # the linker lays the common variables (COMDEF) that are near in a segment of its own, _COMDEF_, of class BSS and so behind
        # every module's _BSS, word-aligned, and _BSSEND follows it: what the library's _BSS leave before _BSSEND is theirs
        # (a module's _BSS is word-aligned too, so the library's end where its first _BSS is plus each one's length made even; a
        # module with no code, that the link pulls by a name, has its _BSS there as well: SIGDATA's)
        lo = s.lib_bss + sum(n + 1 & ~1 for n in libplace.bss_lengths(s)); s.common = (lo, s.bss_end) if 'common' in s.rules and lo < s.bss_end < 0x10000 else (s.bss_end, s.bss_end)
        # a module that has only data can be the first of the library's (GLOAD): one of its variables, which another
        # module names, says where it is, and its bytes that it is the module's and not the program's own
        for v, n in sorted(s.libdata.items(), reverse=True) if 'gload' in s.rules else ():
            a, size, sg, pubs, data, mask = s.holds.get(n) or (0, 0, 0, 0, 0, 0); b = v - a
            if data and s.c0_data <= b < s.lib_data == b + size + (b + size & 1) and libplace.same(s.image[s.dg + b:s.dg + b + size], data, mask): s.lib_data = b
        # the overlay manager's modules that have only data (OVRDATA, OVRBUFF) are where its code names them, and the first of the library's
        # when it was linked first: whatever filler comes behind them (the emulator's data begin at a paragraph)
        if s.ovl:
            for v, n in s.libdata.items():
                if n not in s.manager or n not in s.holds: continue
                a, size, sg, pubs, data, mask = s.holds[n]; b = v - a
                if data and s.c0_data <= b < s.lib_data and libplace.same(s.image[s.dg + b:s.dg + b + size], data, mask): s.lib_data = b
        s.loose_objects(); s.files_data()
        s.ds = bytes(s.image[s.dg:s.dg + (len(s.image) if s.huge else min(0x10000, len(s.image) - s.dg))]).ljust(max(0x10000, s.lib_data + 16 if s.huge else 0), b'\0')

    def loose_objects(s):
        """the toolchain's objects that are in no library and that the program was linked with (libplace.loose): what
        they have is not the program's when it lies at an end of its _DATA. s.linked_objs: [(file, first of all?)]"""
        s.linked_objs = []
        for name, b, n, o in libplace.loose(s):
            s.libpubs |= set(o['pubs']); first = b == s.c0_data + (s.c0_data & 1); s.linked_objs.append((name, first))
            if first: s.c0_data = b + n
            elif b + n + (n & 1) == s.lib_data: s.lib_data = b

    def user_data(s, v): return s.c0_data <= v < s.lib_data
    def user_bss(s, v): return s.bss_start <= v < s.lib_bss
    def mine(s, v): return s.user_data(v) or s.user_bss(v)
    def lib_place(s, v):
        """(name, offset in it) of an address in the library's data, or None"""
        if s.mine(v): return None
        if s.common[0] <= v < s.common[1]: return f'_g_{v:04X}', 0          # each place that is named is a common variable: they lie end to end
        r = next(((x, y) for x, y in s.ranges if x <= v < y), (v, v + 1)); k = [a for a in s.libdata if r[0] <= a <= v]
        return (s.libdata[max(k)], v - max(k)) if k else None

    def headers(s):
        """s.proto {function: what each parameter is: 'ptr', 'fn' (of a function), 'num', 'long' (two
        words) or None}, s.gives {function: 'ptr'} from the prototypes of the toolchain's headers"""
        s.proto = {}; s.gives = {}; types = {}
        if 'headers' not in s.rules: return
        home = s.cfg.home; texts = []
        for d in (home, os.path.join(home, 'INCLUDE')):
            for f in sorted(glob.glob(os.path.join(d, '*.[Hh]'))):
                t = re.sub(r'/\*.*?\*/', ' ', open(f, encoding='latin1').read(), flags=re.S)
                texts.append(re.sub(r'\b(_Cdecl|_CType|cdecl|pascal|far|near|const|register|volatile)\b', ' ', re.sub(r'^[ \t]*#(?:.*\\\n)*.*$', '', t, flags=re.M)))
        def what(a):
            """a declaration without its declarator's name: what it makes"""
            a = a.strip(); w = re.findall(r'\w+', a)
            if re.search(r'\(\s*\*', a): return 'fn'
            if '*' in a or '[' in a: return 'ptr'
            known = next((types[x] for x in w if x in types), None)
            if known: return known
            if {'long', 'float'} & set(w) and 'double' not in w: return 'long'
            return 'num' if {'int', 'char', 'short', 'unsigned', 'signed'} & set(w) else None
        for t in texts:
            for m in re.finditer(r'\btypedef\s+([^;{}]+);', t):
                n = re.search(r'\(\s*\*\s*(\w+)\s*\)', m.group(1)) or re.search(r'(\w+)\s*$', m.group(1)); k = what(m.group(1))
                if n and k: types.setdefault(n.group(1), k)
        for t in texts:
            for m in re.finditer(r'\b(\w+)\s*\(', t):
                p = m.end(); depth = 1; cut = [p]
                while p < len(t) and depth and t[p] not in ';{}':
                    depth += {'(': 1, ')': -1}.get(t[p], 0)
                    if t[p] == ',' and depth == 1: cut.append(p + 1)
                    p += 1
                if depth or not re.match(r'\s*(\)\s*\([^;{}]*\)\s*)?;', t[p:p + 200]): continue
                cut.append(p); args = [t[x:y - 1].strip() for x, y in zip(cut, cut[1:])]; before = t[:m.start()][-60:]
                if re.search(r'\*\s*$', before): s.gives.setdefault(m.group(1), 'ptr') if not re.search(r'\(\s*\*\s*$', before) else None
                if args not in ([''], ['void']): s.proto.setdefault(m.group(1), [what(a) for a in args])

    def prototype(s, n): return s.proto.get(n.lstrip('_')) or s.proto.get(n[1:]) or ()
    def result(s, n): return s.gives.get(n.lstrip('_')) or s.gives.get(n[1:])
    def width(s, a): return 4 if a == 'long' or a == 'ptr' and s.far_data or a == 'fn' and s.far_code else 2

    # ================================================================ the functions
    def frame(s, a): return a in s.marks or a - 1 not in s.marks and s.image[a:a + 3] in (b'\x55\x8b\xec', b'\x55\x89\xe5') or s.image[a:a + 1] == b'\xc8'

    def read(s, a, b):
        """(Fn or None, why not)"""
        try: return Fn(s, a, b), None
        except NotRead as x: return None, str(x)
        except Exception as x: return None, f'{type(x).__name__}: {x}'

    def find(s):
        img = s.image; inlib = lambda a: any(x <= a < y for x, y in s.libspans)
        rows = [l.split('\t') for l in open(os.path.join(s.out, 'map', 'functions.tsv')) if l.strip() and l[0] != '#']
        starts = sorted(a for a in ({int(f[0], 16) for f in rows} | set(s.procs) if not s.far_code else s.seeds()) if a < s.text_end and not inlib(a))
        bounds = sorted(set(starts) | s.known_starts() | {x for x, _ in s.libspans} | {s.text_end})
        called = s.called | s.pointed if s.far_code else {int(x, 16) for f in rows for x in f[4].split()}
        def looks(a): return a in bounds and s.frame(a) and a not in called and not inlib(a) and a < s.text_end
        def clear(a):
            """an entry's bytes inside an instruction or a table of the function at a begin nothing: the compiler writes a function in one piece, its
            tables behind its code (cgdriver.c:62-66), and the linker one file behind the other"""
            k = bisect.bisect_right(bounds, a); n = k
            while n < len(bounds) and looks(bounds[n]): n += 1
            if 'within' not in s.rules or n == k or n == len(bounds): return
            f = s.read(a, bounds[n])[0]; at = [c for c in bounds[k:n] if f and c < f.last()]
            if not at or not (s.frame(a) or not compiled.why_not(s, f, set(starts))) or any(c in f.whole() for c in at): return
            for c in at:
                bounds.remove(c); known.discard(c)
                if c in starts: starts.remove(c)
                j = next((j for j, x in enumerate(s.segments) if j and x[0] == c), None) if s.far_code else None
                if j and f.last() < s.segments[j][1] * 16 + 16:
                    s.begins_behind(j, f.last()); b = s.segments[j][0]
                    if b not in bounds and s.frame(b): bisect.insort(bounds, b)
        known = set(starts)
        for a in list(starts):
            if a in starts: clear(a)
        # a start without a frame that the code before it runs or jumps into is a label
        for a in list(starts):
            if a not in starts or not s.frame(a) or 'labels' not in s.rules: continue
            while True:
                nxt = bounds[bisect.bisect_right(bounds, a)]
                if nxt not in starts or s.frame(nxt): break
                f, why = s.read(a, nxt)
                if f or 'leaves the function' not in why: break
                bounds.remove(nxt); starts.remove(nxt)
        got = {}
        def add(a):
            nxt = s.before_next(a, bounds[bisect.bisect_right(bounds, a)]); f, why = s.read(a, nxt)
            out = compiled.behind_exit(s, f, nxt) if f and 'exitcode' in s.rules else None
            got[a] = Function(a, max(f.last(), out or 0) if f else nxt, f, why, s.frame(a)); return got[a], nxt
        def ours(f): return f.framed or not compiled.why_not(s, f.fn, known)
        new = 0; known = set(starts)
        if 'uncalled' in s.rules and starts:
            # the first file's code follows the start-up's: what is there before the first function is one too
            a = s.code_begins(starts[0]); clear(a)
            if a < starts[0] and any(img[a:starts[0]]) and s.read(a, starts[0])[0]: bisect.insort(bounds, a); starts.insert(0, a); known.add(a)
        for a in starts:
            f, nxt = add(a)
            # what is left before the next function is a function too (nothing calls it by a direct
            # call, and it has no frame): the compiler leaves no byte between two
            while 'gaps' in s.rules and f.fn and f.end < nxt and (s.frame(a) or 'uncalled' in s.rules and ours(f)):
                if not any(img[f.end:nxt]): break
                clear(f.end); nxt = bounds[bisect.bisect_right(bounds, f.end)]
                g, why = s.read(f.end, nxt)
                if not g: break
                p = f.end; bisect.insort(bounds, p); f, nxt = add(p); new += 1
        s.found_by['gaps'] = new
        order = [got[a] for a in sorted(got)]; s.others = []
        # the compiler's: a frame, or code that shows nothing it does not write (compiled.py)
        keep = []
        # (what its paths reach has to be there read in order too: the compiler writes nothing but code in front of a function's tables)
        broken = lambda f: 'handmade' in s.rules and f.fn and not f.fn.ins.keys() <= f.fn.whole()
        for f in order: (keep if (f.framed or f.fn and ('frameless' not in s.rules or not compiled.why_not(s, f.fn, got))) and not broken(f) else s.others).append(f)
        if 'after' in s.rules and not s.far_code:
            # the linker lays the program's files first and what they need of the libraries behind them: a
            # function among the library's modules is a library's, though no module was found there
            b = s.library_start(keep); s.others += [f for f in keep if f.start >= b]; keep = [f for f in keep if f.start < b]
        s.fns = keep; s.at = {f.start: f for f in keep}
        if s.far_code: s.first_bytes(); s.bounds()
        for f in keep: s.sweep(f)
        for f in keep:
            f.name = f'SUB_{s.base + f.start:X}' if f.pascal else f'_sub_{s.base + f.start:X}'
            # the start-up code calls `_main`, and other modules what the program gives the library (`_matherr`): it has its name
            if 'called' in s.rules: f.name = next((n for n in sorted(s.libcode.get(f.start, ())) if n[0] == '_' and '@' not in n), f.name)
        s.fn_named = {f.name: f.start for f in keep}

    def code_begins(s, first):
        """where the program's code begins, before its first known function: the linker lays the files' code behind
        the start-up's; in large, where each has a segment, behind the library's, which shares the start-up's"""
        if not s.far_code: return s.libspans[0][1]
        end = max(b for a, b in s.libspans if a < first); return end if end >> 4 == s.segments[1][1] else first

    def library_start(s, fns):
        """where the program's own code ends: the library module with the fewest bytes of the other kind on
        either side (a function of the program can be equal to one of the library's)"""
        L = s.libspans[1:]; off = lambda k: sum(b - a for a, b in L[:k]) + sum(f.end - f.start for f in fns if f.start >= L[k][0])
        return L[min(range(len(L)), key=off)][0] if L else s.text_end

    def sweep(s, f):
        """every instruction of the function in order, the ones nothing reaches too (without -O the
        compiler leaves some)"""
        code = f.end
        if f.fn: code = min([f.fn.search[j][1] if j in f.fn.search else t for j, t in f.fn.tabat.items()] + [f.end])
        f.code_end = code; p = f.start; dec = []
        while p < code:
            d = Decoder(16, s.image[p:min(p + 16, code)], ip=p); i = d.decode()
            if i.code == Code.INVALID: break
            dec.append((i, d.get_constant_offsets(i))); p += i.len
        f.code = dec; s.ds_of(f); s.rebase(f)
        r = next((i for i, _ in reversed(dec) if i.flow_control == FC.RETURN), None)
        if r is not None and r.op_count and r.op0_kind == OpKind.IMMEDIATE16: f.pascal = r.immediate(0)

    # ================================================================ addresses and numbers
    def refs_of_code(s):
        s.refs = []; s.cls = {}; s.values = {}; s.stack = None; s.checks = set(); s.far_of = {}; s.seg_of = {}; s.far_segments()
        for f in s.fns:
            if f.fn: s.classes(f)
        if 'use' in s.rules: s.params()
        s.ins = {i.ip: i for f in s.fns for i, _ in f.code}
        for f in s.fns: s.fn_refs(f)
        # what a stack check compares SP with has one name for the compiler
        for f in s.fns:
            for i, c in f.code[:(N['stack_check'] + 5 * s.huge) if 'checked' in s.rules else 0]:            # (in huge DS and ES are loaded before)
                if i.mnemonic == M.CMP and i.op0_kind == OpKind.MEMORY and i.op1_kind == OpKind.REGISTER and i.op1_register == R.SP and i.memory_base == R.NONE:
                    s.libdata[i.memory_displacement] = '__stklen' if s.far_data else '___brklvl'             # cgexpr.c:828-834: by the data's model, not the code's
                    s.checks.add(i.ip)
                    if 'stack' in s.rules: s.stack = i.memory_displacement
                    break
        s.sure = {r.val for r in s.refs if r.space == 'data' and r.sure}
        for f, i, at, v, form in s.pending:
            if form == 'indexed': s.decide(f, i, at, v, form)
        s.sure |= {r.val for r in s.decided}
        for f, i, at, v, form in s.pending:
            if form != 'indexed': s.decide(f, i, at, v, form)
        s.refs += s.decided
        if 'flow' in s.rules:
            import typeflow
            typeflow.settle(s)
        if not s.far_data: s.chain()
        s.lonely()

    def in_ds(s, i):
        return i.memory_segment == R.DS and i.ip not in s.other_ds

    def fn_refs(s, f):
        img = s.image; add = s.refs.append; prev = []
        tables = {}
        if f.fn:
            for j, t in f.fn.tabat.items():
                for k, v in enumerate(f.fn.tables[j]): add(Ref(t + 2 * k, v, 'code', 'table', True, 'switch table', f.start))
                if j in f.fn.search: tables[f.fn.search[j][0]] = f.fn.search[j][1]
        half = s.halves_of(f); es = s.through_es(f); org = s.origin(f.start); far, _ = s.through_segments(f) if s.huge or 'farnear' in s.rules else ({}, 0)
        for n, (i, c) in enumerate(f.code):
            fc = i.flow_control
            if fc == FC.CALL and i.op0_kind == OpKind.NEAR_BRANCH16:
                add(Ref(i.ip + i.len - 2, s.near(i), 'code', 'call', True, 'call', f.start, i.ip)); continue
            if fc == FC.CALL and i.op0_kind == OpKind.FAR_BRANCH16 and (s.callee(i) in s.at or s.callee(i) in s.lib):
                add(Ref(i.ip + 1, s.callee(i), 'code', 'call', True, 'far call', f.start, i.ip, loc=3)); continue
            if fc == FC.CALL and i.op0_kind == OpKind.FAR_BRANCH16:
                add(Ref(i.ip + 1, i.far_branch_selector * 16 + i.far_branch16, 'far', 'call', True, 'far call', f.start, i.ip, loc=3, add=i.far_branch_selector)); continue
            if fc in BRANCH or i.mnemonic in (M.LOOP, M.JCXZ): continue
            if c.has_displacement and c.displacement_size == 2:
                at = i.ip + c.displacement_offset; v = i.memory_displacement if s.huge else i.memory_displacement & 0xFFFF; reg = (i.memory_base, i.memory_index)
                size = i.memory_size
                if at in s.rel: add(Ref(at, v, 'seg', 'seg', True, 'relocated', f.start, i.ip, loc=2))
                elif at in far:                      # another file's variable, or the library's, by its own segment (huge)
                    p, q = s.far_of[at] = far[at]; w = s.virtual(p, v); s.seg_of.setdefault(q, w)
                    add(Ref(at, w, 'data', 'direct' if reg == (R.NONE, R.NONE) else 'indexed', True, 'through its own segment', f.start, i.ip, s.msize(i)))
                elif at in es: add(Ref(at, v, 'fardata', 'operand', True, 'through the segment of a far variable', f.start, i.ip, s.msize(i), add=es[at]))
                elif i.memory_segment == R.CS: add(Ref(at, v + org, 'code', 'cs', i.ip in (f.fn.tabat if f.fn else ()) and i.ip not in f.fn.search, 'code segment operand', f.start, i.ip)) if not (f.fn and i.ip in f.fn.search) else None
                elif s.in_ds(i):
                    if reg == (R.NONE, R.NONE): add(Ref(at, v, 'data', 'direct', True, 'direct operand', f.start, i.ip, s.msize(i)))
                    elif R.BP in reg: pass
                    elif 'wide' in s.rules and (v < 0x80 or v >= 0xFF80): add(Ref(at, v, 'data', 'indexed', True, 'a word though it fits in a byte', f.start, i.ip, s.msize(i)))
                    elif s.far_data and 'fardx' in s.rules: add(Ref(at, v, 'data', 'indexed', True, 'index into DS: data is far', f.start, i.ip, s.msize(i)))
                    else: s.pending.append((f, n, at, v, 'indexed'))
            if c.has_immediate and c.immediate_size == 2:
                at = i.ip + c.immediate_offset; v = i.immediate(i.op_count - 1) & 0xFFFF
                if at in s.rel:
                    add(Ref(at, v, 'seg', 'seg', True, 'relocated', f.start, i.ip, loc=2))
                elif at in far:
                    p, q = s.far_of[at] = far[at]; w = s.virtual(p, v); s.seg_of.setdefault(q, w)
                    add(Ref(at, w, 'data', 'imm', True, 'the offset of a far address, beside its segment', f.start, i.ip))
                elif at in half: add(Ref(at, half[at] * 16 + v, 'code', 'imm', True, 'the offset of a far address', f.start, i.ip, add=half[at]) if half[at] not in s.far_vars else Ref(at, v, 'fardata', 'imm', True, 'the offset of a far address', f.start, i.ip, add=half[at]))
                elif i.ip in tables: add(Ref(at, v + org, 'code', 'table', True, 'search table', f.start, i.ip))
                elif s.far_code and org + v in s.at and s.with_ds(f, n, i, R.CS): add(Ref(at, org + v, 'code', 'imm', True, 'the offset of a function of the file: its segment is CS', f.start, i.ip))
                elif fc in (FC.RETURN,) or i.mnemonic in (M.ENTER,): pass
                elif i.op_count > 1 and i.op0_kind == OpKind.REGISTER and i.op0_register == R.SP: pass
                else: s.pending.append((f, n, at, s.within(f, v, i.ip), 'imm'))

    @staticmethod
    def msize(i):
        from iced_x86 import MemorySizeExt
        return 4 if i.mnemonic in (M.LES, M.LDS) else MemorySizeExt.size(i.memory_size)

    # -------- what registers, slots and parameters are used as
    def classes(s, f):
        """s.cls[(f, 'si')], [(f, bp slot)], [('g', address)]: the ways a value kept there is used:
        'ptr' (as a DS base, with no or a small displacement), 'num' (an index, arithmetic)"""
        for n, (i, c) in enumerate(f.code):
            if i.mnemonic == M.MOV and i.op0_kind == OpKind.REGISTER and i.op0_register in WORD and i.op1_kind == OpKind.MEMORY:
                k = s.slot(f, i)
                if k:
                    for u in s.track(f, n, i.op0_register): s.cls.setdefault(k, set()).add(u)
            for r in (i.memory_base, i.memory_index):
                if r in (R.SI, R.DI) and s.in_ds(i):
                    s.cls.setdefault((f.start, r), set()).add(s.through(i, c))

    def through(s, i, c):
        """what the base of a DS operand is: with no displacement or a byte's, a pointer; a word or
        more through it at any displacement too, since the index of an array of words is scaled"""
        if i.memory_index != R.NONE: return 'any' if s.msize(i) == 1 else 'ptr'      # [bx+si]: BX holds the scaled index
        if not (c.has_displacement and c.displacement_size == 2) or s.msize(i) != 1: return 'ptr'
        return 'any'

    def slot(s, f, i):
        """a name for the memory an instruction reads or writes: a BP slot or a global"""
        if i.memory_index != R.NONE: return None
        if i.memory_base == R.BP and i.memory_segment == R.SS: return (f.start, i.memory_displacement if i.memory_displacement < 0x8000 else i.memory_displacement - 0x10000)
        if i.memory_base == R.NONE and s.in_ds(i): return ('g', i.memory_displacement)
        return None

    def track(s, f, n, reg, depth=0):
        """how the value in reg after instruction n is used, as far as the code runs straight on:
        'ptr', 'num', 'fn' (called), ('slot', k), ('arg', call, position), ('ret', function)"""
        out = set(); regs = {reg}
        if reg in (R.SI, R.DI): out |= {('reg', f.start, reg)}
        for m in range(n + 1, min(n + 1 + N['track'], len(f.code))):
            i, c = f.code[m]; mn = i.mnemonic; fc = i.flow_control
            for r in list(regs):
                if i.memory_base == r or i.memory_index == r:
                    if s.in_ds(i) and i.op_count and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)): out.add(s.through(i, c))
            op = lambda k: i.op_register(k) if k < i.op_count and i.op_kind(k) == OpKind.REGISTER else None
            if mn == M.PUSH and op(0) in regs: out.add(s.argument(f, m))
            elif mn == M.MOV and op(1) in regs:
                if op(0) is not None:
                    regs.add(op(0))
                    if op(0) in (R.SI, R.DI): out.add(('reg', f.start, op(0)))
                else:
                    k = s.slot(f, i)
                    if k: out.add(('slot',) + k)
                continue
            elif mn in (M.MUL, M.IMUL, M.DIV, M.IDIV, M.AND, M.OR, M.XOR, M.SHL, M.SHR, M.SAR, M.NEG, M.NOT) and op(0) in regs:
                if not (mn in (M.OR, M.AND) and op(0) == op(1)): out.add('num'); regs.discard(op(0))
            elif fc == FC.INDIRECT_CALL and op(0) in regs: out.add('fn')
            elif mn == M.CWD and R.AX in regs: out.add('num')
            if fc == FC.RETURN and R.AX in regs: out.add(('ret', f.start)); break
            if fc in (FC.CALL, FC.INDIRECT_CALL): regs -= {R.AX, R.BX, R.CX, R.DX}
            elif op(0) in regs and mn in (M.MOV, M.LEA, M.POP) and op(1) not in regs: regs.discard(op(0))
            if not regs or fc in (FC.UNCONDITIONAL_BRANCH, FC.RETURN, FC.INDIRECT_BRANCH): break
        return out

    def argument(s, f, m):
        """which argument of which call the push at instruction m is: ('arg', target, byte offset),
        counting the words pushed after it up to the call"""
        k = 0; depth = 0
        for q in range(m + 1, min(m + 1 + N['argument'], len(f.code))):
            i, c = f.code[q]; fc = i.flow_control
            if i.mnemonic == M.PUSH and i.op0_register == R.CS and q + 1 < len(f.code) and f.code[q + 1][0].flow_control == FC.CALL: continue
            if i.mnemonic == M.PUSH: k += 2
            elif i.mnemonic == M.POP: k -= 2
            elif fc in (FC.CALL, FC.INDIRECT_CALL):
                n = s.dropped(f, q)
                if n is None: return 'any'
                if k < n or n == 0 and k == 0:
                    t = s.callee(i)
                    return ('arg', t, k)
                k -= n
            elif fc in (FC.UNCONDITIONAL_BRANCH, FC.RETURN): return 'any'
            if k < 0: return 'any'
        return 'any'

    def dropped(s, f, q):
        """bytes the caller drops after the call (or the callee, a pascal one)"""
        i = f.code[q][0]
        g = s.at.get(s.callee(i))
        if g and g.pascal: return g.pascal
        n = 0; p = q + 1
        while p < len(f.code):
            j = f.code[p][0]
            if j.mnemonic == M.INC and j.op0_kind == OpKind.REGISTER and j.op0_register == R.SP: n += 1
            elif j.mnemonic == M.POP and j.op0_kind == OpKind.REGISTER and j.op0_register == R.CX: n += 2
            elif j.mnemonic == M.ADD and j.op0_kind == OpKind.REGISTER and j.op0_register == R.SP: return n + (j.immediate(1) & 0xFFFF)
            elif j.flow_control == FC.UNCONDITIONAL_BRANCH and not n:
                p = next((k for k, (x, _) in enumerate(f.code) if x.ip == s.near(j)), len(f.code)); continue
            else: break
            p += 1
        return n

    def kind(s, u, seen=()):
        """a use, followed through slots and parameters: 'ptr', 'num', 'fn' or None"""
        if u in ('ptr', 'num', 'fn'): return u
        if u == 'any' or u in seen: return None
        seen = seen + (u,)
        if u[0] == 'arg':
            t, k = u[1], u[2]
            if t is None: return None
            n = s.lib.get(t)
            if n:
                q = 0
                for a in s.prototype(n): # the offset of each parameter: far pointers and longs shift it
                    if q == k: return 'num' if a == 'long' else a
                    if a is None: return None
                    q += s.width(a)
                return None
            g = s.at.get(t)
            if g is None or not g.fn: return None
            return s.uses((t, s.args_of(g) + k), seen)
        if u[0] == 'ret': return s.uses(u, seen)
        if u[0] == 'slot': return s.uses(u[1:], seen)
        if u[0] == 'reg': return s.uses((u[1], u[2]), seen)
        return None

    def uses(s, key, seen=()):
        ks = [s.kind(u, seen) for u in s.cls.get(key, ())]
        return 'ptr' if 'ptr' in ks else 'fn' if 'fn' in ks else 'num' if 'num' in ks else None

    def params(s):
        """a register variable a parameter is loaded into, and a call through memory"""
        for f in s.fns:
            if not f.fn: continue
            for n, (i, c) in enumerate(f.code):
                if i.flow_control == FC.INDIRECT_CALL and i.op0_kind == OpKind.MEMORY:
                    k = s.slot(f, i)
                    if k: s.cls.setdefault(k, set()).add('fn')
                if s.callee(i) in s.at:
                    q = n + 1                                  # past the instructions that drop the arguments
                    while q < len(f.code) and (f.code[q][0].op_count and f.code[q][0].op0_kind == OpKind.REGISTER and f.code[q][0].op0_register in (R.SP, R.CX) and f.code[q][0].mnemonic in (M.ADD, M.INC, M.POP)): q += 1
                    s.cls.setdefault(('ret', s.callee(i)), set()).update(s.track(f, q - 1, R.AX))
                if i.mnemonic == M.PUSH and i.op0_kind == OpKind.REGISTER and i.op0_register in (R.SI, R.DI):
                    s.cls.setdefault((f.start, i.op0_register), set()).add(s.argument(f, n))
                # a slot pushed as it is
                if i.mnemonic == M.PUSH and i.op0_kind == OpKind.MEMORY:
                    k = s.slot(f, i)
                    if k: s.cls.setdefault(k, set()).add(s.argument(f, n))

    # -------- the decision
    def text(s, v):
        """length of the C string at DS:v with its NUL, if it reads as text; else 0"""
        if not s.user_data(v): return 0
        e = s.ds.find(b'\0', v, s.lib_data)
        if e < 0: return 0
        t = s.ds[v:e]
        ok = sum(32 <= c < 127 or c in (7, 8, 9, 10, 11, 12, 13, 27) for c in t)
        return len(t) + 1 if ok == len(t) or len(t) >= N['text_long'] and ok >= len(t) * N['text_share'] and not any(c < 7 for c in t) else 0

    def inside_text(s, v):
        """is DS:v past the beginning of a text that something points to?"""
        if s.ds[v] == 0: return False
        a = s.ds.rfind(b'\0', 0, v) + 1
        return any(r.space == 'data' and r.form in ('imm', 'pointer') and a <= r.val < v and s.text(r.val) > 1 for r in s.refs + getattr(s, 'dref', []))

    @staticmethod
    def printable(c): return 32 <= c < 127 or c in (9, 10, 13)

    def with_ds(s, f, n, i, DS=R.DS):
        """is the constant of instruction n the offset of a far pointer whose segment is DS?"""
        if 'withds' not in s.rules and DS == R.DS: return False
        def ds(j):
            return j.op_count and any(j.op_kind(k) == OpKind.REGISTER and j.op_register(k) == DS for k in range(j.op_count)) and j.mnemonic in (M.PUSH, M.MOV) and not (s.huge and j.op0_kind == OpKind.REGISTER and j.op0_register == R.DS and j.mnemonic == M.MOV)
        C = f.code; J = lambda k: C[k][0] if 0 <= k < len(C) else None
        a, b = J(n - 1), J(n + 1)
        if b is not None and b.flow_control == FC.UNCONDITIONAL_BRANCH: b = next((x for x, _ in C if x.ip == s.near(b)), None)     # a tail the compiler shares
        if i.mnemonic == M.MOV and i.op0_kind == OpKind.MEMORY:
            # mov [x],imm; mov [x+2],ds
            after = []; q = n + 1
            for _ in range(5):                        # through a jump: the tail may be shared
                j = J(q)
                if j is None or j.flow_control not in (FC.NEXT, FC.UNCONDITIONAL_BRANCH): break
                if j.flow_control == FC.NEXT: after.append(j); q += 1
                else: q = next((k for k, (x, _) in enumerate(C) if x.ip == s.near(j)), len(C))
            for j in after[:2] + [J(n - 1)]:
                if j is not None and ds(j) and j.mnemonic == M.MOV and j.op0_kind == OpKind.MEMORY and j.memory_base == i.memory_base and j.memory_index == i.memory_index \
                        and (j.memory_displacement - i.memory_displacement) & 0xFFFF == 2: return True
            return False
        if i.mnemonic == M.CMP:
            for q in range(max(0, n - 4), n):
                j = J(q)
                if ds(j) and j.mnemonic == M.MOV: return True
            return False
        # in a register r: `push ds; mov r,X; push r`; `mov dx,ds; mov ax,X`; and after it `push ds;
        # push r`, `mov dx,ds`, or r and DS stored in two words side by side
        if i.op0_kind != OpKind.REGISTER or i.op0_register not in WORD: return False
        r = i.op0_register; reg = lambda j, k: j.op_register(k) if j is not None and k < j.op_count and j.op_kind(k) == OpKind.REGISTER else None
        if a is not None and ds(a) and reg(a, 0) is not None and (a.mnemonic == M.MOV or b is not None and b.mnemonic == M.PUSH and reg(b, 0) == r): return True
        stored = None
        for q in range(n + 1, min(n + 1 + N['ds_after'], len(C))):
            j, k = J(q), J(q + 1)
            if j.flow_control != FC.NEXT: break
            if ds(j) and j.mnemonic == M.PUSH: return k is not None and k.mnemonic == M.PUSH and reg(k, 0) == r
            if ds(j) and reg(j, 0) is not None: return q <= n + 2 and reg(j, 0) in (R.DX, R.CX)
            if j.mnemonic == M.MOV and j.op0_kind == OpKind.MEMORY and (reg(j, 1) == r or ds(j)):
                o = k if stored is None else stored
                for x in (o, k):
                    if x is not None and x.mnemonic == M.MOV and x.op0_kind == OpKind.MEMORY and {reg(j, 1), reg(x, 1)} == {r, DS} and x.memory_base == j.memory_base \
                            and abs(((x.memory_displacement - j.memory_displacement + 0x8000) & 0xFFFF) - 0x8000) == 2: return True
                if reg(j, 1) == r: return False
                stored = j
            if j.mnemonic == M.PUSH and reg(j, 0) == r or j.mnemonic in (M.MOV, M.POP, M.LEA) and reg(j, 0) == r: break
        return False

    def copied(s, f, n):
        """how many bytes the compiler's helper copies from the constant of instruction n: an
        initialised local array or structure is copied from its values, which have no name"""
        for q in range(n + 1, min(n + 1 + N['copied'], len(f.code))) if 'copies' in s.rules else ():
            i = f.code[q][0]
            if i.flow_control == FC.CALL and (s.lib.get(s.callee(i)) or '').endswith('SCOPY@'):
                j = f.code[q - 1][0]; return j.immediate(1) if j.mnemonic == M.MOV and j.op0_register == R.CX else 0
        return 0

    def decide(s, f, n, at, v, form):
        """is the word an address? A Ref, or a number (kept in doubts when it could be one)"""
        i, c = f.code[n]; ip = i.ip; add = lambda space, sure, why: s.decided.append(Ref(at, v, space, form, sure, why, f.start, ip, s.msize(i) if form == 'indexed' else 0))
        def doubt(what, why): s.doubts.append(dict(at=at, fn=f.start, val=v, kind='address or number', taken=what, why=why))
        data = s.mine(v) or s.lib_place(v) is not None and v < s.bss_end and v >= s.c0_data
        code = not s.far_code and (v in s.at or v in s.lib)          # far addresses of code have a segment beside them
        if form == 'indexed':
            r = i.memory_index if i.memory_index != R.NONE else i.memory_base; u = s.uses((f.start, r)) if r in (R.SI, R.DI) else None
            if r == R.BX: u = s.made(f, n)
            if u == 'ptr':
                if data: doubt('number', 'a member of what a pointer points to')
                return
            if not data or u != 'idx' and 'indexed' not in s.rules: return
            sure = u == 'idx'
            if not sure: doubt('address', 'an index into something: its base is not seen used as a pointer')
            add('data', sure, 'an index into an array' if sure else 'an index, taken for one into an array'); return
        word = i.op_count > 1 and i.mnemonic in (M.CMP, M.ADD, M.SUB) and not (i.op0_kind == OpKind.REGISTER and i.op0_register == R.AX) and (v - s.data_base(f, i.ip) & 0xFFFF < 0x80 or v - s.data_base(f, i.ip) & 0xFFFF >= 0xFF80)
        if word and 'wide' in s.rules: add('data', True, 'a word though it fits in a byte'); return
        if s.far_data and not data and 'before' in s.rules and s.c0_data <= v < s.bss_end and s.with_ds(f, n, i): add('data', True, 'the offset of a far pointer into DS, before what it is an index into'); return
        # in huge a file's offsets begin at 0, as numbers do: what tells one is DS beside it, which the compiler puts there. But for `p > &x`, which compares the offsets alone
        if s.huge and not s.with_ds(f, n, i):
            if data: doubt('number', 'compared, and no segment beside it' if i.mnemonic == M.CMP else 'small, and no segment beside it')        # (a `near` pointer has none: typeflow.py)
            return
        if not data and not code: return
        logic = i.mnemonic in (M.AND, M.OR, M.XOR, M.TEST, M.IMUL, M.ADC, M.SBB)
        if logic and 'logic' in s.rules: doubt('number', i.mnemonic and 'an operand of logic or of a long') if data and not s.far_data else None; return
        if data and s.copied(f, n): s.values[v] = max(s.values.get(v, 0), s.copied(f, n)); add('data', True, 'copied from'); return
        if data and s.far_data:
            if s.with_ds(f, n, i): add('data', True, 'the offset of a far pointer into DS'); return
        o = None
        if data and i.mnemonic == M.ADD and i.op0_kind == OpKind.REGISTER and 'use' in s.rules:
            # what it is added to: a pointer (the number is a member's or an element's offset), or a
            # scaled index (the number is the array's address)
            o = s.made(f, n, i.op0_register)
            if o == 'ptr': doubt('number', 'added to a pointer'); return
        u = set()
        if 'use' in s.rules:
            if i.op0_kind == OpKind.REGISTER and i.op0_register in WORD and i.mnemonic in (M.MOV, M.ADD, M.SUB): u = s.track(f, n, i.op0_register)
            elif i.op0_kind == OpKind.MEMORY:
                k = s.slot(f, i); u = {('slot',) + k} if k else set()
            elif i.op0_kind == OpKind.REGISTER and i.mnemonic == M.CMP: u = {('reg', f.start, i.op0_register)} if i.op0_register in (R.SI, R.DI) else set()
            elif i.mnemonic == M.PUSH: u = {s.argument(f, n)}
        ks = {s.kind(x) for x in u} - {None}
        if code and 'fn' in ks: add('code', True, 'called, or passed where a function is'); return
        if data and not s.far_data and 'ptr' in ks:
            if i.mnemonic != M.ADD or o == 'idx': add('data', True, 'used as a pointer'); return
            if v in s.sure or s.text(v) > N['text_begins']: add('data', False, 'used as a pointer, and a variable begins there'); doubt('address', 'the sum is a pointer, and a variable begins there'); return
            doubt('number', 'the sum is a pointer: which of the two is the address is not seen'); return
        if ks: doubt('number', 'used as a number' if 'num' in ks else 'used as a ' + '/'.join(sorted(ks))); return
        t = s.text(v) if data else 0
        if data and not s.far_data and i.mnemonic in (M.MOV, M.PUSH) and 'begins' in s.rules:
            if t > N['text_begins'] and not s.printable(s.ds[v - 1]): add('data', False, 'a text begins there'); doubt('address', 'a text begins there'); return
            if v in s.sure: add('data', False, 'a variable begins there'); doubt('address', 'a variable begins there'); return
        doubt('number', 'nothing shows its use' + (', a function begins there' if v in s.at else ', a text begins there' if t > N['text_begins'] else ''))

    def word(s, o): return w16(s.ds, o)

    def as_address(s, d, space, sure, why):
        """a constant that a doubt took for a number is an address"""
        f = s.at[d['fn']]; i = next(i for i, c in f.code if i.ip <= d['at'] < i.ip + i.len)
        d['taken'], d['why'] = 'address', why; s.refs.append(Ref(d['at'], d['val'], space, 'imm', sure, why, f.start, i.ip))

    def made(s, f, n, reg=None):
        """how the value of a register was made before instruction n: 'ptr' (a pointer), 'idx' (a
        scaled index), 'num' (another number) or None. Without reg: BX, the base of n's own memory operand"""
        wide = reg is None and s.msize(f.code[n][0]) != 1; reg = R.BX if reg is None else reg
        for q in range(n - 1, max(-1, n - 1 - N['made']), -1):
            if reg in (R.SI, R.DI): return 'ptr' if wide else s.uses((f.start, reg))
            i = f.code[q][0]; one = i.op_count and i.op0_kind == OpKind.REGISTER
            if i.flow_control in (FC.CALL, FC.INDIRECT_CALL) and reg in WORD: return s.uses(('ret', s.callee(i))) if reg == R.AX and i.flow_control == FC.CALL else None
            if i.mnemonic in (M.IMUL, M.MUL) and reg == R.AX: return 'idx'
            if not one or i.op0_register not in WORD: continue
            if i.op0_register != reg: continue
            if i.mnemonic in (M.SHL, M.IMUL): return 'idx'
            if i.mnemonic in (M.AND, M.SHR, M.SAR, M.XOR): return 'num'
            if i.mnemonic == M.ADD:
                if i.op1_kind == OpKind.REGISTER and i.op1_register in (R.SI, R.DI) and s.uses((f.start, i.op1_register)) == 'ptr': return 'ptr'
                if i.op1_kind == OpKind.MEMORY:
                    k = s.slot(f, i)
                    if k and (wide or s.uses(k) == 'ptr'): return 'ptr'
                continue
            if i.mnemonic == M.LEA: return 'ptr'
            if i.mnemonic != M.MOV: continue
            if i.op1_kind == OpKind.MEMORY:
                k = s.slot(f, i)
                if k is None: return 'ptr' if wide else None
                return 'ptr' if wide else s.uses(k)
            if i.op1_kind == OpKind.REGISTER and i.op1_register in WORD: reg = i.op1_register; continue
            return None
        return None

    def chain(s):
        """a constant that nothing tells about, just where a known string ends, with a string (an empty one, too)
        there: the next string"""
        ends = {r.val + s.text(r.val) for r in s.refs if r.space == 'data' and r.form == 'imm' and s.text(r.val) > 1}
        go = 'nextstring' in s.rules
        while go:
            go = False
            for d in s.doubts:
                v = d['val']
                if d['taken'] != 'number' or 'nothing shows' not in d['why'] or v not in ends or not s.text(v): continue
                f = s.at[d['fn']]; i = next(i for i, c in f.code if i.ip <= d['at'] < i.ip + i.len)
                if i.mnemonic not in (M.MOV, M.PUSH): continue
                d['taken'], d['why'] = 'address', 'just past the end of a string'; go = True; ends.add(v + s.text(v))
                s.refs.append(Ref(d['at'], v, 'data', 'imm', False, d['why'], f.start, i.ip))

    def lonely(s):
        """a function nothing calls has its address taken somewhere, or is never used: the constant
        equal to its start is that address"""
        if 'lonely' not in s.rules or s.far_code: return
        called = {r.val for r in s.refs if r.space == 'code' and r.fn is not None and r.form != 'table'}
        for d in s.doubts:
            if d['kind'] == 'address or number' and d['taken'] == 'number' and d['val'] in s.at and d['val'] not in called and 'nothing shows' in d['why']:
                d['taken'], d['why'] = 'address', 'a function nothing calls begins there'
                f = s.at[d['fn']]; i = next(i for i, c in f.code if i.ip <= d['at'] < i.ip + i.len)
                s.refs.append(Ref(d['at'], d['val'], 'code', 'imm', False, d['why'], f.start, i.ip))

    # ================================================================ initialised data
    def refs_of_data(s):
        """the addresses in the C files' _DATA: a relocated DGROUP marks a far pointer. A near one is
        a word equal to the start of a string that no code uses, right after the string before it"""
        s.dref = []
        for a, v in sorted(s.rel.items()):
            o = a - s.dg
            if not s.user_data(o): continue
            t = w16(s.ds, o - 2)
            if s.huge and v in s.data_paras: s.dref.append(Ref(s.dg + o - 2, s.virtual(v, t), 'data', 'pointer', True, 'far pointer', loc=3))
            elif v == s.r.dgroup: s.dref.append(Ref(s.dg + o - 2, t, 'data', 'pointer', True, 'far pointer', loc=3))
            else: s.dref.append(Ref(s.dg + o - 2, t if v in s.far_vars else v * 16 + t, 'fardata' if v in s.far_vars else 'code' if s.far_code and (v * 16 + t in s.at or v * 16 + t in s.lib) else 'far', 'pointer', True, 'far pointer', loc=3, add=v))
        if 'data' not in s.rules: return
        used = {r.val for r in s.refs if r.space == 'data'}; taken = {r.at - s.dg + k for r in s.dref for k in range(4)}
        flow = s.flow.words() if 'words' in s.rules and 'flow' in s.rules else {}      # words that code follows or calls
        def seen(o, k, ip): s.dref.append(Ref(s.dg + o, w16(s.ds, o) if k == 'fn' else s.near_word(o), 'code' if k == 'fn' else 'data', 'pointer', True, f'{"called" if k == "fn" else "used as a pointer"} at {ip:04X}')); taken.update((o, o + 1))
        for o, (k, ip) in sorted(flow.items()):
            if k == 'fn' and not {o, o + 1} & taken: seen(o, k, ip)
        texts = {r.val: s.text(r.val) for r in s.refs if r.space == 'data' and r.form == 'imm' and s.text(r.val)}
        cand = {}
        for o in range(s.c0_data + (s.c0_data & 1), s.lib_data - 1, 2):
            if o in taken: continue
            v = w16(s.ds, o)
            if not s.far_code and v in s.at and v >= N['low']: cand[o] = 'code'
            elif not s.far_data and s.user_data(v) and v > o and s.text(v) > 1 and (s.ds[v - 1] == 0 or v in used): cand[o] = 'data'
        # nothing is aligned without -a (cdecl.c): an array of pointers can stand at an odd place. There only what is not
        # chance is taken for one: strings end to end, or what code shows
        odd = {o for o in range(s.c0_data + 1 - (s.c0_data & 1), s.lib_data - 1, 2) if not {o, o + 1} & taken and s.user_data(w16(s.ds, o)) and w16(s.ds, o) > o and s.text(w16(s.ds, o)) > 1 and (s.ds[w16(s.ds, o) - 1] == 0 or w16(s.ds, o) in used)} if not s.far_data else set()
        # a function's start, but the text there begins where the one the word before points to ends, and ends
        # where the one of the word after begins: one of an array of strings, laid end to end
        if 'between' in s.rules and not s.far_data:
            for o in [o for o, k in cand.items() if k == 'code']:
                x, v, y = (w16(s.ds, q) for q in (o - 2, o, o + 2))
                if all(s.user_data(q) and q > o and s.text(q) > 0 for q in (x, v, y)) and x + s.text(x) == v and v + s.text(v) == y and not {o, o + 1} & taken:
                    s.dref.append(Ref(s.dg + o, v, 'data', 'pointer', True, 'strings end to end')); taken |= {o, o + 1}; del cand[o]
        # a word that is a function's start, alone in the data: a pointer in a structure, or chance.
        # A function that no code calls or points to has its address there, or it would not be in the
        # program's use. For the others: pointers are at the starts exactly, and what is there by
        # chance (pictures, sound) is as often a few bytes away; so twice at least, and more often
        # than the sixteen values around it together
        if 'lonely' in s.rules and not s.far_code:
            known = {r.val for r in s.refs + s.dref if r.space == 'code' and r.form != 'table'}; many = Counter(); near = {}
            intext = {o for a, n in texts.items() for o in range(a, a + n)}
            if 'letters' in s.rules:                      # nor are two letters of a text that only data points to
                for m in re.finditer(rb'[\t\n\r -~]{3,}\0', s.ds[s.c0_data:s.lib_data]): intext |= {s.c0_data + o for o in range(m.start() - 1, m.end())}
                two = {s.c0_data + m.start() + 1 for m in re.finditer(rb'(?=\0[!-~][!-~]\0)', s.ds[s.c0_data:s.lib_data])}      # two alone could be a pointer
            else: two = set()
            for o in range(s.c0_data, s.lib_data - 1):
                if o not in taken and o not in intext: many[w16(s.ds, o)] += 1; near.setdefault(w16(s.ds, o), []).append(o)
            for v in sorted(s.at):
                n = many[v] - (sum(o in two for o in near.get(v, ())) if v in known else 0)
                if v < N['low'] or not n or v in known and (n < N['lonely_times'] or n <= sum(many[x] for x in range(v - N['lonely_near'], v + N['lonely_near'] + 1) if x not in s.at)): continue
                for o in near[v]:
                    if o in taken or o + 1 in taken or v in known and o in two: continue
                    why = 'a function begins there, and the values around it are rarer' if v in known else 'a function nothing calls begins there'
                    s.dref.append(Ref(s.dg + o, v, 'code', 'pointer', False, why)); taken |= {o, o + 1}
                    s.doubts.append(dict(at=s.dg + o, fn=None, val=v, kind='address or number', taken='address', why='in data: ' + why))
        # words side by side that are all such addresses, or one an instruction reads as a pointer
        # members of structures side by side: the strings of one initialiser are in the pool in the
        # order it has them, so one pointer is the one before it plus the length of its string
        chained = set(); within = lambda o: any(a <= o < a + n for a, n in texts.items()); D = [o for o in sorted(set(cand) - taken) if cand[o] == 'data' and not within(o)]; E = [o for o in sorted(odd - taken) if not within(o)]
        for D, k, o in [(D, *x) for D in (D, E) for x in enumerate(D)]:
            v = w16(s.ds, o); q = next((x for x in D[k + 1:k + 1 + N['chain_words']] if x - o <= N['chain_bytes'] and w16(s.ds, x) == v + s.text(v)), None)
            if q is not None: chained |= {o, q}
            # an empty string between two of an array: its pointer is as far from theirs, and it is one byte long
            e = v + s.text(v)
            if 'empty' in s.rules and q is None and s.text(e) == 1:
                x = next((x for x in range(o + 2, o + 2 + N['chain_bytes'], 2) if w16(s.ds, x) == e and w16(s.ds, 2 * x - o) == e + 1 and s.text(e + 1)), None)
                if x is not None: chained |= {o, x, 2 * x - o}
        # an empty string at the end of one: behind the last string, which its pointer is that long after
        if 'tail' in s.rules:
            for o in sorted(chained):
                e = w16(s.ds, o) + s.text(w16(s.ds, o))
                if o + 2 not in chained and o + 2 not in taken and w16(s.ds, o + 2) == e and s.text(e) == 1: chained.add(o + 2)
        for o in sorted(chained, key=lambda o: (o & 1, o)):
            if not o & 1 or not {o, o + 1} & taken: s.dref.append(Ref(s.dg + o, w16(s.ds, o), 'data', 'pointer', True, 'strings end to end')); taken |= {o, o + 1}
        runs = []
        for o in sorted(set(cand) - taken):
            if runs and o - runs[-1][-1] == 2 and cand[o] == cand[runs[-1][-1]]: runs[-1].append(o)
            else: runs.append([o])
        for r in runs:
            for o in r:
                v = w16(s.ds, o); use = s.uses(('g', o)) if o not in flow else 'ptr' if cand[o] == 'data' else 'fn'; up = len(r) > 1 and all(w16(s.ds, b) == w16(s.ds, a) + s.text(w16(s.ds, a)) for a, b in zip(r, r[1:])) if cand[o] == 'data' else False
                intext = any(a <= o < a + n for a, n in texts.items())
                yes = not intext and (use == ('ptr' if cand[o] == 'data' else 'fn') or up)
                why = 'used so' if use else 'strings end to end' if up else 'several side by side' if len(r) >= N['side_by_side'] else 'inside a text' if intext else 'alone'
                if yes: s.dref.append(Ref(s.dg + o, v, cand[o], 'pointer', use is not None or up, why)); taken |= {o, o + 1}
                if not (use or up): s.doubts.append(dict(at=s.dg + o, fn=None, val=v, kind='address or number', taken='address' if yes else 'number', why='in data: ' + why))

        for o, (k, ip) in sorted(flow.items()):
            if not {o, o + 1} & taken: seen(o, k, ip)

    # ================================================================ strings and variables
    def split_data(s):
        """s.vars: addresses of variables; s.strings {address: length}. A string is only pointed to,
        once, reads as text, and comes in the order of the functions"""
        s.strides(); direct = {r.val for r in s.refs if r.space == 'data' and r.form in ('direct', 'indexed') and s.mine(r.val)} - set(s.early) | {v for v in s.early.values() if s.mine(v)}
        if 'called' in s.rules: direct |= {v for v in s.libdata if s.mine(v)}      # the program's own, that the library reads by its name
        point = defaultdict(list)
        for r in s.refs + s.dref:
            if r.space == 'data' and r.form in ('imm', 'pointer') and s.mine(r.val): point[r.val].append(r)
        # the compiler keeps a source's floating constants among its strings, in the order of their
        # first use and one copy of equal ones for the file
        num = tcfloat.constants(s) if 'constants' in s.rules else {}; direct -= set(num); users = defaultdict(set)
        s.vars = set(direct); s.strings = {}; s.owner = {}; s.consts = {}; s.shared = {}; s.maybe = set(); s.odd = set(); s.sizes = {}; s.held = set()
        order = {f.start: k for k, f in enumerate(s.fns)}
        for r in s.refs:
            if r.space == 'data' and r.val in num: users[r.val].add(order[r.fn])
        cand = []
        for v, rs in sorted(point.items()):
            t = s.text(v) if s.user_data(v) else 0
            if v in s.values: continue
            # a direct operand inside it: an array. (In huge the last file's variables with no value can lie behind the end of the image, a string cannot)
            if v in direct or not t or s.huge and v + t > s.held_data or any(v < x < v + t for x in direct): s.vars.add(v); continue
            fs = [order[r.fn] for r in rs if r.fn is not None]
            nxt = min([x for x in direct if x > v] + [x for x in point if x > v] + [x for x in num if x > v] + [min(s.lib_data, s.held_data) if s.huge else s.lib_data])
            if 'alltext' in s.rules and not s.all_text(v, nxt): s.vars.add(v); s.doubts.append(dict(at=s.dg + v, fn=None, val=v, kind='string or variable', taken='variable', why='a text, but what follows it is none')); continue
            cand.append((v, t, fs, len(rs)))
        # the longest run in which functions do not go back
        seq = sorted([(v, t, min(fs)) for v, t, fs, n in cand if fs] + [(v, n, min(users[v])) for v, n in num.items()])
        best = []; prev = []
        for k, (v, t, f) in enumerate(seq):
            lo = bisect.bisect_right([b[0] for b in best], f)
            prev.append(best[lo - 1][1] if lo else None)
            if lo == len(best): best.append((f, k))
            else: best[lo] = (f, k)
        k = best[-1][1] if best else None; ok = set()
        while k is not None: ok.add(seq[k][0]); k = prev[k]
        if 'ordered' not in s.rules: ok = {x[0] for x in seq}
        s.numbers(num, ok, users, {v: t for v, t, fs, n in cand if v in ok and len(set(fs)) == 1 or not fs and 'listed' in s.rules})
        for v, t, fs, n in cand:
            doubt = lambda what, why: s.doubts.append(dict(at=s.dg + v, fn=None, val=v, kind='string or variable', taken=what, why=why))
            if fs and v not in ok: s.vars.add(v); doubt('variable', 'a text, but not in the order of the functions'); continue
            if len(set(fs)) > 1 and 'oneuser' in s.rules: s.vars.add(v); doubt('variable', 'a text that several functions use'); continue
            s.strings[v] = t
            s.owner[v] = min(fs) if fs else None
            if n > 1: doubt('string', 'a text used more than once by a function')
        if 'pool' in s.rules: s.pool(point, order)
        # a text right before a variable's place, with no string before it since the last variable, is
        # the last variable or the first string: nothing tells them apart
        vs = sorted(s.vars); pool = sorted([*s.strings, *s.consts])
        for v in sorted(s.strings):
            p = max([x for x in vs if x < v], default=None); q = [x for x in pool if p is not None and p < x < v]
            if p is not None and not q and s.user_data(p):
                s.doubts.append(dict(at=s.dg + v, fn=None, val=v, kind='string or variable', taken='string', why='the first text after a variable: an array of characters would look the same'))
        s.pair_up()

    def pool(s, point, order):
        """strings that do not read as text, or that code reads a letter of (`"ab"[0]`), into s.strings and
        s.odd. A file's variables come
        before all its strings, and its _DATA begins at an even address. So what is only pointed to,
        or read as a byte, is a string too

        - between two strings that one function uses: they are of one file
        - where a string ends at an odd address: no file begins there"""
        byte = {r.val for r in s.refs if r.space == 'data' and r.form == 'direct' and r.size == 1 and s.reads(s.ins[r.ip])}
        use = defaultdict(set); other = set()
        for r in s.refs:
            if r.space != 'data' or not s.user_data(r.val): continue
            use[r.val].add(r.fn)
            if not (r.form == 'imm' or r.val in byte and r.form == 'direct' and s.reads(s.ins[r.ip])): other.add(r.val)
        other |= {r.val for r in s.dref if r.space == 'data'}
        marks = sorted(set(s.vars) | set(s.strings) | set(s.consts) | set(s.values) | {s.lib_data}); go = True
        while go:
            go = False; by = defaultdict(list)
            for v, o in s.owner.items():
                if o is not None and v in s.strings: by[o].append(v)
            for k, v in enumerate(marks[:-1]):
                if v not in s.vars or v in other or len(use[v]) != 1 or not k: continue
                n = marks[k + 1] - v; p = marks[k - 1]; f = order[next(iter(use[v]))]
                if s.ds[v + n - 1] or n > 1 and s.ds[v] == 0: continue
                if not (v & 1 and p in s.strings and p + s.strings[p] == v or any(min(L) < v < max(L) for L in by.values())): continue
                s.vars.discard(v); s.strings[v] = n; s.owner[v] = f; s.odd.add(v); go = True

    @staticmethod
    def reads(i):
        """does the instruction only read its memory operand?"""
        return i.op_count > 1 and i.op1_kind == OpKind.MEMORY or i.mnemonic in (M.CMP, M.TEST, M.PUSH)

    def numbers(s, num, ok, users, texts):
        """which of the places num {address: size} are constants, into s.consts; the others are variables.
        One is a constant when nothing in the program can change it: back from it there are only
        others like it, down to a string (not the first after a variable) or to a variable that is
        only read and written in its place. An array or a structure before it that something indexes
        or points to could reach as far as it, and one after it could begin before it (`v[i + 1]`
        has the address of v[1]): then it is taken for a variable. That a static nothing writes to
        is not a constant does not show, and makes no difference"""
        walked = {r.val for r in s.refs + s.dref if r.space == 'data' and (r.form != 'direct')}
        good = {v: n for v, n in num.items() if v in ok}; sure = set(); starts = sorted(s.vars | set(good) | set(texts))
        for v in sorted(good):
            k = bisect.bisect_left(starts, v); p = starts[k - 1] if k else None; q = starts[k - 2] if k > 1 else None
            n = next((x for x in starts[k:] if x not in good), None)
            # right after a string or a constant, at an odd place: no file's data begins there, so it is of the same pool
            if v & 1 and 'odd' in s.rules and (p in texts and p + texts[p] == v and (q in texts or q in sure) or p in sure and p + good[p] == v): sure.add(v); continue
            if n in s.vars and n in walked: continue
            if p in texts and p + texts[p] == v and (q in texts or q in sure) or p in sure or p in s.vars and p not in walked and p not in num: sure.add(v)
        for v in num:
            if v in sure: s.consts[v] = num[v]; s.owner[v] = min(users[v]); s.shared[v] = max(users[v]); continue
            s.sizes.update({v: num[v]} if v in ok else {})
            s.vars.add(v); s.maybe.add(v); s.doubts.append(dict(at=s.dg + v, fn=None, val=v, kind='constant or variable', taken='variable', why='a number only read, ' + ('but not in the order of the functions' if v not in ok else 'an array beside it could reach it')))

    def all_text(s, v, end):
        """is [v, end) of the data nothing but strings end to end (and what aligns the next file, or
        that file's first variables, which begin at an even place)? An empty text or one of a single
        character is as likely the first word of a table: from there on it must be all text, and
        not mostly zeros"""
        p = v; first = True; short = s.text(v) <= N['short_text']; empty = n = 0
        while p < end:
            t = s.text(p)
            if not t: return not first and (p == end - 1 and p % 2 == 1 if short else p % 2 == 0)
            p += t; first = False; n += 1; empty += t == 1
        return not short or n < 3 or empty * 2 <= n

    def pair_up(s):
        """the second word of a long or far pointer has no name of its own: it is the first's + 2"""
        s.halves = set()
        if 'pairs' in s.rules: s.pairs()
        if 'records' in s.rules: s.records()

    def pointers(s):
        """the places of _DATA that hold a far pointer, which its relocation shows"""
        return {r.at - s.dg for r in s.dref if r.loc == 3}

    def strides(s):
        """s.stride: {address: the scales of the indexes it is used with}. s.early: {address: array}"""
        size = s.stride = defaultdict(set); s.early = {}; byfn = defaultdict(list)
        for r in s.refs:
            if r.form == 'indexed' and r.space == 'data': byfn[r.fn].append(r)
        for a, rs in byfn.items():
            sc = s.scales(s.at[a]) if s.at[a].fn else {}
            for r in rs: size[r.val].add(sc.get(r.ip, 1))
        if 'records' not in s.rules: return
        # `tab[i - 2]` has the array's address less two elements in the instruction. Where that lies in
        # a text something points to, and an array of the same scale begins a few elements on, no
        # variable begins there
        texts = [(r.val, s.text(r.val)) for r in s.refs if r.space == 'data' and r.form == 'imm' and s.text(r.val) > 1]
        for v in sorted(size):
            S = max(size[v]); w = next((v + k * S for k in range(1, N['early_steps'] + 1) if S in size.get(v + k * S, ())), None)
            if v not in s.early and S > 1 and w and any(a < v < a + n for a, n in texts):
                s.early[v] = w
                if S >= 4 and v + 2 in size: s.early[v + 2] = w
        # nor inside a far pointer the data holds, which a relocation shows: an element too small to have
        # the pointer in it is of the array behind it
        if 'inside' in s.rules:
            for p in s.pointers():
                for v in (p + 1, p + 2, p + 3):
                    S = max(size[v]) if v in size else 0
                    if S == 2: s.early[v] = v + -(-(p + 4 - v) // S) * S

    def records(s):
        """an array's index is scaled by the size of an element, so an address less than one element
        after an array's, indexed by the same scale, is a member of the element: name + offset"""
        size = s.stride; last = None
        for v in sorted(size):
            if v not in s.vars: continue
            S = max(size[v])
            if last and v - last[0] < last[1] and last[1] in size[v] and (v < s.lib_data) == (last[0] < s.lib_data): s.halves.add(v); s.vars.discard(v)
            else: last = (v, S) if S > 1 else None

    def scales(s, f):
        """{instruction: what divides the value of its base register}, for the DS operands"""
        from math import gcd
        out = {}; reg = {}; labels = {s.near(i) for i, _ in f.code if i.flow_control in BRANCH} | {x for t in f.fn.tables.values() for x in t}
        val = {}                                                      # registers that hold a constant
        for i, c in f.code:
            if i.ip in labels: reg, val = {}, {}
            if i.memory_base == R.BX: out[i.ip] = reg.get(R.BX, 1)
            elif i.memory_base in (R.SI, R.DI): out[i.ip] = reg.get(i.memory_base, 1)
            if i.flow_control in (FC.CALL, FC.INDIRECT_CALL): reg, val = {}, {}; continue
            if not i.op_count or i.op0_kind != OpKind.REGISTER: continue
            d = i.op0_register; src = i.op1_register if i.op_count > 1 and i.op1_kind == OpKind.REGISTER else None; imm = i.op_count > 1 and i.op1_kind not in (OpKind.REGISTER, OpKind.MEMORY)
            if i.mnemonic == M.MOV:
                val.pop(d, None); reg.pop(d, None)
                if imm: val[d] = i.immediate(1) & 0xFFFF
                elif src: reg[d] = reg.get(src, 1); val.update({d: val[src]} if src in val else {})
            elif i.mnemonic == M.SHL:
                k = val.get(R.CL) if src == R.CL else i.immediate(1) if imm else 1
                reg[d] = reg.get(d, 1) << min(k or 0, 15)
            elif i.mnemonic in (M.IMUL, M.MUL) and i.op_count == 1:
                reg[R.AX] = reg.get(R.AX, 1) * val.get(d, 1) if d != R.AX else 1; val.pop(R.AX, None); reg.pop(R.DX, None); val.pop(R.DX, None)
            elif i.mnemonic == M.ADD and src: reg[d] = gcd(reg.get(d, 1), reg.get(src, 1))
            elif i.mnemonic in (M.PUSH, M.CMP, M.TEST): pass
            else: reg.pop(d, None); val.pop(d, None)
        return out

    def dxbx(s, I):
        """the instructions that begin the loading of a far pointer into DX:BX, or its storing from there. The compiler
        does so for a sum of a pointer: the segment, then the offset, from two words side by side; something is added to
        the offset alone; and then the two go on as one: stored side by side, pushed, compared, or to ES. Two variables that
        a program puts into _DX and _BX itself do not"""
        reg = lambda i, k: i.op_register(k) if i.op_kind(k) == OpKind.REGISTER else None; pos = {i.ip: n for n, i in enumerate(I)}; out = set()
        place = lambda i: (i.memory_segment, i.memory_base, i.memory_index, i.memory_displacement)
        beside = lambda a, b: place(a)[:3] == place(b)[:3] and (place(b)[3] - place(a)[3]) & 0xFFFF == 2       # b is the word behind a
        memory = lambda i, k: i.mnemonic == M.MOV and i.op_kind(k) == OpKind.MEMORY
        for n, (h, l) in enumerate(zip(I, I[1:])):
            if not (memory(h, 1) and memory(l, 1) and (reg(h, 0), reg(l, 0)) == (R.DX, R.BX) and beside(l, h)): continue
            k = n + 2; been = set(); summed = False; bx = None; pushed = False
            while k < len(I) and k not in been:
                been.add(k); i = I[k]; r = reg(i, 0) if i.op_count else None; k += 1
                if i.flow_control == FC.UNCONDITIONAL_BRANCH: k = pos.get(s.near(i), len(I)); continue      # -O joins equal tails
                if i.mnemonic in (M.ADD, M.SUB) and r == R.BX and reg(i, 1) != R.DX or i.mnemonic in (M.INC, M.DEC) and r == R.BX: summed = True; continue
                if summed and memory(i, 0) and reg(i, 1) == R.BX: bx = k - 1; continue
                if bx is not None and memory(i, 0) and reg(i, 1) == R.DX and beside(I[bx], i):
                    out |= {n, bx} if k - 1 == bx + 1 else {n}; break
                if summed and i.mnemonic == M.PUSH and r == R.DX: pushed = True; continue
                if pushed and i.mnemonic == M.PUSH and r == R.BX or summed and i.mnemonic == M.MOV and (r, reg(i, 1)) == (R.ES, R.DX): out.add(n); break
                if summed and i.mnemonic == M.CMP and r == R.DX and i.op1_kind == OpKind.MEMORY and k + 1 < len(I) and I[k + 1].mnemonic == M.CMP and reg(I[k + 1], 0) == R.BX and I[k + 1].op1_kind == OpKind.MEMORY and beside(I[k + 1], i): out.add(n); break
                if i.flow_control != FC.NEXT or i.mnemonic in (M.CWD, M.MUL, M.IMUL, M.DIV, M.IDIV, M.XCHG) or r in (R.DX, R.DL, R.DH, R.BX, R.BL, R.BH) and i.mnemonic not in (M.CMP, M.TEST, M.PUSH): break
        return out

    def fourbytes(s, I):
        """the instructions that begin the loading or the storing of a value of four bytes that is copied to a far place through two registers
        and not AX and DX alone, which another value or the segment holds: `mov dx,[y+2]; mov bx,[y]; mov es,ax; mov es:[x],bx; mov es:[x+2],dx`.
        The compiler loads the high word first, stores the low one first, and sets ES once for the two. For two variables it sets ES before each"""
        reg = lambda i, k: i.op_register(k) if i.op_kind(k) == OpKind.REGISTER else None; out = set(); words = {R.AX, R.BX, R.CX, R.DX, R.SI, R.DI}
        place = lambda i: (i.memory_segment, i.memory_base, i.memory_index); memory = lambda i, k: i.mnemonic == M.MOV and i.op_kind(k) == OpKind.MEMORY
        beside = lambda a, b: place(a) == place(b) and (b.memory_displacement - a.memory_displacement) & 0xFFFF == 2          # b is the word behind a
        for n, (h, l) in enumerate(zip(I, I[1:])):
            if not (memory(h, 1) and memory(l, 1) and beside(l, h)): continue
            H, L = reg(h, 0), reg(l, 0); es = low = None
            if not {H, L} <= words or H == L or H == l.memory_base or H == l.memory_index: continue
            for k in range(n + 2, min(n + 2 + N['fourbytes_within'], len(I))):
                i = I[k]; r = reg(i, 0) if i.op_count else None
                if low is None and memory(i, 0) and i.memory_segment == R.ES and es is not None and reg(i, 1) == L: low = k; continue
                if low is not None and memory(i, 0) and reg(i, 1) == H and beside(I[low], i): out |= {n, low}; break
                if i.mnemonic != M.MOV or low is not None and r is None or r in (H, L) or r is not None and r not in words and r != R.ES: break
                if r == R.ES:
                    if low is not None: break
                    es = k
        return out

    def pairs(s):
        four = {r.val for r in s.refs if r.space == 'data' and r.size == 4}
        byfn = defaultdict(list)
        for r in s.refs:
            if r.space == 'data' and r.form in ('direct', 'indexed') and r.size == 2: byfn[r.fn].append(r)
        for a, rs in byfn.items():
            f = s.at[a]; pos = {i.ip: n for n, (i, c) in enumerate(f.code)}; I = [i for i, c in f.code]
            rs.sort(key=lambda r: r.ip); far = s.dxbx(I) if s.far_data and 'dxbx' in s.rules else (); copied = s.fourbytes(I) if 'fourbytes' in s.rules else ()
            for x, y in zip(rs, rs[1:]):
                if abs(x.val - y.val) != 2 or pos[y.ip] - pos[x.ip] > 2: continue
                lo, hi = (x, y) if x.val < y.val else (y, x); p, q = I[pos[lo.ip]], I[pos[hi.ip]]
                if (p.memory_base, p.memory_index) != (q.memory_base, q.memory_index): continue
                if p.memory_segment != q.memory_segment and 'oneway' in s.rules: continue           # `far = near = 1`: a value has both its words in one segment
                reg = lambda i, k: i.op_register(k) if i.op_kind(k) == OpKind.REGISTER else None
                m = {p.mnemonic, q.mnemonic}
                # a long compared with 0 is its low word ORed with its high one, for the jump alone (cgoper.c); an int's OR is kept
                long = m in ({M.ADD, M.ADC}, {M.SUB, M.SBB}) \
                    or m == {M.MOV} and (reg(p, 0), reg(q, 0)) == (R.AX, R.DX) or m == {M.MOV} and p.op0_kind == q.op0_kind == OpKind.MEMORY and (reg(p, 1), reg(q, 1)) in ((R.AX, R.DX), (R.DX, R.AX)) \
                    or m == {M.MOV} and (reg(p, 0), reg(q, 0)) in ((R.DX, R.AX), (R.BX, R.CX)) \
                    or m == {M.MOV} and q.op0_kind == OpKind.MEMORY and q.op1_kind == OpKind.REGISTER and q.op1_register == R.DS \
                    or m == {M.PUSH} and (lo.ip > hi.ip) and s.far_data and lo.val in four \
                    or p.mnemonic == M.MOV and q.mnemonic == M.OR and q.ip == p.next_ip and reg(p, 0) is not None and reg(p, 0) == reg(q, 0) and pos[hi.ip] + 1 < len(I) and I[pos[hi.ip] + 1].mnemonic in (M.JE, M.JNE) \
                    or pos[y.ip] - pos[x.ip] == 1 and pos[x.ip] in far or pos[x.ip] in copied
                if long: s.halves.add(hi.val)
        s.halves |= {v + 2 for v in four}
        if 'inside' in s.rules:                           # a relocated far pointer is one: its two words can be pushed as any two
            P = s.pointers(); s.vars |= {p for p in P if p + 2 in s.vars}; s.halves |= {p + 2 for p in P}; four |= P
        s.halves -= four
        s.halves = {v for v in s.halves if v - 2 in s.vars}
        # a chain of three words side by side: the middle one cannot be both
        for v in sorted(s.halves):
            if v - 2 in s.halves: s.halves.discard(v)
        s.vars -= s.halves

    # ================================================================ switches seen in the code
    def given_to(s):
        """(the functions that some caller gives arguments to: it drops them after the call, or they do; those that some caller
        calls by name and gives none). -O can join the end of two calls: what drops the words is then behind a jump"""
        out = {f.start for f in s.fns if f.pascal}; calls = defaultdict(dict); none = set()
        for r in s.refs:
            if r.space == 'code' and r.form == 'call' and r.fn is not None: calls[r.fn][r.ip] = r.val
        for g in s.fns:
            I = [i for i, _ in g.code]; at = {i.ip: n for n, i in enumerate(I)}
            for i in I:
                if i.ip not in calls[g.start]: continue
                n = at.get(i.next_ip); j = None
                for _ in range(N['after_call']):
                    j = I[n] if n is not None and n < len(I) else None
                    if j is None: break
                    if j.flow_control == FC.UNCONDITIONAL_BRANCH: n = at.get(s.near(j))
                    # (a floating result is taken from the 8087 first)
                    elif any(c == CpuidFeature.FPU for c in j.cpuid_features()): n += 1
                    else: break
                if j is None: continue
                (out if j.mnemonic == M.POP and j.op0_register == R.CX or j.mnemonic in (M.INC, M.ADD) and j.op0_register == R.SP else none).add(calls[g.start][i.ip])
        return out, none - out

    def overflows(s, f):
        """does what looks like a stack check call the library's routine for it (cgexpr.c EMIT_STACK_CHECK)? A program can
        compare a variable of its own with _SP, and call a function of its own"""
        o = f.fn.order; return (s.lib.get(s.callee(f.fn.ins[o[o.index(f.fn.entry) - 1]])) or '').endswith('OVERFLOW@')

    @staticmethod
    def exit(I):
        """where the function's exit code begins: what it pops, and its return"""
        a = None
        for n, i in enumerate(reversed(I)):
            r = i.op0_register if i.op_count and i.op0_kind == OpKind.REGISTER else None
            if i.flow_control == FC.RETURN if not n else i.mnemonic == M.LEAVE or i.mnemonic == M.DEC and r == R.BP or i.mnemonic == M.POP and r in (R.SI, R.DI, R.BP, R.DS) or i.mnemonic == M.MOV and r == R.SP and i.op1_kind == OpKind.REGISTER and i.op1_register == R.BP: a = i.ip
            else: break
        return a

    def signs(s):
        """what each function's code shows of its file's switches. f.sw[x] is True or False when the other setting cannot give this code:
        a proof. f.hint[x]: the code is as that setting gives it, and something else in the source gives it too.
        f.signs[x]: how many times each is seen. The lines are the compiler's (codegen, the port's).

               a proof of it                                        a proof of the other                                 only a hint
        -k-    no frame (frame.c:180)                               a frame that nothing uses, of a function called      the same frame, when nobody is seen to call it
                                                                    by name and given nothing; a far one: in a file      by name: a parameter that it does not use
                                                                    without -Y
        -N     the check, with a frame or without (cgexpr.c:802)    no check, but for an interrupt function
        -G     `add sp,2` or 4, `inc sp` twice behind a call        `pop cx` there, or a table that is searched for a
               (emitblk.c:176)                                      `switch` of ints (switch.c:84); ENTER (frame.c:183)
        -O     none                                                 a jump to the next instruction, code nothing reaches
        -Z     none: only what the decompiler finds                 none
        -1     PUSH and shifts of a number, ENTER, LEAVE, IMUL      `mov sp,bp` where a frame with locals ends           a count in CL
               of three (codepass.c:301-328, frame.c:183, 241)      (frame.c:241); a number pushed from AX
        -Y     `inc bp` in front of a near function's frame         a near function's frame without it, a far function
               (frame.c:136); an overlaid file has it, or -Yo       without a frame, ENTER, the file's own code by CS
        -y     with -O, some equal ends left apart (f.joins is 3)    none                                                 others (f.joins is 2)

        s.unused: the functions whose frame nothing uses. Under -k- each has a parameter that it does not use"""
        given, called = s.given_to() if 'bare' in s.rules else (set(), set()); s.unused = set(); overlaid = {v[1] for v in s.flat['overlays']} if getattr(s, 'flat', None) else ()
        for f in s.fns:
            f.sw, f.signs, f.hint = {}, {}, {}
            def seen(x, v):
                if 'sign' + x in s.rules: f.signs.setdefault(x, Counter())[v] += 1
            def like(x, v):
                if 'sign' + x in s.rules: f.hint.setdefault(x, v)
            I = [i for i, c in f.code]; reg = lambda i, k: i.op_register(k) if k < i.op_count and i.op_kind(k) == OpKind.REGISTER else None
            ends = I[-1].mnemonic if I else None; far = s.far_code and ends == M.RETF
            if f.fn:
                # an interrupt function, or one that saves all registers, pushes them before its `mov bp,sp` (frame.c)
                late = not f.framed and any(i.mnemonic == M.MOV and reg(i, 0) == R.BP and reg(i, 1) == R.SP for i in I)
                if ends != M.IRET and not late: seen('N', f.fn.stkchk and s.overflows(f))
                if s.far_code and 'marked' in s.rules:
                    # -Y marks the frames of near functions (frame.c, overlay_marker), and gives every far one a frame
                    if f.framed and ends == M.RET: seen('Y', f.fn.marked)
                    elif not f.framed and far: seen('Y', False)
                    if I and I[0].mnemonic == M.ENTER: seen('Y', False)
                    if s.para(f.start) in overlaid: seen('Y', True)
                    # the segment of a function of the file is CS where the compiler has met its definition, but under -Y (codepass.c:207). That it is a relocated word
                    # shows nothing: a function declared above has one either way
                    if any(i.mnemonic == M.MOV and reg(i, 1) == R.CS or i.mnemonic == M.PUSH and reg(i, 0) == R.CS and I[n + 1:] and I[n + 1].flow_control != FC.CALL for n, i in enumerate(I)): seen('Y', False)
                if not f.framed: seen('k', True) if not late and ends != M.IRET else None
                # a frame that nothing uses: -k- leaves it out, but for a function with parameters it does not use, and a far one of -Y
                elif not f.fn.frame and ('bare' in s.rules or not f.fn.saved) and not any(i.memory_base == R.BP for i in I):
                    s.unused.add(f.start)
                    if f.start in given: pass
                    elif f.start not in called: like('k', False)
                    else: seen('k', False)
                # only what the compiler itself writes: another instruction of the 80186 is the source's own
                if any(i.mnemonic in (M.ENTER, M.LEAVE) or i.mnemonic in (M.PUSH, M.IMUL, M.SHL, M.SHR, M.SAR, M.RCL, M.RCR, M.ROL, M.ROR) and any(c == CpuidFeature.INTEL186 for c in i.cpuid_features()) for i in I): seen('1', True)
                elif f.framed and f.fn.frame and any(i.mnemonic == M.MOV and reg(i, 0) == R.SP and reg(i, 1) == R.BP for i in I) \
                    or any(j.mnemonic == M.PUSH and reg(j, 0) == reg(i, 0) == R.AX and (i.mnemonic == M.MOV and i.op1_kind == OpKind.IMMEDIATE16 or i.mnemonic == M.XOR and reg(i, 1) == R.AX) for i, j in zip(I, I[1:])): seen('1', False)
                # (the count can be a variable of the source's that has CL)
                elif any(i.mnemonic == M.MOV and reg(i, 0) == R.CL and i.op1_kind == OpKind.IMMEDIATE8 and j.op_count == 2 and reg(j, 1) == R.CL for i, j in zip(I, I[1:])): like('1', False)
                if I and I[0].mnemonic == M.ENTER or any(f.fn.tabat[j] - t[1] == 2 * len(f.fn.tables[j]) for j, t in f.fn.search.items()): seen('G', False)
            targets = Counter([s.near(i) for i in I if i.flow_control in BRANCH] + [x for t in (f.fn.tables.values() if f.fn else ()) for x in t]); leaves = s.exit(I)
            # what -O takes out behind its last look at the jumps (cgdriver.c: CROSS_JUMP_PASS, ELIMINATE_REDUNDANT_LOADS) can leave one that goes where the
            # conditional one before it goes, or into the loop that begins there
            def late_jump(n, i):
                to = s.near(i); p = I[n - 1] if n else None
                return p is not None and p.flow_control == FC.CONDITIONAL_BRANCH and s.near(p) == to or to == i.next_ip and to != leaves and all(x.ip >= to for x in I if x is not i and x.flow_control in BRANCH and s.near(x) == to)
            for n, i in enumerate(I):
                j = I[n + 1] if n + 1 < len(I) else None; k = I[n + 2] if n + 2 < len(I) else None
                if i.flow_control in (FC.CALL, FC.INDIRECT_CALL) and j is not None:
                    # one or two words dropped: -G takes the quicker instructions, without it the shorter
                    if j.mnemonic == M.POP and reg(j, 0) == R.CX: seen('G', False)
                    elif j.mnemonic == M.INC and reg(j, 0) == R.SP and k is not None and k.mnemonic == M.INC and reg(k, 0) == R.SP: seen('G', True)
                    elif j.mnemonic == M.ADD and reg(j, 0) == R.SP and j.immediate(1) == 4: seen('G', True)
                # a jump to the next instruction, or code that nothing reaches: -O takes both out (it
                # can leave a jump that nothing reaches). The exit code stands whether reached or not (frame.c), and a jump
                # forward to a place that nothing else goes to can be the source's own (__emit__, asm), which -O keeps:
                # where a loop, a switch, an `if` or a `return` ends, others go too
                if i.flow_control == FC.UNCONDITIONAL_BRANCH and (s.near(i) == i.next_ip or j is not None and j.ip not in targets and j.ip != leaves and j.flow_control != FC.UNCONDITIONAL_BRANCH) \
                        and (s.near(i) <= i.ip or targets[s.near(i)] > 1 or s.near(i) == leaves) and not late_jump(n, i): seen('O', False)
            for x, c in f.signs.items():
                if len(c) == 1: f.sw[x] = next(iter(c))
                elif x == 'O': f.sw[x] = False                  # one is enough: -O leaves none
                elif x in 'GY1': f.sw[x] = True                # a register that was saved can be popped into CX behind a call; what gives these is written by nothing else

            # line numbers: with -O off nothing is joined, and there is nothing to see
            f.joins = joins.state(I, s.near, f.sw.get('G'), [t for L in f.fn.tables.values() for t in L] if f.fn else ()) if 'lines' in s.rules and f.sw.get('O') is not False else 0

    # ================================================================ modules
    def limits(s, allowed=None):
        """[(first function, last function + 1)]: each of these runs of function numbers holds the
        first function of a new file; with the reason. s.shown: the same as filecuts.Limit; s.joined: runs
        of functions that are of one file"""
        F = s.fns; out = []; s.shown, s.joined = [], []
        for k in range(1, len(F)):
            if s.far_code and s.para(F[k].start) != s.para(F[k - 1].start): out.append((k, k, 'a segment of its own'))
            elif not s.far_code and F[k].start - F[k - 1].end > 1 and 'othercode' in s.rules: out.append((k, k, 'other code between'))
        s.shown = [filecuts.Limit(*x, True, None) for x in out]
        if s.far_code: return out                                # exact: nothing to guess
        for x in ('N', 'k', 'G', '1') if 'switchcut' in s.rules else ():
            last = None
            for k, f in enumerate(F):
                v = f.sw.get(x)
                if v is None: continue
                if last is not None and last[1] != v: out.append((last[0] + 1, k, '-' + x + ('-' if x == 'k' else '')))
                last = (k, v)
        s.shown = [filecuts.Limit(*x, True, None) for x in out]
        if 'cuts' in s.rules:
            more, s.joined = filecuts.read(s); s.shown += more
            return [tuple(l[:3]) for l in s.shown]
        V = sorted(v for v in s.vars - s.maybe if s.user_data(v)); S = sorted((v, o) for v, o in s.owner.items() if o is not None)
        for (a, f), (b, g) in zip(S, S[1:]):
            q = bisect.bisect_right(V, a)
            if q < len(V) and V[q] < b:
                if g > f: out.append((f + 1, g, 'a variable between two strings'))
        return out

    def settings(s, f):
        """the settings of (-G, -O) the function's code allows, to be tried"""
        g, o = f.sw.get('G'), f.sw.get('O')
        return [(G, O) for G in (True, False) if g in (None, G) for O in (True, False) if o in (None, O)]

    def lined(s, f, z=False):
        """those with line numbers, where its code shows that they can matter"""
        return [(G, O, z, True) for G, O in s.settings(f) if O] if f.joins > 1 else []

    def unlined(s, f, z=False):
        """those without: with -O not where its code excludes that"""
        return [(G, O, z) for G, O in s.settings(f) if not (O and f.joins == 3)]

    def nearest(s, f):
        """the setting under which it came nearest in the trial, if one gave C that compiles"""
        t = {c: v for c, v in s.trial.get(f.start, {}).items() if v is not None}
        return min(t, key=t.get, default=None)

    @staticmethod
    def guess(t, c):
        """how far a function is from being exact under the setting c, by its trials t: {setting: 0, a score, or None}. One not tried so is taken for the better
        of the two that are one step from it, by -Z or by line numbers (exe2c.lines, and the trials of -Z, look at those that can matter). Where it is exact
        with both steps, each that fails alone shows that its step matters: then it is taken for the worse"""
        if c in t: return t[c]
        g, o, z = c[:3]; more = (True,) * o; same, other = c[3:], () if c[3:] else more; d = (g, o, not z, *other); near = [t[k] for k in {(g, o, z, *other), (g, o, not z, *same)} if k in t]
        if not near: return t.get(d, 'not tried')
        return (max if t.get(d) == 0 and other != same else min)(near, key=lambda v: float('inf') if v is None else v)

    def miss(s, f, c, near=True):
        """what is against function f being compiled with (-G, -O, -Z) = c, or with those and line numbers. near: how far a function exact under no setting
        was from being so counts too"""
        g, o, z = c[:3]; y = c[3:]; n = 0.0
        if f.sw.get('G') not in (None, g): n += N['w_seen']
        if f.sw.get('O') not in (None, o): n += N['w_seen']
        if o and not y and f.joins == 3: n += N['w_seen']
        t = s.trial.get(f.start)
        if t and any(v is not None for v in t.values()):
            v = s.guess(t, c); best = min(x for x in t.values() if x is not None)
            # exact under another setting and not under this is a proof: worth one more file, but not two
            # (one function alone in the middle of its file would need a cut on each side), unless the other
            # setting was tried with every compile a function may take (s.firm)
            if v != 'not tried' and (v is None or v > best): n += (N['w_firm'] if f.start in s.firm else N['w_proof'] if 'proof' in s.rules else 1) if best == 0 else N['w_near'] * near
        return n

    def modules(s, default=''):
        """the files: of all the ways to cut the functions that respect limits(), the one with the
        fewest functions against their file's setting plus one for each cut; between equal ones, the
        cuts with the fewest variables used on both sides. default: the switches to give a file
        whose code does not settle one"""
        F = s.fns; n = len(F); users = defaultdict(set); order = {f.start: k for k, f in enumerate(F)}
        for r in s.refs:
            if r.fn is not None and r.space == 'data' and s.mine(r.val): users[r.val].add(order[r.fn])
        cross = [0] * (n + 1)
        for u in users.values():
            for c in range(min(u) + 1, max(u) + 1) if 'crossing' in s.rules else (): cross[c] += 1
        want = tuple(('-' + x) in default.split() for x in 'GOZ'); lines = bool({'-y', '-v'} & set(default.split())); C = [(g, o, z) for g in (True, False) for o in (True, False) for z in (True, False)]
        if 'lines' in s.rules: C += [(*c, True) for c in C if c[1]]
        C.sort(key=lambda c: (sum(a != b for a, b in zip(c, want)) + (c[1] and (len(c) > 3) != lines)))
        pre = [[0.0] for _ in C]
        for f in F:
            for p, c in zip(pre, C): p.append(p[-1] + s.miss(f, c))
        lim = s.limits(); reach = [n] * (n + 1)                  # a file from a ends at reach[a] or before
        for lo, hi, why in lim:
            for a in range(lo): reach[a] = min(reach[a], hi)
        # a function between two files' leans to the one whose variables it uses: lean[b] is of each limit
        # that a file ending before function b can be the first to meet
        lean = [[] for _ in range(n + 1)]
        if 'sides' in s.rules:
            for l, d in zip(s.shown, filecuts.sides(s, s.shown)):
                for c in range(l.lo, l.hi + 1): lean[c].append((l.lo, sum(max(0, v) if q >= c else max(0, -v) for q, v in d.items())))
        top = max(x + sum(v for _, v in y) for x, y in zip(cross, lean)) or 1
        no = {q for a, b in s.joined for q in range(a + 1, b + 1)}
        best = [0.0] + [float('inf')] * n; frm = [0] * (n + 1)
        for b in range(1, n + 1):
            for a in range(b):
                if a in no or reach[a] < b or s.far_code and a and s.para(F[a].start) == s.para(F[a - 1].start): continue
                v = best[a] + min(p[b] - p[a] for p in pre) + (N['w_cut'] + N['w_cross'] * cross[a] / top if a else 0) + N['w_lean'] * sum(w for lo, w in lean[b] if a < lo) / top
                if v < best[b] - 1e-9: best[b], frm[b] = v, a
        cuts = []; b = n
        while b: cuts.append(frm[b]); b = frm[b]
        cuts.reverse(); s.mods = []
        for k, a in enumerate(cuts):
            b = cuts[k + 1] if k + 1 < len(cuts) else n; m = Module(F[a:b]); s.mods.append(m)
            vs = [p[b] - p[a] for p in pre]; low = min(vs); ties = [c for c, v in zip(C, vs) if v == low]; c = ties[0]
            # (with line numbers or without is asked beside the one setting that the file has)
            alone = lambda k: len(k) == len(c) or k[:3] == c[:3]; m.sw = switched(c); m.ties = [k for k in ties[1:] if alone(k)]
            # the settings of -G and -O that only the scores of functions never exact are against
            hold = {k: sum(s.miss(f, k, False) for f in m.fns) for k in C}; m.leans = [k for k, v in zip(C, vs) if k[2] == c[2] and alone(k) and v > low and hold[k] <= hold[c]]
            # settled only by a function whose code excludes the other setting, or that comes back exact
            # under one and not the other: a function that is never exact only leans to a setting. That
            # a file has no -Z is never settled: what needs it shows it, but the decompiler can miss
            # under -Z a function that it finds without
            hard = lambda k: sum(s.miss(f, k) >= 1 for f in m.fns); h = [hard(k) for k in C]; mine = hard(c)
            m.open = [x for q, x in enumerate('GOZ') if x == 'Z' and not c[q] or any(k[q] != c[q] and v <= mine for k, v in zip(C, h))]
            # nor that it has no line numbers
            if 'lines' in s.rules and (len(c) < 4 or any(len(k) < 4 and v <= mine for k, v in zip(C, h))): m.open.append('y')
            m.against = [f for f in m.fns if s.miss(f, c) >= 1]
            got = [(lo, hi, why) for lo, hi, why in lim if lo <= a <= hi] if a else []
            m.why = ', '.join(sorted({w for _, _, w in got})) or ('the switches that decompile it' if a else 'the first')
            m.range = s.span(a, m, s.mods[k - 1] if k else None); m.early = (F[m.range.lo].start, F[m.range.hi].start)
            for f in m.fns: f.module = m
        s.shown_by_code(default)
        for v in s.held: s.consts.pop(v); s.vars.add(v)
        s.held = set(); s.users = users; s.divide_data() if s.huge else filedata.share(s, users); s.unplaced()
        if 'held' in s.rules: s.hold(users)

    def shown_by_code(s, default):
        """-N, -k-, -1 and -Y of each file: m.sure, what its functions' code proves; m.likely, what it hints at. What is not proved is in m.open, and
        gets what is likely, else what the configuration names, else no switch: a file that has one nearly always shows it, and one that has not
        often can not show that. So what the other files have is no better a guess (measured, tools/tests/switchtruth.py), but where some of them
        prove it and none hints at the contrary. Two proofs are of one of two things: with -1 a frame with locals that does not begin with ENTER is
        of -G, or of -Y"""
        for m in s.mods:
            m.sure, m.likely = {}, {}
            for x in 'Nk1Y':
                c = Counter(f.sw[x] for f in m.fns if x in f.sw)
                if c: m.sure[x] = c[True] >= c[False] if x == 'k' else c[True] > c[False] if x == 'N' else c[True] > 0
                h = Counter(f.hint[x] for f in m.fns if x in f.hint) if not c else ()
                if h: m.likely[x] = h[True] > h[False]
                if len(c) == 2: m.open.append(x)
            if s.far_code and 'Y' not in m.sure and 'G' not in m.open and not m.sw['G'] and any(s.no_enter(f) for f in m.fns): m.sure['Y'] = True
            if s.far_code and m.sure.get('Y') is not False and m.sure.get('k') is False:
                # every far function of a file with -Y has a frame: that nothing uses it shows that the file has -Y, or no -k-
                if m.sure.get('Y') or not any(f.sw.get('k') is False and f.code[-1][0].mnemonic == M.RET for f in m.fns): m.likely['k'] = m.sure.pop('k')
        for x in 'Y1Nk':
            for m in s.mods if x == 'k' else ():
                if m.sw['Y']: m.likely.pop('k', None)
            c = Counter(v for m in s.mods for v in [m.sure.get(x, m.likely.get(x))] if v is not None); given = (f'-{x}-' if x == 'k' else '-' + x) in default.split()
            for m in s.mods:
                if x in m.sure or x == 'Y' and not s.far_code: m.sw[x] = m.sure.get(x, False); continue
                m.sw[x] = m.likely.get(x, given or c[True] > 1 and not c[False] or x == 'Y' and bool(getattr(s, 'flat', None))); m.open += [x] * (x not in m.open)

    @staticmethod
    def no_enter(f):
        """compiled with -1, and a frame with locals that does not begin with ENTER: -G has that, and -Y"""
        return f.sw.get('1') and f.framed and f.fn and f.fn.frame > 0 and f.code[0][0].mnemonic != M.ENTER

    def own_switches(s, f):
        """the switches that are not tried, for a compile of a function alone: what its code proves, or its file's. One with a frame that
        nothing uses comes back exact with the frame, and under -k- not for want of what it does not use. A far one under -1 without ENTER can be of
        -G or of -Y: with -Y it has none under either -G"""
        sw = {x: f.sw.get(x, f.module.sure.get(x, f.hint.get(x))) for x in 'Nk1Y'}
        if f.start in s.unused: sw['k'] = False
        if s.far_code and sw['Y'] is None and s.no_enter(f): sw['Y'] = True
        return sw

    def hold(s, users):
        """a number that is a constant or a variable (s.maybe), behind the strings of the file whose functions
        alone read it: a variable there would be another file's. Taken for one file, it has a constant there;
        the doubt stays on record"""
        for m in s.mods:
            a, b = (s.fns.index(f) for f in (m.fns[0], m.fns[-1]))
            first = min((v for v in [*s.strings, *s.consts] if m.data[0] <= v < m.data[1]), default=None)
            for v in sorted(s.maybe):
                if first is not None and first < v < m.data[1] and v in s.vars and v in s.sizes and all(a <= u <= b for u in users.get(v, ())): s.held.add(v)
        for v in s.held: s.consts[v] = s.sizes[v]; s.vars.discard(v)

    def span(s, a, m, before):
        """the filecuts.Limit of the file m that begins with function a: of what shows it, the narrowest
        run of functions. sure None: nothing shows it but the setting under which the functions decompile,
        and a function can also be one the decompiler does not find under the right setting; it would lie
        between the last that is against the one file and the first that is against the other"""
        F = s.fns
        if not a: return filecuts.Limit(0, 0, 'the first', True, None)
        got = [l for l in s.shown if l.lo <= a <= l.hi]
        if got: l = min(got, key=lambda l: (l.hi - l.lo, not l.sure)); return l._replace(why=', '.join(sorted({g.why for g in got if g[:2] == l[:2]})), sure=any(g.sure for g in got if g[:2] == l[:2]))
        c, old = (setting(x.sw) for x in (m, before)); lo = hi = a
        while lo > s.fns.index(before.fns[0]) + 1 and s.miss(F[lo - 1], c) < 1: lo -= 1
        while hi + 1 < len(F) and F[hi] is not m.fns[-1] and s.miss(F[hi], old) < 1: hi += 1
        return filecuts.Limit(lo, hi, m.why, None, None)

    # ================================================================ names and objects
    def names(s):
        """the starts that have a name, and the name and offset of any address"""
        # (a string that code reads a letter of, `"-"[0]`, is one like the rest: nothing of a file's own lies behind its first string)
        s.starts = sorted(s.vars); s.count = Counter(); s.name_of = {}
        # _stklen can be the program's own variable: it takes the place of the library's
        for v in s.starts: s.name_of[v] = n = s.libdata[v] if v == s.stack or 'called' in s.rules and v in s.libdata and s.mine(v) else f'_g_{v:04X}'; s.given[n] = f'DS:{v:04X}'
        for f in s.fns: s.func(f.start)
        for r in s.refs + s.dref:
            if r.space == 'data': s.count[r.val] += 1

    def var(s, v):
        """(name, offset in it) of a DGROUP address outside the strings"""
        if not s.mine(v):
            p = s.lib_place(v)
            if p: s.given[p[0]] = f'DS:{v - p[1]:04X}'; return p
            s.given[f'_g_{v:04X}'] = f'DS:{v:04X}'; return f'_g_{v:04X}', 0
        k = bisect.bisect_right(s.starts, v) - 1
        a = s.starts[k] if k >= 0 else v
        w = a if v in s.halves else v; s.given.setdefault(s.name_of.get(w, f'_g_{w:04X}'), f'DS:{w:04X}')
        if k < 0 or s.user_bss(v) != s.user_bss(a): return f'_g_{v:04X}', 0
        if v in s.halves or v == a: return s.name_of[a], v - a
        return f'_g_{v:04X}', 0

    def func(s, v):
        n = s.at[v].name if v in s.at else s.lib.get(v) or f'_sub_{s.base + v:X}'
        s.given[n] = s.where(v); return n

    def routine(s, r):
        """the name of a routine in another segment, or of one of this that is called far (GRAPHICS.LIB's are)"""
        if not s.far_code and r.add == 0 and (r.val in s.at or r.val in s.lib): return s.func(r.val)
        n = f'_sub_{s.base + r.val:X}'; s.given[n] = f'{r.add:04X}:{r.val - r.add * 16:04X}'; return n

    def segment_name(s, p):
        n = f'_seg_{p:04X}'; s.given[n] = f'{p:04X}:0000'; return n

    def rename(s, new):
        """variables with another name in the files' C, {name: new name}: one that adds something at its end. An
        object to link with that C has it too (module_object's `new`); those of objects/ keep the first"""
        s.new = dict(new)
        for a, b in new.items(): s.given[b] = s.given[a]

    def write(s):
        d = os.path.join(s.out, 'objects'); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
        s.nfix = 0; s.given = {}; s.names()
        code = defaultdict(list)
        for r in s.refs: code[s.at[r.fn].module.name].append(r)
        for m in s.mods:
            b = s.module_object(m, code[m.name], [r for r in s.dref if m.data[0] <= r.at - s.dg < m.data[1]])
            open(os.path.join(d, m.name + '.OBJ'), 'wb').write(b); s.write_strings(os.path.join(d, m.name), m)
        if s.bare:
            with open(os.path.join(s.out, 'nocode.tsv'), 'w') as o:
                o.write('# file with no function\tits data\tits segment\n')
                for x in s.bare.values():
                    if x.data: open(os.path.join(d, x.name + '.OBJ'), 'wb').write(s.module_object(x, [], [r for r in s.dref if x.data[0] <= r.at - s.dg < x.data[1]])); o.write(f'{x.name}\t{x.data[0]:04X}-{x.data[1]:04X}\t{x.para:04X}\n')
        s.tables()
        if s.flat:
            says = "the linker's table of segments says" if s.huge and s.order else 'its strings say'
            with open(os.path.join(s.out, 'overlays.tsv'), 'w') as o:
                o.write(f'# the EXE has overlays, and is read with their code inside the image (tools/ovlflat.py), which is {s.flat["moved"]:X} paragraphs longer for it: an overlay\'s code is in front of the root\'s file its own was linked before, as far as {says}, or else behind the root\'s code, at {s.flat["at"]:04X}\n# stub (paragraph in the EXE)\tcode (paragraph as read)\tbytes\tin the file\tin front of (address in the EXE)\tentries\n')
                for (p, q, n, off, ents), x in zip(s.flat['overlays'], s.flat['before']): o.write(f'{p:04X}\t{q:04X}\t{n}\t{off:X}\t{"-" if x is None else f"{x:04X}"}\t{" ".join(f"{x:04X}" for x in ents)}\n')
                for x in s.order_open: o.write(f'# {x}\n')
                for a in s.flat['left']: o.write(f'# a reference to a stub\'s entry in a form that is not turned back, at {a:04X}\n')

    def sure_strings(s, m):
        """the offsets in module m's _DATA where a string begins and no doubt is on record: a text
        only pointed to, by one function and once, in the order of the functions, and with another
        string between it and the variable before"""
        doubt = {d['val'] for d in s.doubts if d['kind'] == 'string or variable'}
        return [v - m.data[0] for v in sorted(s.strings) if m.data[0] <= v < m.data[1] and v not in doubt]

    def write_strings(s, stem, m):
        with open(stem + '.strings', 'w') as o: o.write(''.join(f'{v}\n' for v in s.sure_strings(m)))
        with open(stem + '.constants', 'w') as o: o.write(''.join(f'{v - m.data[0]} {n}\n' for v, n in sorted(s.consts.items()) if m.data[0] <= v < m.data[1]))

    # ---- the control: faults planted in the object of one function's module
    FAULTS = ('missing', 'invented', 'elsewhere')

    def fault(s, f, kind):
        """(the object of f's module with one fault in f, what was planted), or None when f has no
        place for it. missing: one address without its fixup. invented: a constant of the code with a
        fixup it does not have. elsewhere: a fixup that points to the next variable"""
        m = f.module; refs = [r for r in s.refs if s.at[r.fn].module is m]; mine = [r for r in refs if r.fn == f.start and r.space == 'data' and r.form in ('direct', 'indexed') and s.mine(r.val) and r.val not in s.early]
        if kind == 'invented':
            held = {r.at for r in refs}
            for i, c in f.code:
                if not (c.has_immediate and c.immediate_size == 2) or i.op_count and i.op0_kind == OpKind.REGISTER and i.op0_register == R.SP or i.mnemonic in (M.RET, M.ENTER) or i.op_kind(i.op_count - 1) != OpKind.IMMEDIATE16: continue
                at = i.ip + c.immediate_offset; v = i.immediate(i.op_count - 1) & 0xFFFF
                if at not in held and at not in s.rel: refs.append(Ref(at, v, 'data', 'imm', True, 'planted', f.start, i.ip)); what = f'{at:04X}: {v:04X}'; break
            else: return None
        else:
            if not mine: return None
            r = mine[len(mine) // 2]; refs.remove(r); what = f'{r.at:04X}: {r.val:04X}'
            if kind == 'elsewhere':
                k = bisect.bisect_right(s.starts, r.val)
                if k >= len(s.starts): return None
                q = Ref(r.at, s.starts[k], r.space, r.form, r.sure, r.why, r.fn, r.ip, r.size); refs.append(q); what += f' to {q.val:04X}'
        n = s.nfix; b = s.module_object(m, refs, [r for r in s.dref if m.data[0] <= r.at - s.dg < m.data[1]]); s.nfix = n
        return b, what

    def aligned(s, m):
        """how many of the last bytes of m's _DATA are the linker's. It begins each _DATA at the alignment its object asks for, a
        word (initpool.c), and a paragraph in the emulator's first module (FPINIT), and fills with zeros. The file's pool is
        the last it has: zeros behind it that nothing refers to are not the file's"""
        if 'parts' not in s.rules or m.row is not None: return 0            # (or the linker's table has said where it ends)
        e = m.data[1]; n = 2
        if s.huge and e == s.held_data and (s.cut_data is not None or e == len(s.image) - s.dg): return 0             # the image ends with the last byte the linker was given
        if e == s.lib_data and 'paragraph' in s.rules: n = max([2] + [o['align'][k] for _, _, segs, o in s.libmods.values() for k, g in enumerate(o['segs']) if g and g[0] == '_DATA' and g[2] and segs.get('_DATA', (None,))[0] == e])
        return next((k for k in range(n - 1, 0, -1) if e % n == 0 and m.data[0] < e - k and not any(s.ds[e - k:e]) and any(v + q == e - k for d in (s.strings, s.consts) for v, q in d.items())
                     and not any(filecuts.pointed(s, a) for a in range(e - k, e))), 0)

    def module_object(s, m, refs, drefs, new={}, order=None, rows=(), stub=False):
        """rows: its rows of the start-up's tables, [(segment's name, its bytes, {place: a fixup with a name})]"""
        ext = []; fx = {1: {}, 2: {}}
        num = {}
        def E(n):
            if n not in num: ext.append(new.get(n, n)); num[n] = len(ext)
            return num[n]
        text = bytearray(s.image[m.start:m.end]); dat = bytearray(s.ds[m.data[0]:m.data[1] - s.aligned(m)])
        if s.huge and getattr(s, 'flat', None) and not m.apart and m.row is None: del dat[max(0, s.flat['ends'].get(s.dpara.get(s.para(m.start)), s.dg + m.data[1]) - s.dg - m.data[0]):]        # the linker's table of segments has its end
        CS = (5, None); DS = CS if s.huge else (1, 1)            # (in huge the data are in no group: each fixup is from its target's own segment)
        def target(r):
            """(frame, (method, index), the value the bytes hold) for an address"""
            v = r.val
            if r.form == 'indexed' and v in s.early: n, o = s.var(s.early[v]); return DS, (2, E(n)), (v - s.early[v] + o) & 0xFFFF
            if r.space == 'fardata': return CS, (2, E(s.far_name(r.add))), v
            if r.space == 'code':
                if m.start <= v < m.end: return CS, (0, 1), v - m.start
                return CS, (2, E(s.func(v))), 0
            # (in huge a variable of the file itself is reached by its segment when it was declared `extern` before it was defined, as a header
            # does; a function says so of it, and the C of one that has only its definition would reach it by DS: extdecl.c:677)
            if r.at in s.far_of and not (v in s.strings or v in s.values or v in s.consts): n, o = s.var(v); return CS, (2, E(n)), o
            # (`a[i - 100]`, `a[i + 100]`: the offset of DS is below the file's segment or behind it, where the linker lets it reach nothing else)
            if (m.data[0] <= v < m.data[1] or s.huge and v < m.data[0]) and r.ip in s.near_of and r.fn is not None and s.near_of[r.ip] != s.dpara.get(s.para(m.start)): n, o = s.var(v); return CS, (2, E(n)), o
            if m.data[0] <= v < m.data[1] or s.huge and r.form == 'indexed' and r.at not in s.far_of and r.fn is not None: return DS, (0, 2), v - m.data[0] & 0xFFFF
            if m.bss[0] <= v < m.bss[1]: return DS, (0, 3), v - m.bss[0]
            if v in s.strings or v in s.values or v in s.consts: s.given[f'_g_{v:04X}'] = f'DS:{v:04X}'; return DS, (2, E(f'_g_{v:04X}')), 0
            n, o = s.var(v)
            # (`extern int near x` of another file: the offset it has in that one's segment, though DS is this one's)
            if r.ip in s.near_of and r.fn is not None: return CS, (2, E(n)), o
            # (in huge, through DS and yet not this file's: no file is known to have it. The offset is from this file's segment all the same)
            if s.huge and r.at not in s.far_of and r.fn is not None: return (0, 2), (2, E(n)), o
            return CS if r.ip in s.checks else DS, (2, E(n)), o          # the compiler's own name has no group
        for r in refs:
            at = r.at - m.start
            if r.space == 'code' and r.form == 'call' and r.loc == 3:
                fr, t, held = target(r); fx[1][at] = (3, True, fr, t); struct.pack_into('<HH', text, at, held, 0); continue
            if r.space == 'code' and r.form == 'call':
                if m.start <= r.val < m.end: struct.pack_into('<H', text, at, (r.val - r.at - 2) & 0xFFFF); continue
                fx[1][at] = (1, False, CS if not s.far_code or s.para(r.val) == s.para(m.start) else (0, 1), (2, E(s.func(r.val)))); struct.pack_into('<H', text, at, 0); continue
            if r.space == 'far':
                fx[1][at] = (3, True, CS, (2, E(s.routine(r)))); struct.pack_into('<HH', text, at, 0, 0); continue
            if r.space == 'seg':
                if s.huge and r.val in s.data_paras:
                    v = s.seg_of.get(r.at); own = v is None and r.val == s.dpara.get(s.para(m.start)) or v is not None and target(Ref(next(x for x, y in s.far_of.items() if y[1] == r.at), v, 'data', 'imm', True, '', r.fn, r.ip))[1] == (0, 2)
                    fx[1][at] = (2, True, CS, (0, 2) if own else (2, E(s.var(v)[0] if v is not None else s.segment_name(r.val))))
                elif r.at in s.seg_of and not any(s.seg_of[r.at] in x for x in (s.strings, s.values, s.consts)): fx[1][at] = (2, True, CS, (2, E(s.var(s.seg_of[r.at])[0])))
                elif r.val == s.r.dgroup: fx[1][at] = (2, True, DS, (1, 1))
                elif r.val in s.far_vars: fx[1][at] = (2, True, CS, (2, E(s.far_name(r.val))))
                else:
                    # the segment half of a function's address: the function its offset half names
                    q = min((x for x in refs if x.space == 'code' and x.form == 'imm' and x.add == r.val and abs(x.at - r.at) < 16), key=lambda x: abs(x.at - r.at), default=None)
                    fx[1][at] = (2, True, CS, (0, 1) if (m.start <= q.val < m.end if q else r.val == s.para(m.start)) else (2, E(s.func(q.val) if q else s.segment_name(r.val))))
                struct.pack_into('<H', text, at, 0); continue
            fr, t, held = target(r); loc = 1
            # the compiler has the offset of a far address of a function as one the loader resolves (location 5), and for that one, in an
            # overlaid file, the linker takes the entry in the stub: of the file's own functions only this tells it from a plain offset
            if stub and s.entries(m) and r.space == 'code' and t == (0, 1) and any(x.space == 'seg' and x.val == r.add and 0 < abs(x.at - r.at) < 16 for x in refs): loc = 5
            # with -Y it has that for every far address of a function, of other files too, and for what the stack check compares with
            if m.sw.get('Y') and (r.ip in s.checks and r.space == 'data' or r.space == 'code' and r.form == 'imm' and any(x.space == 'seg' and x.val == r.add and 0 < abs(x.at - r.at) < 16 for x in refs)): loc = 5
            fx[1][at] = (loc, True, fr, t); struct.pack_into('<H', text, at, held)
        for r in drefs:
            at = r.at - s.dg - m.data[0]; size = 4 if r.loc == 3 else 2
            if at + size > len(dat): continue
            if r.space == 'far': fx[2][at] = (3, True, CS, (2, E(s.routine(r)))); dat[at:at + 4] = bytes(4); continue
            fr, t, held = target(r); fx[2][at] = (r.loc, True, fr, t); struct.pack_into('<H', dat, at, held)
            if size == 4: dat[at + 2:at + 4] = b'\0\0'
        for a, n in s.fp.items():
            if m.start <= a < m.end: fx[1][a - m.start] = (1, True, (4, None), (2, E(n)))
        # the file with `main` asks the linker for the module that makes argv, when main has parameters: no other file does
        if 'argv' in s.rules and '__setargv__' in s.libpubs and any(f.name == '_main' for f in m.fns): E('__setargv__')
        s.nfix += len(fx[1]) + len(fx[2]); tables = []
        for which, body, F in rows:
            tables.append((2, which, which.strip('_') + 'DATA', body)); fx[3 - s.huge + len(tables)] = {a: (loc, True, CS, (2, E(n))) for a, (loc, n) in F.items()}
        data = dat if not s.huge or m.data[1] <= s.held_data else objwrite.Short(dat[:max(0, s.held_data - m.data[0])], len(dat))
        segs = [(1, (m.name if s.far_code else '') + '_TEXT', 'CODE', text), (2, m.name + '_DATA' if s.huge else '_DATA', 'DATA', data), *([] if s.huge else [(2, '_BSS', 'BSS', m.bss[1] - m.bss[0])]), *tables]
        named = lambda part: [(new.get(s.name_of[v], s.name_of[v]), v - part[0]) for v in s.starts if part[0] <= v < part[1]]
        pubs = [(0, 1, stub and s.entries(m) or [(f.name, f.start - m.start) for f in m.fns]), (int(not s.huge), 2, named(m.data)), *([] if s.huge else [(1, 3, named(m.bss))])]
        if m.row == (): segs, pubs, fx = segs[:1], pubs[:1], {1: fx[1]}         # the assembler's: it has no such segment
        if s.huge and m.apart: segs, pubs, fx, order = s.apart(m, segs, pubs, fx, order)
        return objwrite.write(m.name + '.C', segs, [] if s.huge else [('DGROUP', [2, 3])], ext, pubs, fx, order, borland=bool(stub and s.entries(m)))

    # ================================================================ the tables
    def tables(s):
        W = lambda n: open(os.path.join(s.out, n), 'w')
        b = {True: '+', False: '-', None: '?'}
        sw = lambda d: ' '.join(f'{x}{b[d.get(x)]}' for x in SWITCHES if x not in '1Yy' or (d.get(x) if x == 'y' else d.get(x) is not None))
        with W('modules.tsv') as o:
            o.write('# module\tfirst\tlast\t_DATA\t_BSS\tswitches seen (+ given, - not, ? the code does not say)\tcould begin between\twhy it begins\n')
            for m in s.mods: o.write(f'{m.name}\t{m.start:04X}\t{m.end - 1:04X}\t{m.data[0]:04X}-{m.data[1]:04X}\t{m.bss[0]:04X}-{m.bss[1]:04X}\t{sw(m.sw)}\t{m.early[0]:04X}-{m.early[1]:04X}\t{m.why}\n')
        F = s.fns
        with W('limits.tsv') as o:
            o.write('# taken\tfrom\tto\thow\twhat shows it: a file begins with one of the functions from..to (shown, likely); the decompiler finds them only under other switches, which is no proof (tried); or a file could begin with any of them and nothing says so (unknown)\n')
            for m in s.mods:
                l = m.range; a = F.index(m.fns[0])
                if a: o.write(f'{m.start:04X}\t{F[l.lo].start:04X}\t{F[l.hi].start:04X}\t{"tried" if l.sure is None else "shown" if l.sure else "likely"}\t{l.why}\n')
                for lo, hi in [] if s.far_code else filecuts.unknown(a, a + len(m.fns) - 1, s.joined): o.write(f'\t{F[lo].start:04X}\t{F[hi].start:04X}\tunknown\t\n')
        with W('data.tsv') as o: filedata.table(s, s.users, o)
        with W('switches.tsv') as o:
            o.write('# module\tfirst\tlast\tfunctions\tswitches\tnot settled by the code\n')
            for m in s.mods: o.write(f"{m.name}\t{m.start:04X}\t{m.end - 1:04X}\t{len(m.fns)}\t{' '.join('-' + x + ('-' if x == 'k' else '') for x in 'GONkZ1Yy' if m.sw.get(x))}\t{' '.join('-' + x + ('-' if x == 'k' else '') for x in m.open)}\n")
        with W('functions.tsv') as o:
            o.write('# module\tstart\tend\tname\tswitches seen\tnote\n')
            for f in s.fns: o.write(f'{f.module.name}\t{f.start:04X}\t{f.end:04X}\t{f.name}\t{sw(f.sw)}\t{f.note or ""}\n')
        one = 0
        with W('names.tsv') as o:
            o.write('# address\tname\tplaces that hold it\twhat\n')
            for v in s.starts:
                n = s.count[v] + sum(s.count[x] for x in (v + 2,) if x in s.halves); one += n == 1
                o.write(f'DS:{v:04X}\t{s.name_of[v]}\t{n}\tvariable\n')
            for v in sorted(s.values): o.write(f'DS:{v:04X}\t\t{s.count[v]}\tvalues of a local, {s.values[v]} bytes\n')
            for v in sorted(s.consts): o.write(f'DS:{v:04X}\t\t{s.count[v]}\tconstant of {s.consts[v]} bytes\n')
            for v in sorted(s.strings): o.write(f'DS:{v:04X}\t\t{s.count[v]}\tstring of {s.strings[v]} bytes\n')
            for f in s.fns: o.write(f'{s.where(f.start)}\t{f.name}\t{sum(r.val == f.start and r.space == "code" and r.form != "table" for r in s.refs + s.dref)}\tfunction\n')
        with W('doubts.tsv') as o:
            o.write('# where\tin function\tvalue\tthe doubt\ttaken for\twhy\n')
            for d in sorted(s.doubts, key=lambda d: (d['kind'], d['at'])):
                w = f'DS:{d["at"] - s.dg:04X}' if d['at'] >= s.dg else s.where(d['at'])
                o.write(f'{w}\t{s.at[d["fn"]].name if d["fn"] is not None else ""}\t{d["val"]:04X}\t{d["kind"]}\t{d["taken"]}\t{d["why"]}\n')
        c = Counter((d['kind'], d['taken']) for d in s.doubts)
        sure = sum(len(s.sure_strings(m)) for m in s.mods)
        s.summary = dict(functions=len(s.fns), bytes=sum(f.end - f.start for f in s.fns), other_routines=len(s.others), modules=len(s.mods),
                         fixups=s.nfix, variables=len(s.starts), strings=len(s.strings), sure_strings=sure, one_witness=one, library=len(s.libmods), found_by=s.found_by,
                         doubts={f'{k}, taken for a {t}': n for (k, t), n in sorted(c.items())}, listing=s.use_listing)
        if s.table.unknown(s): s.summary['table'] = s.table.unknown(s)
        json.dump(s.summary, W('summary.json'), indent=1)

    def overlays(s):
        """[(the stub's paragraph, where its code is in the file, bytes of code, bytes of its fixups, [where each entry is in that
        code])] of an EXE linked with /o. TLINK writes `FBOV`, the size of what follows, and where its table of segments is and
        how many it has, right behind the image; a segment with flags 3 there is the stub of an overlaid one: `int 3Fh`, the
        place of its code from the end of that header, the sizes, the number of entries, and from 20h on an entry of five bytes
        for each public function (`int 3Fh`, its offset, 0), which is what a far call to it reaches (config.segtable,
        profiles/borland-tc101/linker.md)"""
        return ovlflat.stubs(s.cfg.whole)
        t = s.cfg.segtable(); e = s.cfg.exe; m = s.cfg.mz(); out = []
        for p, _, flags, _ in t[1] if t else ():
            a = m['hdr'] + p * 16
            if flags != 3 or e[a:a + 2] != b'\xCD\x3F': continue
            code, fix, n = struct.unpack_from('<3H', e, a + 8); out.append((p, m['end'] + 16 + struct.unpack_from('<I', e, a + 4)[0], code, fix, [w16(e, a + 0x20 + 5 * k + 2) for k in range(n)]))
        return out

    def entries(s, m):
        """the publics of an overlaid file's code, or None for another: TLINK gives every public of an overlaid segment an entry
        in its stub, numbered from the last the object lists (profiles/borland-tc101/linker.md). So the functions with an entry
        are its publics, the last entry's first, and one with none was static. The object the link gets has these (stub=True
        in module_object); the one in objects/ names every function, as any file's does"""
        v = next((v for v in s.flat['overlays'] if v[1] * 16 == m.start), None) if s.flat else None
        return v and [(s.at[m.start + o].name, o) for o in reversed(v[4]) if m.start + o in s.at]

    def analyse(s, fresh=True):
        def read(): s.load(fresh); s.find(); s.pending = []; s.decided = []; s.refs_of_code(); s.refs_of_data(); s.split_data(); s.signs(); s.modules(s.cfg.c_opts)
        s.near_of = {}; s.other_ds = {}; s.near_open = []; s.gaps = []; read()
        # the overlaid files were read behind the root's: where the data says they were linked among them, read again so
        s.loose = set(); s.told = set(); s.gaps = []; b = s.linked_before() if s.flat and 'interleaved' in s.rules and not any(s.flat['before']) else None; loose, told, gaps = s.loose, s.told, s.gaps; s.gaps = []
        if b and any(b): s.__init__(*s.init_args, before=b); read()
        # and with what a file reaches through DS and another has: such a place is no variable's of the file it seemed to lie in
        near = s.near_others()
        if near: s.__init__(*s.init_args, before=b if b and any(b) else None); s.near_of = near; read()
        s.doubts += s.near_open
        if s.flat and not (s.huge and s.order):
            s.gaps = gaps
            for k, q in s.unplaced():
                if q and isinstance(k, str): s.order_open.append(f'{k} has no string that is seen to be its own, and nothing says which files\' data it lies between: of {q} limits of data there the place is shown, and not which file begins at it')
                elif q and k not in loose: s.order_open.append(f'the overlaid file with its stub at {s.flat["overlays"][k][0]:04X} has no variable or string that is seen to be its own: it can lie anywhere between the overlaid files beside it, so of {q} limits of data there the place is shown, and not which file begins at it')
            for k in sorted(loose): s.order_open.append(f'the overlaid file with its stub at {s.flat["overlays"][k][0]:04X} has data and no string of its own: ' + ('it is taken for linked where the variables lie that only it uses, which is likely and not sure' if k in told else 'nothing says where it was linked, and ' + ('it is taken with the overlaid file beside it' if b and any(b) else 'it is taken behind the root')))
        return s

    def unplaced(s):
        """[(overlay, or what to call another file, how many limits)] for the files that nothing places (s.gaps): of a limit of the data where one
        could lie the place is shown, and not which file begins at it (its Part is then likely), nor which ends (s.ends: {the file's number: how sure},
        where that is another thing). Shown all the same: a file whose own string begins there, or whose own pool ends there. Each time the data are divided"""
        P = s.parts['data'] if s.gaps else (); no = {d['val'] for d in s.doubts if d['kind'] == 'string or variable'} | {r.val for r in s.dref if r.space == 'data'}
        own = [(v, filedata.even(v + (s.strings.get(v) or s.consts[v])), s.fns[o].module) for v, o in s.owner.items() if o is not None and v not in no and s.fns[s.shared.get(v, o)].module is s.fns[o].module]
        first = {(a, m) for a, _, m in own}; last = {(b, m) for _, b, m in own}; out = []; open_ = set(); s.ends = {}
        for k, x, y in s.gaps:
            L = [n for n, p in enumerate(P[:-1]) if n and p.how == 'shown' and x < p.lo <= y]; b = [n for n in L if (P[n].lo, s.mods[n]) not in first]
            s.ends.update({n - 1: 'shown' if (P[n].lo, s.mods[n - 1]) in last else 'likely' for n in L}); open_.update(b); out.append((k, len(b)))
        for n in open_: P[n] = P[n]._replace(how='likely')
        return out

    def mute(s, span, over, out):
        """the files of the root with no string of their own (span: the others' first and last), and the files with no code, which only the linker's table
        shows. The order of the root's is known, and that of the overlaid, and not whether one of the root was linked before an overlaid file
        beside it: the same variables in the one or in the other give one EXE. What can tell is how many files begin between two strings of
        known files: the last of them has the second string, and each of the others is one of these. Where that takes them all, the
        overlays go in front of the right ones (out); else the limits there are open (s.gaps)"""
        def around(k): return max((span[m][1] for m, o in over.items() if m in span and o < k), default=-1), min((span[m][0] for m, o in over.items() if m in span and o > k), default=s.lib_data)
        # (a segment with no byte is where the next file's begins, and before it. hollow: how many overlaid files with code are before it)
        roots = sorted([(m.start, True) for m in s.mods if m.start not in over] + [(a, False) for a in s.flat['empty']]); begins = [v for v, sure in filecuts.begins(s).items() if sure]
        known = [k for k, (a, code) in enumerate(roots) if code and a in span]; hollow = [around(h - .5) for h in s.flat['hollow']]; silent = hollow + [around(o) for m, o in over.items() if m not in span]
        s.gaps += [('an overlaid file with no code', x, y) for x, y in hollow]
        for i, j in zip([None, *known], [*known, None]):
            run = roots[0 if i is None else i + 1:j]; nxt = None if j is None else roots[j][0]
            x = -1 if i is None else span[roots[i][0]][1]; y = s.lib_data if j is None else span[nxt][0]
            among = sorted((m for m in over if m in span and x < span[m][0] < y), key=span.get); other = any(a < y and b > x for a, b in silent); mute = all(code for _, code in run)
            if not run or mute and not among and not other: continue                 # the order of the root is all there is
            n = 0; put = {}; at = x
            for m in [*among, nxt]:
                n += max(0, sum(at < v <= (y if m is None else span[m][0]) for v in begins) - (m is not None))
                if m in over: put[over[m]] = run[n][0] if n < len(run) else nxt; at = span[m][1]
            if n == len(run) and mute and not other: out[:] = [put.get(o, r) for o, r in enumerate(out)]
            else: s.gaps += [(f'the file of the root at {a:04X} (address in the EXE)' + ('' if code else ', with no code,'), x, y) for a, code in run]

    def beside(s, over, known, span, by, ovs):
        """{overlay: the root's file it goes in front of} for the overlaid files with data and no string (s.loose), as far as the variables that only one file
        uses say it. Such a file lies in the gap between two files with strings; there each file's own variables have a stretch, and
        the one of this file has to lie apart from the others'. It is likely and no more: a file beside it could define what only this one uses"""
        out = {}; at = {k: m for m, k in over.items()}; own = defaultdict(set)
        for v, ms in by.items():
            if len(ms) == 1: own[next(iter(ms))].add(v)
        for k in sorted(s.loose - known):
            m = at[k]; L = own[m]; lo = max((b for a, b in span.values() if b < min(L)), default=-1); hi = min((a for a, b in span.values() if a > max(L)), default=1 << 30)
            # (all its variables in one gap, and no string of another between them)
            if any(min(L) <= x <= max(L) for ab in span.values() for x in ab) or max(L) >= s.lib_data: continue
            near = {f.start: {v for v in own[f.start] if lo < v < hi} for f in s.mods if f.start != m}; near = {f: v for f, v in near.items() if v}
            if any(min(v) < max(L) and max(v) > min(L) for v in near.values()): continue
            begins = {f: min([*near.get(f, ()), *span.get(f, ())[:1]]) for f in {*near, *span} if f not in over}; nxt = min((f for f in begins if begins[f] > max(L)), key=begins.get, default=None)
            # the order of the overlays holds for it too, and the root's
            place = lambda x: float('inf') if x is None else x
            if any(place(nxt) < place(next((r for r in sorted(span) if r not in over and span[r][0] > span[q][0]), None)) for q in ovs if over[q] < k) or any(f < place(nxt) and begins[f] > max(L) for f in begins) or any(f > place(nxt) and begins[f] < min(L) for f in begins): continue
            out[k] = nxt
        return out

    def linked_before(s):
        """for each overlay, where the root's file begins that it was linked in front of (None: behind them all), or None when the
        data does not say one order. The linker lays the _DATA of all the files in the order of the link, the root's and the
        overlaid alike, and the code of the overlaid apart: what tells where an overlaid file was is its own data, and of that
        only a string is surely its own (the compiler gives it no name: no other file reaches it). So each file that has
        strings no other file points to has a stretch of _DATA; the stretches must lie apart, and in the order of the root's
        files and in that of the overlays; an overlay goes in front of the first root file whose stretch is higher. One with
        no string of its own goes where its own variables lie (beside), or else with the overlay before it (with the next one, when it is the first)"""
        if s.huge and s.order:
            # (the linker's table of segments says it: hugedata.link_order)
            nxt = None; out = []
            for kind, x, _ in reversed(s.order):
                if kind == 'root': nxt = s.flat['table'][x][1]
                elif s.flat['stubs'][x] is not None: out.append(nxt)
            return out[::-1]
        over = {q * 16: k for k, (_, q, _, _, _) in enumerate(s.flat['overlays'])}; mod = lambda a: next((m for m in s.mods if m.start <= a < m.end), None)
        users = defaultdict(set); direct = sorted({r.val for r in s.refs if r.space == 'data' and r.form in ('direct', 'indexed')})
        for r in s.refs:
            # (what an instruction reads or writes by its address, there or inside it, is a variable: as split_data has it)
            t = s.text(r.val) if r.space == 'data' and r.form in ('imm', 'pointer') and r.fn is not None else 0; k = bisect.bisect_left(direct, r.val)
            # (and a text of one character can as well be a number: N short_text)
            if t > N['short_text'] and mod(r.fn) and not (k < len(direct) and direct[k] < r.val + t): users[r.val].add(mod(r.fn).start)
        for r in getattr(s, 'dref', []):
            if r.space == 'data' and r.val in users: users[r.val].add(None)                 # a pointer in data: whose, is not known
        # (an overlaid file with a variable that no other file names, and no string, can have been anywhere between its neighbours)
        by = defaultdict(set)
        for r in s.refs:
            if r.space == 'data' and r.form in ('direct', 'indexed') and r.fn is not None and s.user_data(r.val): by[r.val].add((mod(r.fn) or s.mods[0]).start)
        s.loose = {over[m] for ms in by.values() if len(ms) == 1 for m in ms if m in over}
        span = {}
        for v, ms in users.items():
            if len(ms) == 1 and None not in ms: m = next(iter(ms)); lo, hi = span.get(m, (v, v)); span[m] = min(lo, v), max(hi, v)
        seq = sorted(span, key=lambda m: span[m]); s.loose -= {over[m] for m in span if m in over}
        if any(span[a][1] >= span[b][0] for a, b in zip(seq, seq[1:])): return None
        roots = [m for m in seq if m not in over]; ovs = [m for m in seq if m in over]
        if roots != sorted(roots) or ovs != sorted(ovs): return None
        out = [None] * len(over); known = set()
        for m in ovs:
            nxt = next((r for r in roots if span[r][0] > span[m][0]), None); out[over[m]] = nxt; known.add(over[m])
        if 'ownvars' in s.rules:
            for k, nxt in s.beside(over, known, span, by, ovs).items(): out[k] = nxt; known.add(k); s.told.add(k)
            # one that nothing places can lie anywhere between the overlays beside it: which file begins at a limit there is not shown
            end = lambda k: span[at[k]][1] if at[k] in span else max(own[at[k]]); first = lambda k: span[at[k]][0] if at[k] in span else min(own[at[k]])
            at = {k: m for m, k in over.items()}; own = {m: {v for v, ms in by.items() if ms == {m}} for m in over}
            s.gaps = [(k, max((end(j) for j in known if j < k), default=-1), min((first(j) for j in known if j > k), default=s.lib_data)) for k in range(len(out)) if k not in known]
        s.mute(span, over, out)
        # where a root file begins is where its segment does
        last = None
        for k in range(len(out)):
            if k in known: last = out[k]
            elif any(j < k for j in known): out[k] = last
            else: out[k] = out[min(known)] if known else None
        return out


def main(argv):
    path, a = config.pop_config(argv); out = None; lst = True; rules = RULES
    while a:
        x = a.pop(0)
        if x == '--out': out = a.pop(0)
        elif x == '--no-listing': lst = False
        elif x == '--without': rules = tuple(r for r in rules if r not in a[0].split(',')); a.pop(0)
        else: sys.exit(__doc__)
    p = Program(path, out, lst, rules).analyse(); p.write()
    for k, v in p.summary.items(): print(f'{k}: {v}')


if __name__ == '__main__':
    main(sys.argv[1:])

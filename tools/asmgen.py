"""First-draft TASM 2.0 source for a DOS assembly segment, from the EXE bytes.

    python3 tools/asmgen.py SEGNAME [--fix] [--keep-db] [--no-near-names] > <src>/SEGxxx.ASM

TASM 2.0 specific (profiles/borland-tc101/assembler.md has the rules it encodes). The target
table gives base, size, org and the procs; the IDA listing ([binary] listing) tells code
from data; symbols.tsv names far calls, segment values,
near data and the procs themselves. Resident segments only: relocations come from the MZ
header. Notes on stderr: procs whose symbols.tsv name differs from the table, names longer
than match.py looks up, and table procs that fall inside an instruction.

- Code is decoded with iced-x86 where IDA has instructions and at every table proc; the rest
  is db/dw, split at labels, with relocated words as `dw seg NAME`. IDA's undefined `db` runs
  that disassemble cleanly up to a return or jump (jmp $+2 doesn't count) are decoded as code
  too (unreached handlers); --keep-db leaves them as data. Anything beyond 386/387 stops a
  decode (data that looks like code).
- Labels: table procs (public, `_name`, near or far by their first return), near branch
  targets, cs: data references inside the segment and far calls into it (L + segment
  offset in hex); a target inside an instruction becomes `L equ $+n`.
- TASM 2.0 single pass: a forward jmp/jcc followed by its nop padding is written plainly and
  the nops dropped; an unpadded forward one is written `short`; backward ones plainly, except a
  near one TASM would shorten, written as bytes (`db 0E9h` / `dw L-$-2`). A forward
  `push cs; call near; nop` is `call far ptr P`, a backward `push cs; call near` to a far proc
  is `call P`, a near call to a far proc is `call near ptr P`. A far call (9A) into the segment
  itself is written as bytes with `dw offset`/`dw seg`, since TASM always shortens it.
- One-line sources TASM expands: the 8086 `push imm` (push ax; push bp; mov bp,sp;
  mov [bp+2],imm; pop bp) when no .186 is needed, and POP_F (80 CF 00 0E E8 FA FF, the
  80286 popf workaround), defined as a macro in the header when used.
- Spelling TASM needs for the same bytes: `retn` for C3 in a far proc, negative constants for
  sign-extended byte immediates (`and cx,-4`; `0FFFCh` gives the 81 form), explicit `ptr`
  sizes everywhere.
- Encodings TASM never produces (`01 /r` register adds, disp16 for a small displacement,
  redundant prefixes, FPU forms without fwait, ...) can't be predicted reliably. --fix
  assembles the draft in DOS (tools/build.py), compares it item by item with the EXE, and
  rewrites what differs: jumps get `short` or bytes, anything else becomes `db` with the
  instruction as a comment (fixups kept as dw/dd fields). Assembly errors on a line turn that
  item into `db` too. It repeats until nothing changes (two or three rounds, about 7 s each).
- Far calls and segment values become extrn symbols named from symbols.tsv; unknown ones get
  provisional names from the IDA proc name at that address, else IDA segment + offset
  (for UW2 `_seg003_0272_7A8`, `dseg062_62a6` for a bare segment). Near data with no segment
  override is named from symbols.tsv where it names that exact DS address, otherwise left
  numeric; --no-near-names leaves it all numeric, for modules that point DS at their own
  segment (UW2's seg021).

--plan FILE (tools/rebuild.py writes it): the unit need not be a segment of its own nor in a
medium-model listing. The plan gives the unit's segment (name, alignment, class: a stretch of a
small- or compact-model _TEXT, or a far segment), the listing as one that names labels by
linear address (tools/listing.py), and the names of every address outside the unit that the
unit refers to ({"PPPP:OOOO": name}), of a public in each other segment it takes the segment
value of ({"PPPP": name}), and of the addresses inside it that others refer to (exports, made
public). The source then declares its segments itself (no .model): a near call or jump out of
the unit is to an extrn near name in the same segment, a segment value is `seg NAME`, DGROUP's is
DGROUP, _TEXT's is _TEXT. An alignment gap of NOPs the listing marks is `even` or `align N`.
--refs (with --plan) prints, instead of a source, the addresses outside the unit it refers to
and the segments whose value it takes (JSON), so that the planner can name them first.
"""
import sys, os, re, struct, subprocess, tempfile, shutil
from iced_x86 import (Decoder, Formatter, FormatterSyntax, OpKind, Register, FlowControl,
                      CpuidFeature, MemorySizeOptions, Mnemonic)
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import config
from symbol_address import symbol_maps
PLAN = None             # --plan: tools/rebuild.py's description of the unit (see above)


def setup(cfg):
    """the program that this module works on, for a run of its own: tools/objasm.py, which has Gen write the assembler of an
    object, needs none"""
    global CFG, ASM, DGROUP_PARA, IDA_BIAS, exe, hdr, MZEND
    CFG = cfg; ASM = cfg.listing
    DGROUP_PARA = cfg.dgroup_para         # DGROUP's load paragraph
    IDA_BIAS = cfg.listing_para_bias      # IDA's segment names carry load paragraph + this
    exe = cfg.exe; hdr = struct.unpack_from('<H', exe, 8)[0] * 16
    cblp, cp = struct.unpack_from('<HH', exe, 2); MZEND = (cp - 1) * 512 + cblp


word = lambda o: struct.unpack_from('<H', exe, o)[0]


def relocs():
    n = word(6); t = word(0x18)
    return {hdr + word(t + 4 * i + 2) * 16 + word(t + 4 * i) for i in range(n)}


def load_symbols():
    return symbol_maps({name:address for name,(address,_) in CFG.load_symbols().items()})


def ida_segments():
    """IDA segment name per load paragraph, and the listing's line range per segment."""
    names = {}; ranges = {}; cur = None
    for k, l in enumerate(open(ASM, encoding='latin1')):
        m = re.match(r'^(\w+)\s+segment\b', l)
        if m:
            cur = m.group(1); ranges[cur] = [k, None]
            p = re.search(r'_([0-9A-Fa-f]{4})$', cur)
            if p: names.setdefault(int(p.group(1), 16) - IDA_BIAS, cur)
            continue
        m = re.match(r'^(\w+)\s+ends\b', l)
        if m and m.group(1) in ranges: ranges[m.group(1)][1] = k
    for l in open(os.path.join(CFG.map, 'segments.tsv')):
        if l.startswith('#'): continue
        f = l.rstrip('\n').split('\t')
        if len(f) > 1 and f[1] and int(f[1], 16) < MZEND:
            names.setdefault((int(f[1], 16) - hdr) // 16, f[0])
    return names, ranges


def ida_procs():
    by = {}
    for l in open(os.path.join(CFG.map, 'procs.tsv')):
        if l.startswith('#'): continue
        f = l.rstrip('\n').split('\t')
        if len(f) > 2 and f[2] and f[2] != 'None':
            by.setdefault(f[0], {})[int(f[2], 16)] = f[1]
    return by


def data_size(kind, body):
    """Bytes in an IDA db/dw/dd operand list, or None if it can't be parsed."""
    unit = {'db': 1, 'dw': 2, 'dd': 4}[kind]
    body = body.split(';')[0].strip()
    items = []; cur = ''; q = None
    for ch in body:
        if q:
            cur += ch
            if ch == q: q = None
        elif ch in '\'"': q = ch; cur += ch
        elif ch == ',': items.append(cur.strip()); cur = ''
        else: cur += ch
    if cur.strip(): items.append(cur.strip())
    n = 0
    for it in items:
        m = re.match(r'^([0-9A-F]+h?|\d+)\s+dup\s*\((.*)\)$', it, re.I)
        if m:
            c = m.group(1); c = int(c[:-1], 16) if c.lower().endswith('h') else int(c)
            inner = data_size(kind, m.group(2))
            if inner is None: return None
            n += c * inner
        elif it[:1] in '\'"' and kind == 'db':
            n += len(it[1:-1].replace(it[0] * 2, it[0]))
        elif it:
            n += unit
    return n


def parse_ida(seg, rng, segbase, lo, hi):
    """Offsets where IDA lists instructions, and its data items: (start, size, text)."""
    code = set(); data = []; cur = None; tag = seg.split('_')[0]
    lines = open(ASM, encoding='latin1').read().split('\n')[rng[0] + 1:rng[1]]
    def offname(n):
        m = re.search(r'_([0-9A-F]+)$', n)
        return int(m.group(1), 16) if m and tag in n else None
    for l in lines:
        s = l.split(';')[0].rstrip()
        if not s.strip():
            m = re.match(r'^;org\s+([0-9A-F]+)', l)
            if m: cur = int(m.group(1), 16)
            continue
        m = re.match(r'^(\w+):', s)
        if m:
            o = offname(m.group(1))
            if o is not None: cur = o
            s = s[m.end():].strip()
            if not s: continue
        m = re.match(r'^(\w+)\s+(proc|endp)\b', s)
        if m:
            if m.group(2) == 'proc':
                o = offname(m.group(1))
                if o is not None: cur = o
            continue
        m = re.match(r'^(?:(\w+)\s+)?(db|dw|dd)\s+(.*)$', s.strip())
        if m:
            if m.group(1):
                o = offname(m.group(1))
                if o is not None: cur = o
            if cur is None: continue
            n = data_size(m.group(2), m.group(3))
            if n is None: continue
            data.append((cur, n, s.strip())); cur += n
            continue
        w = s.split()
        if not w or w[0] in ('assume', 'public', 'extrn', 'org') or '=' in s: continue
        if w[0] == 'align':
            if cur is not None:
                a = int(w[1][:-1], 16) if w[1].lower().endswith('h') else int(w[1]); cur = (cur + a - 1) // a * a
            continue
        if cur is None: cur = lo
        if lo <= cur < hi:
            code.add(cur)
            i = next(iter(Decoder(16, exe[segbase + cur:segbase + hi], ip=cur)))
            cur += i.len
    return code, data


class Gen:
    returns = {}                              # run(): the distance of a procedure whose instructions are not here
    settles = False                           # compare(): the displacement of a merged `push cs; call` settles too once every length agrees

    def __init__(s, seg, keep_db=False, no_near_names=False):
        s.no_near_names = no_near_names
        s.seg = seg
        s.base, s.size, s.rows, s.org = CFG.load_targets(seg)
        s.para = (s.base - s.org - hdr) // 16
        s.segbase = s.base - s.org            # file offset of the segment's paragraph
        s.lo, s.hi = s.org, s.org + s.size    # segment offsets this file covers
        s.rel = {o - s.segbase for o in relocs() if s.base <= o < s.base + s.size}
        s.dsyms, s.fsyms, s.bsyms = load_symbols()
        s.overlay_index = CFG.overlay_index(seg)
        s.plan = PLAN
        s.aligns = {}
        if s.plan:
            import listing
            L = listing.walk(CFG); lin0 = s.para * 16
            s.code = {a - lin0 for a in L.code if s.lo <= a - lin0 < s.hi}
            s.data = [(a - lin0, n, t) for a, n, t in L.data if s.lo <= a - lin0 < s.hi]
            # the assembler's own alignment inside the unit (NOPs; zero gaps are between modules)
            s.aligns = {a - lin0: n for a, n in L.aligns.items() if s.lo <= a - lin0 and a - lin0 + n <= s.hi
                        and all(x == 0x90 for x in exe[s.segbase + a - lin0:s.segbase + a - lin0 + n])}
            s.segnames = {int(k, 16): v for k, v in s.plan.get('segsyms', {}).items()}
            s.procs_by = {}
            for k, v in s.plan.get('names', {}).items():
                pp, oo = k.split(':'); s.fsyms[(int(pp, 16), int(oo, 16))] = v
            s.exports = {int(k, 16): v for k, v in s.plan.get('exports', {}).items()}
            s.refs = {'near': set(), 'far': set(), 'seg': set()}
            # a table row the listing defines as data (a unit that starts with a table) is a
            # label, not a proc: no code is decoded there
            s.datarows = {r[2] + s.org for r in s.rows if r[2] + s.org not in s.code
                          and any(st <= r[2] + s.org < st + n for st, n, t in s.data)}
        else:
            s.segnames, ranges = ida_segments()
            s.procs_by = ida_procs()
            if seg not in ranges: sys.exit(f'{seg}: not in the IDA listing')
            s.code, s.data = parse_ida(seg, ranges[seg], s.segbase, s.lo, s.hi)
            s.exports = {}
            s.datarows = set()
        s.keep_db = keep_db
        s.jumps = False
        s.fix = {}                            # segment offset -> 'db' | 'short' | 'plain'
        s.evidence = {}                       # segment offset -> (original bytes, TASM's) when TASM differs
        s.dbwhy = {}                          # segment offset -> why an instruction is written as bytes
        s.decode()

    def note(s, what): print('note: ' + what, file=sys.stderr)

    def length(s, b, p):
        """the bytes of the instruction at p of the assembled b"""
        return next(iter(Decoder(16, b[p:], ip=0))).len

    def b(s, o, n=1): return exe[s.segbase + o:s.segbase + o + n]

    # ---------- decoding and classification
    def decode(s):
        starts = set(s.code)
        starts.update(r[2] + s.org for r in s.rows if r[2] + s.org not in s.datarows)   # the table's procs are code
        if not s.keep_db:
            # IDA's undefined byte runs (not dup fills) that decode cleanly to a return/jump
            # only at the start of a run: a named line, or one not continuing the previous
            prev_end = None
            for st, n, t in s.data:
                cont = st == prev_end and re.match(r'^db\s', t)
                prev_end = st + n
                if cont or not re.match(r'^(\w+\s+)?db\s', t) or "'" in t: continue
                if s.b(st)[0] == 0 or any(st <= c < st + n for c in s.code): continue
                s.try_code(st, starts)
        # decode every start, following fallthrough until a known start or data
        s.decode_from(starts)
        # plan mode: a branch from decoded code into bytes the listing left as data is code the
        # listing missed (Bumpy: S0CEC+2683, 1111 bytes of a bit-plane routine IDA left
        # undefined, reached by jmp short); follow such targets until nothing new is found
        s.offtables = {}
        while s.plan:
            new = set()
            for st, ws in s.find_offtables(starts).items():
                if st in s.offtables: continue
                s.offtables[st] = ws
                for w in ws:
                    if w and w not in s.ins and w not in starts:
                        before = set(starts); s.try_code(w, starts); new |= starts - before
            for o, i in s.ins.items():
                t = s.branch_target(i)
                if t is None or not (s.lo <= t < s.hi) or t in s.ins or t in starts: continue
                if any(x < t < x + s.ins[x].len for x in range(max(s.lo, t - 6), t) if x in s.ins): continue
                before = set(starts); s.try_code(t, starts); new |= starts - before
            if not new: break
            s.decode_from(starts)
        s.offtables = {st: ws for st, ws in s.offtables.items() if all(w == 0 or w in s.ins for w in ws)}
        # JUMPS (plan mode): a forward short jcc followed by exactly three NOPs, in 8086 code
        if s.plan: s.jumps = s.with_jumps()
        # instruction coverage
        s.covered = {}
        for o, i in s.ins.items():
            for k in range(o, o + i.len): s.covered[k] = o

    def with_jumps(s):
        for o, i in s.ins.items():
            t = s.branch_target(i)
            if t is not None and t > o and i.len == 2 and 0x70 <= s.b(o)[0] <= 0x7F \
                    and s.b(o + 2, 4) [:3] == b'\x90\x90\x90' and s.b(o + 5) != b'\x90': return True
        return False

    def decode_from(s, starts):
        s.ins = {}
        datastart = {st for st, n, t in s.data}
        todo = sorted(starts)
        for st in todo:
            o = st
            while s.lo <= o < s.hi and o not in s.ins:
                i = next(iter(Decoder(16, s.b(o, s.hi - o), ip=o)))
                if not plausible(i) or o + i.len > s.hi: break
                s.ins[o] = i
                o += i.len
                if o in starts or o in datastart and o not in starts: break
                fc = i.flow_control
                if fc in (FlowControl.RETURN, FlowControl.UNCONDITIONAL_BRANCH, FlowControl.INDIRECT_BRANCH, FlowControl.INTERRUPT) and i.mnemonic in (Mnemonic.IRET, Mnemonic.RET, Mnemonic.RETF, Mnemonic.JMP, Mnemonic.JMPE):
                    if o not in starts: break

    def find_offtables(s, starts):
        """Plan mode: tables of near code offsets in the listing's data, as a dispatch reads them
        (`mov bx,2D09h ... call cs:[bx+di]`): a data place an instruction names
        (a word immediate or a cs: displacement), from which run words that are each 0 or an
        offset in the unit, at least two, half of them or more already known code. The
        targets are code: tried as such, and written `dw Lxxxx`."""
        named = set()
        for o, i in s.ins.items():
            for k in range(i.op_count):
                if i.op_kind(k) == OpKind.IMMEDIATE16: named.add(i.immediate16)
                elif i.op_kind(k) == OpKind.MEMORY and i.memory_segment == Register.CS and i.memory_displ_size:
                    named.add(i.memory_displacement & 0xFFFF)
        known = set(s.ins) | set(starts)
        dstart = {st for st, n, t in s.data}
        indata = lambda a: any(st <= a < st + n for st, n, t in s.data)
        out = {}
        for st in sorted(named):
            if not (s.lo <= st < s.hi) or st not in dstart or st in s.ins or st in s.rel or st + 1 in s.rel: continue
            ws = []; o = st
            while o + 2 <= s.hi and o not in s.ins and (o == st or (o not in s.labels if hasattr(s, 'labels') else True)):
                if o in s.rel or o + 1 in s.rel or not indata(o) or not indata(o + 1): break
                if o != st and o in named: break
                w = int.from_bytes(s.b(o, 2), 'little')
                if w and not (s.lo <= w < s.hi): break
                ws.append(w); o += 2
            while ws and ws[-1] == 0: ws.pop()
            nz = [w for w in ws if w]
            if len(ws) >= 2 and len(nz) >= 2 and sum(w in known for w in nz) * 2 >= len(nz):
                out[st] = ws
        return out

    def try_code(s, st, starts):
        o = st; got = []
        while s.lo <= o < s.hi:
            i = next(iter(Decoder(16, s.b(o, s.hi - o), ip=o)))
            if not plausible(i) or s.b(o, 2) == b'\0\0': return
            # an instruction that runs over a known start of code (a table proc, a listed
            # instruction) is data that happens to decode (Bumpy: a table of near offsets
            # before a far proc decoded as `push 0 ... call`, the call's operand over the proc's
            # first byte); so is a near branch out of the unit from bytes IDA left undefined
            if any(o < x < o + i.len for x in starts): return
            if i.op_count and i.op_kind(0) == OpKind.NEAR_BRANCH16 and not (s.lo <= i.near_branch_target < s.hi): return
            got.append(o); o += i.len
            # jmp $+2 is an I/O delay, not the end of the code
            if i.mnemonic == Mnemonic.JMP and i.op_count and i.op_kind(0) == OpKind.NEAR_BRANCH16 and i.near_branch_target == o: continue
            if i.mnemonic in (Mnemonic.IRET, Mnemonic.RET, Mnemonic.RETF, Mnemonic.JMP):
                starts.update(got); return
            if o in starts: starts.update(got); return

    # ---------- names
    def segname(s, para):
        if s.plan:
            if para == s.para: return s.plan['segment']
            if para == DGROUP_PARA: return 'DGROUP'
            if para == 0: s.uses_text = True; return '_TEXT'
            s.refs['seg'].add(para)
            return s.segnames.get(para, f'seg_{para:04X}')
        if para == s.para: return '@code'
        if para == DGROUP_PARA: return '@data'
        return s.segnames.get(para, f'seg_{para:04X}')

    def direct(s, n):
        """A name that is a segment or group itself (written as it is), not a symbol in one."""
        return n.startswith('@') or (s.plan is not None and n in (s.plan['segment'], 'DGROUP', '_TEXT'))

    def farname(s, para, off):
        n = s.fsyms.get((para, off))
        if s.plan and not (para == s.para and s.lo <= off < s.hi): s.refs['far'].add((para, off))
        if n: return n
        sn = s.segnames.get(para, f'seg_{para:04X}')
        p = s.procs_by.get(sn, {}).get(off)
        return '_' + (p if p else f'{sn}_{off:X}')

    def segref(s, para, nearby):
        """A name for a relocated segment word: a known symbol in that segment whose offset
        appears nearby, else the segment's provisional name."""
        if para in (s.para, DGROUP_PARA) or (s.plan and para == 0): return s.segname(para)
        for v in nearby:
            n = s.fsyms.get((para, v))
            if n: s.externs[n] = 'far'; return n
        n = s.segname(para); s.externs[n] = 'far'; return n

    # ---------- emit
    def run(s):
        lines = []; s.externs = {}; s.items = []; s.placed = set(); s.curdist = None
        procs = {r[2] + s.org: r for r in s.rows}
        # proc distance: far if it holds a far return before any near one
        s.dist = {}
        starts = sorted(procs)
        for k, st in enumerate(starts):
            end = starts[k + 1] if k + 1 < len(starts) else s.hi
            d = s.returns.get(st)
            for o in sorted(x for x in s.ins if st <= x < end) if d is None else ():
                m = s.ins[o].mnemonic
                if m == Mnemonic.RETF: d = 'far'; break
                if m == Mnemonic.RET: d = 'near'; break
                if m == Mnemonic.IRET: d = 'far'; break
            # no return of its own (it runs on into the next): far only if called far
            s.dist[st] = d or ('far' if any(s.b(x)[0] == 0x0E and x + 1 in s.ins and s.branch_target(s.ins[x + 1]) == st for x in s.ins) else 'near')
        # symbols.tsv knows the names callers link against; the table may still hold IDA's
        s.pname = {o: (s.fsyms.get((s.para, o), '_' + r[0]) if s.overlay_index is None
                      else s.bsyms.get((s.overlay_index, o), '_' + r[0]) if s.dist[o]=='near'
                      else '_' + r[0]) for o, r in procs.items()}
        for o, r in procs.items():
            if s.pname[o] != '_' + r[0]:
                s.note(f'+{o:X} is {s.pname[o]} in symbols.tsv, {r[0]} in the table')
            if len(s.pname[o]) > 33:
                s.note(f'{s.pname[o]} is longer than match.py looks up (32 characters)')
        # labels: branch targets and cs: data references inside the segment
        cpu = s.cpu(); s.cpuname = cpu
        s.special = s.find_special()
        inside = {k for o, (kind, n, _) in s.special.items() for k in range(o + 1, o + n)}
        s.labels = {}
        for o, i in s.ins.items():
            if o in inside: continue
            t = s.branch_target(i)
            if t is not None and s.lo <= t < s.hi: s.labels[t] = s.lab(t)
            if s.memtarget(i) is not None: s.labels[s.memtarget(i)] = s.lab(s.memtarget(i))
            if i.op_count and i.op_kind(0) == OpKind.FAR_BRANCH16 and o + 3 in s.rel and i.far_branch_selector == s.para and s.lo <= i.far_branch16 < s.hi:
                s.labels[i.far_branch16] = s.lab(i.far_branch16)
        for st, n, t in s.data:
            for m in re.finditer(r'offset\s+(\w+)', t):
                mo = re.search(r'_([0-9A-F]+)$', m.group(1))
                if mo and s.lo <= int(mo.group(1), 16) < s.hi: s.labels[int(mo.group(1), 16)] = s.lab(int(mo.group(1), 16))
        for st, ws in s.offtables.items():
            s.labels.setdefault(st, s.lab(st))
            for w in ws:
                if w and w not in procs: s.labels.setdefault(w, s.lab(w))
        for o2, n2 in s.exports.items():
            if o2 not in procs: s.labels[o2] = n2
        body = []
        o = s.lo; curproc = None
        fmt = Formatter(FormatterSyntax.MASM)
        fmt.memory_size_options = MemorySizeOptions.ALWAYS
        fmt.uppercase_hex = True; fmt.hex_suffix = 'h'; fmt.hex_prefix = ''
        fmt.space_after_operand_separator = False
        fmt.show_branch_size = False
        s.fmt = fmt
        while o < s.hi:
            if o in procs and o in s.datarows:
                if curproc is not None: body.append(f'{s.pname[curproc]} endp'); body.append('')
                curproc = None; s.placed.add(o)
                body.append(f'; {procs[o][1]}  (+{o:X}): data in the listing')
                body.append(f'{s.pname[o]} label byte')
            elif o in procs:
                if curproc is not None: body.append(f'{s.pname[curproc]} endp'); body.append('')
                curproc = o; r = procs[o]
                body.append(f'; {r[1]}  (+{o:X})')
                body.append(f'{s.pname[o]} proc {s.dist[o]}'); s.placed.add(o); s.curdist = s.dist[o]
            elif o in s.labels and o not in procs:
                body.append(f'{s.labels[o]}:')
            s.line0 = len(body)
            if o in s.aligns and o not in s.ins:
                n2 = s.aligns[o]; a2 = next(x for x in (2, 4, 16, 256) if (o + n2) % x == 0 and n2 < x)
                body.append('        even' if a2 == 2 else f'        align   {a2}'); s.items.append(('multi', o, n2, s.line0))
                o += n2; continue
            if o in s.special and s.fix.get(o) is None:
                kind, n, txt = s.special[o]
                body.append('        ' + txt); s.items.append(('multi', o, n, s.line0))
            elif o in s.offtables and s.fix.get(o) is None:
                ws = s.offtables[o]
                body.append('        dw      ' + ','.join(s.lab(w) if w else '0' for w in ws))
                s.items.append(('data', o, 2 * len(ws), s.line0))
                o += 2 * len(ws); continue
            elif o in s.ins and s.fix.get(o) != 'data':
                for t2 in sorted(x for x in s.labels if o < x < o + s.ins[o].len):
                    body.append(f'{s.labels[t2]} equ $+{t2 - o}')
                n = s.emit_ins(o, body)
            else:
                n = s.emit_data(o, body)
            o += n
        if curproc is not None: body.append(f'{s.pname[curproc]} endp')
        if s.plan: return s.run_plan(body, cpu, procs)
        out = [f'; /* target: {s.seg} */', '; /* opts: /ml */', ';', f'; First draft from tools/asmgen.py: {s.seg}, {s.size:#x} bytes at file {s.base:#x}, org {s.org:#x}.', '',
               '        .model  medium']
        if cpu: out.append(f'        {cpu}')
        out.append('')
        if any(k == 'popf' for k, n, _ in s.special.values()):
            out += ['; popf without the early 80286 bug: iret pops the flags pushf saved',
                    'POP_F   macro',
                    '        local   iret_op',
                    '        db      80h                     ; or bh,0 ...',
                    'iret_op:',
                    '        db      0CFh,0                  ; ... hiding an iret',
                    '        push    cs',
                    '        call    near ptr iret_op',
                    '        endm', '']
        fars = sorted(n for n, k in s.externs.items() if k == 'far')
        for n in fars: out.append(f'        extrn   {n}:far')
        near = sorted(n for n, k in s.externs.items() if k == 'near')
        if near:
            out += ['', '        .data']
            for n in near: out.append(f'        extrn   {n}:byte')
        out += ['', '        .code', '']
        for o2 in sorted(procs):
            if o2 in s.placed: out.append(f'        public  {s.pname[o2]}')
            else: print(f'note: {s.pname[o2]} (+{o2:X}) falls inside an instruction or data item; not placed', file=sys.stderr)
        out.append('')
        s.hdrlines = len(out)
        out += body
        out += ['', '        end']
        return '\n'.join(out) + '\n'

    def run_plan(s, body, cpu, procs):
        """The source with its own segment directives (--plan)."""
        P = s.plan; sg = P['segment']
        out = [f'; /* target: {s.seg} */', '; /* opts: /ml */', ';',
               f'; Generated by tools/asmgen.py --plan (tools/rebuild.py): {s.seg}, {s.size:#x} bytes at file {s.base:#x},',
               f'; {sg} offset {s.org:#x}. Never edited by hand: rebuild.py writes it again.', '']
        if any(k == 'popf' for k, n, _ in s.special.values()):
            out += ['POP_F   macro', '        local   iret_op', '        db      80h', 'iret_op:', '        db      0CFh,0',
                    '        push    cs', '        call    near ptr iret_op', '        endm', '']
        if sg != '_TEXT' and getattr(s, 'uses_text', False):
            out += ["_TEXT   segment byte public 'CODE'", '_TEXT   ends']
        out += ["_DATA   segment byte public 'DATA'"]
        for n in sorted(n for n, k in s.externs.items() if k == 'near'): out.append(f'        extrn   {n}:byte')
        out += ['_DATA   ends', 'DGROUP  group   _DATA', '']
        fars = sorted(n for n, k in s.externs.items() if k == 'far')
        for n in fars: out.append(f'        extrn   {n}:far')
        out += ['', f"{sg:<8} segment {P.get('align', 'byte')} public '{P.get('class', 'CODE')}'",
                f'        assume  cs:{sg}, ds:DGROUP']
        if cpu: out.append(f'        {cpu}')
        if s.jumps: out.append('        jumps')
        for n in sorted(n for n, k in s.externs.items() if k == 'nearcode'): out.append(f'        extrn   {n}:near')
        for o2 in sorted(procs):
            if o2 in s.placed: out.append(f'        public  {s.pname[o2]}')
            else: print(f'note: {s.pname[o2]} (+{o2:X}) falls inside an instruction or data item; not placed', file=sys.stderr)
        for o2, n2 in sorted(s.exports.items()):
            if o2 not in procs: out.append(f'        public  {n2}')
        out.append('')
        s.hdrlines = len(out)
        out += body
        out += ['', f'{sg:<8} ends', '        end']
        return '\n'.join(out) + '\n'

    def find_special(s):
        """Byte patterns TASM generates from one source line."""
        sp = {}
        for o in sorted(s.ins):
            b = s.b(o, 10)
            if b[:7] == bytes.fromhex('80CF000EE8FAFF'):
                sp[o] = ('popf', 7, 'POP_F')
            elif s.cpuname == '' and b[:7] == bytes.fromhex('50558BECC74602') and b[9] == 0x5D:
                # TASM's 8086 `push imm`: push ax; push bp; mov bp,sp; mov [bp+2],imm; pop bp
                v = b[7] | b[8] << 8
                if o + 7 in s.rel:
                    para = word(s.segbase + o + 7); nm = s.segref(para, [])
                    txt = f'push    {nm}' if s.direct(nm) else f'push    seg {nm}'
                else:
                    txt = f'push    {hx(v)}'
                sp[o] = ('pushimm', 10, txt)
        return sp

    def lab(s, t):
        if t in getattr(s, 'pname', {}):return s.pname[t]
        if getattr(s, 'overlay_index', None) is not None:
            return s.bsyms.get((s.overlay_index,t),f'L{t:04X}')
        return f'L{t:04X}'

    def cpu(s):
        lvl = 0
        for i in s.ins.values():
            for f in i.cpuid_features():
                if f in (CpuidFeature.INTEL386, CpuidFeature.INTEL486): lvl = max(lvl, 386)
                elif f == CpuidFeature.INTEL286: lvl = max(lvl, 286)
                elif f == CpuidFeature.INTEL186: lvl = max(lvl, 186)
            for k in range(i.op_count):
                if i.op_kind(k) == OpKind.REGISTER and Register.EAX <= i.op_register(k) <= Register.R15D: lvl = 386
            if i.memory_base in range(Register.EAX, Register.R15D + 1): lvl = 386
            if i.op_code().operand_size == 32 or i.op_code().address_size == 32: lvl = 386
        return {0: '', 186: '.186', 286: '.286', 386: '.386'}[lvl]

    def branch_target(s, i):
        if i.op_count and i.op_kind(0) in (OpKind.NEAR_BRANCH16, OpKind.NEAR_BRANCH32):
            return i.near_branch_target
        return None

    def memtarget(s, i):
        """A cs: memory reference to a place inside the segment."""
        for k in range(i.op_count):
            if i.op_kind(k) == OpKind.MEMORY and i.memory_segment == Register.CS and i.memory_base != Register.BP:
                if i.memory_displ_size == 0 and (i.memory_base != Register.NONE or i.memory_index != Register.NONE):
                    continue                     # [bx+di] has no displacement to name
                d = i.memory_displacement & 0xFFFF
                if s.lo <= d < s.hi and (d not in s.covered or s.covered[d] == d): return d
        return None

    def emit_data(s, o, body):
        # up to the next label, instruction or relocated word boundary
        end = o + 1
        while end < s.hi and end not in s.labels and end not in s.procs_set() and (end not in s.ins or s.fix.get(end) == 'data'):
            end += 1
        n = end - o
        k = o; row = []
        def flush():
            if row: body.append('        db      ' + ','.join(row)); row.clear()
        while k < end:
            if k in s.rel or k + 1 in s.rel and k + 1 < end:
                if k + 1 in s.rel: row.append(hb(s.b(k)[0])); k += 1; continue
                flush()
                para = word(s.segbase + k)
                body.append(f'        dw      {s.dataseg(para)}')
                k += 2; continue
            # printable text as a string
            z = k
            while z < end and 0x20 <= s.b(z)[0] < 0x7F and s.b(z) != b"'" and z not in s.rel and z + 1 not in s.rel: z += 1
            txt = s.b(k, z - k).decode('latin1') if z > k else ''
            if z - k >= 4 and sum(c.isalpha() or c in " .,!?'-:" for c in txt) * 10 >= len(txt) * 8:
                flush(); body.append(f"        db      '{txt}'"); k = z; continue
            # long zero runs as dup
            z = k
            while z < end and s.b(z)[0] == 0 and z not in s.rel: z += 1
            if z - k >= 8:
                flush(); body.append(f'        db      {hx(z - k)} dup (0)'); k = z; continue
            row.append(hb(s.b(k)[0])); k += 1
            if len(row) == 12: flush()
        flush()
        s.items.append(('data', o, n, s.line0))
        return n

    def dataseg(s, para):
        if para == DGROUP_PARA: return 'DGROUP'
        if s.plan and (para == s.para or para == 0): return s.segname(para)
        if para == s.para: return '@code'
        n = s.segname(para); s.externs[n] = 'far'; return f'seg {n}'

    def procs_set(s):
        if not hasattr(s, '_ps'): s._ps = {r[2] + s.org for r in s.rows}
        return s._ps

    def emit_ins(s, o, body):
        i = s.ins[o]; raw = s.b(o, i.len); n = i.len
        f = s.fix.get(o)
        mn = i.mnemonic
        t = s.branch_target(i)
        # padding nops after a forward jump
        pad = 0
        loopish = Mnemonic.LOOP <= mn <= Mnemonic.LOOPNE or mn in (Mnemonic.JCXZ, Mnemonic.JECXZ)
        if s.jumps and t is not None and t > o and mn != Mnemonic.CALL and s.lo <= t < s.hi and raw[0] not in (0xE9, 0x0F):
            # TASM 2.0, JUMPS, 8086 (profiles/borland-tc101/assembler.md): a plain forward jcc
            # is reserved as 5 bytes, jmp as 3, jcxz and loop as 7; a close target leaves NOPs
            want = 1 if mn == Mnemonic.JMP else 5 if loopish else 3
            while s.b(o + n + pad)[0] == 0x90 and o + n + pad in s.ins and o + n + pad not in s.labels and pad < want:
                pad += 1
            if pad < want: pad = 0
        elif t is not None and t > o and mn != Mnemonic.CALL and not loopish:
            while s.b(o + n + pad)[0] == 0x90 and o + n + pad in s.ins and o + n + pad not in s.labels and pad < 2:
                pad += 1
            want = 1 if mn == Mnemonic.JMP else 2
            if raw[0] in (0xE9,) or raw[0] == 0x0F: pad = 0
            elif pad < want: pad = 0
            else: pad = want
        # push cs; call near
        merged = 0
        if f == 'db':
            s.dbwhy[o] = 'encoding' if o in s.evidence else 'assembly error'
            body.append(s.dbline(o, i)); s.items.append(('ins', o, n, s.line0)); return n
        if raw[0] == 0x0E and o + 1 in s.ins and s.ins[o + 1].mnemonic == Mnemonic.CALL and s.b(o + 1)[0] == 0xE8 and f != 'plain':
            c = s.ins[o + 1]; ct = c.near_branch_target
            if ct in s.pname and s.dist.get(ct) == 'far':
                if ct < o:
                    body.append(f'        call    {s.pname[ct]}'); s.items.append(('ins', o, 4, s.line0)); return 4
                if s.b(o + 4)[0] == 0x90 and o + 4 in s.ins:
                    body.append(f'        call    far ptr {s.pname[ct]}'); s.items.append(('ins', o, 5, s.line0)); return 5
        if t is not None:
            name = s.labels.get(t) or s.pname.get(t)
            m = s.fmt.format_mnemonic(i)
            if name is None and s.plan and not (s.lo <= t < s.hi):
                s.refs['near'].add((s.para, t))
                name = s.fsyms.get((s.para, t))
                if name: s.externs[name] = 'nearcode'
            if name is None:
                s.dbwhy[o] = 'target outside the unit, unnamed'
                body.append(s.dbline(o, i, '; target outside the segment')); s.items.append(('ins', o, n, s.line0)); return n
            if mn == Mnemonic.CALL:
                if t in s.pname and s.dist.get(t) == 'far': body.append(f'        call    near ptr {name}')
                else: body.append(f'        call    {name}')
            elif Mnemonic.LOOP <= mn <= Mnemonic.LOOPNE or mn in (Mnemonic.JCXZ, Mnemonic.JECXZ):
                body.append(f'        {m:<8}{"short " if s.jumps and t > o and pad == 0 else ""}{name}')
            else:
                if f == 'nearbytes' or (t <= o and len(raw) > 2 and raw[0] in (0xE9, 0x0F) and -128 <= t - (o + 2) <= 127
                                        and s.lo <= t < s.hi):
                    # TASM shortens backward jumps it can reach; a near one needs bytes
                    op = 'db      0E9h' if raw[0] == 0xE9 else f'db      0Fh,{hb(raw[1])}'
                    body.append(f'        {op}'); body.append(f'        dw      {name}-$-2')
                elif t > o and pad == 0 and len(raw) == 2 or f == 'short':
                    body.append(f'        {m:<8}short {name}')
                else:
                    body.append(f'        {m:<8}{name}')
            s.items.append(('ins', o, n + pad, s.line0)); return n + pad
        text = s.format(i, o)
        if text is None:
            s.dbwhy[o] = 'relocated displacement'
            body.append(s.dbline(o, i)); s.items.append(('ins', o, n, s.line0)); return n
        body.append('        ' + text)
        s.items.append(('ins', o, n, s.line0)); return n

    def fields(s, i, o):
        """Relocated or symbolic fields in an instruction: (byte offset, size, text)."""
        dec = Decoder(16, s.b(o, i.len), ip=o); co = dec.get_constant_offsets(dec.decode()); out = []
        if co.has_immediate:
            io = co.immediate_offset
            if i.op_count and i.op_kind(0) == OpKind.FAR_BRANCH16:
                off = i.far_branch16; para = i.far_branch_selector
                if o + 3 in s.rel and para == s.para and s.lo <= off < s.hi:
                    # a far call into this segment: TASM would make it push cs; call near
                    out.append((1, 4, s.labels.get(off) or s.lab(off), 'self'))
                elif o + 3 in s.rel:
                    n = s.farname(para, off); s.externs[n] = 'far'
                    out.append((1, 4, f'{n}', 'far'))
                return out
            if co.immediate_size == 2 and o + io in s.rel:
                para = word(s.segbase + o + io)
                near = [x.immediate16 for x in s.near_ins(o) if x.op_count > 1 and x.op_kind(1) == OpKind.IMMEDIATE16]
                out.append((io, 2, s.segref(para, near), 'seg'))
        if co.has_displacement and co.displacement_size == 2:
            do = co.displacement_offset
            if o + do in s.rel:
                out.append((do, 2, None, 'relocdisp'))
        return out

    def near_ins(s, o):
        ks = sorted(s.ins); j = ks.index(o)
        return [s.ins[k] for k in ks[max(0, j - 3):j + 4] if k != o]

    def format(s, i, o):
        fl = s.fields(i, o)
        if any(f[3] == 'relocdisp' for f in fl): return None
        if fl and fl[0][3] == 'self':
            s.dbwhy[o] = 'far call into its own segment (TASM shortens it)'
            return f'db      {hb(s.b(o)[0])}                     ; far {s.fmt.format_mnemonic(i)} into this segment, which TASM would shorten\n        dw      offset {fl[0][2]}\n        dw      seg {fl[0][2]}'
        if i.mnemonic == Mnemonic.CALL and i.op_count and i.op_kind(0) == OpKind.FAR_BRANCH16:
            if not fl: return None
            return f'call    far ptr {fl[0][2]}'
        if i.mnemonic == Mnemonic.JMP and i.op_count and i.op_kind(0) == OpKind.FAR_BRANCH16:
            if not fl: return None
            return f'jmp     far ptr {fl[0][2]}'
        txt = s.fmt.format(i)
        mn = s.fmt.format_mnemonic(i)
        if txt.startswith('notrack '):                     # iced's name for a DS prefix on an indirect branch
            txt = txt[8:]; mn = mn.replace('notrack ', '')
        if i.mnemonic == Mnemonic.RET and s.curdist == 'far':
            # a plain ret in a far proc assembles as retf
            return 'retn' + txt[3:]
        ops = txt[len(mn):].strip()
        for f in fl:
            if f[3] == 'seg':
                v = f'{i.immediate16:X}h' if i.immediate16 > 9 else str(i.immediate16)   # iced writes 0-9 bare
                nm = f[2]
                rep = nm if s.direct(nm) else f'seg {nm}'
                ops = re.sub(r'\b0?' + re.escape(v) + r'\b', rep, ops)
        # the start of an offset table, named (mov bx,offset L2D09)
        for k in range(i.op_count):
            if i.op_kind(k) == OpKind.IMMEDIATE16 and i.immediate16 in s.offtables and not fl:
                ops = re.sub(r'\b0?' + f'{i.immediate16:X}h' + r'\b', 'offset ' + s.lab(i.immediate16), ops)
        # a sign-extended byte immediate: TASM picks the short form only for a constant
        # written in -128..127, so 0FFFCh must be spelled -4
        for k in range(i.op_count):
            if i.op_kind(k) in (OpKind.IMMEDIATE8TO16, OpKind.IMMEDIATE8TO32) and i.immediate8 >= 0x80:
                big = f'{i.immediate(k) & (0xFFFF if i.op_kind(k) == OpKind.IMMEDIATE8TO16 else 0xFFFFFFFF):X}h'
                ops = re.sub(r'\b0?' + big + r'(?![\w])', str(i.immediate8 - 256), ops)
        # memory operands
        m = re.search(r'(?:(byte|word|dword|qword|fword|tbyte) ptr )?(?:(\w\w):)?\[([^\]]*)\]', ops)
        if m and i.op_count and any(i.op_kind(k) == OpKind.MEMORY for k in range(i.op_count)):
            ops = ops[:m.start()] + s.memtext(i, m) + ops[m.end():]
        # string instructions: iced writes the operands; TASM wants the short form when plain
        if i.is_string_instruction if hasattr(i, 'is_string_instruction') else False: pass
        if mn in ('movs', 'lods', 'stos', 'scas', 'cmps', 'ins', 'outs'):
            if i.segment_prefix == Register.NONE:
                suf = {1: 'b', 2: 'w', 4: 'd'}[i.memory_size_info if False else s.strsize(i)]
                pre = 'rep ' if i.has_rep_prefix else 'repne ' if i.has_repne_prefix else ''
                return f'{pre}{mn}{suf}'
        if s.plan and i.mnemonic == Mnemonic.TEST and i.op_count == 2 and i.op_kind(0) == OpKind.REGISTER \
                and i.op_kind(1) == OpKind.REGISTER and ',' in ops:
            a1, a2 = ops.split(',', 1); ops = f'{a2},{a1}'
        line = f'{mn:<7} {ops}' if ops else mn
        return line

    def strsize(s, i):
        from iced_x86 import MemorySizeExt
        try: return MemorySizeExt.size(i.memory_size)
        except Exception: return 1

    def memtext(s, i, m):
        size, seg, inner = m.group(1), m.group(2), m.group(3)
        d = i.memory_displacement & 0xFFFF
        regs = [r for r in re.split(r'[+-]', inner) if r in ('bx', 'bp', 'si', 'di')]
        pfx = (size + ' ptr ') if size else ''
        segp = (seg + ':') if seg else ''
        name = None
        if i.memory_segment == Register.CS and s.memtarget(i) is not None:
            name = s.labels.get(d)
        elif i.memory_segment == Register.DS and i.segment_prefix == Register.NONE and i.memory_base != Register.BP:
            n = None if s.no_near_names else s.dsyms.get(d)
            if n and (i.memory_displ_size or not regs): name = n; s.externs[n] = 'near'; segp = ''
        if name is None:
            if not regs and not seg: segp = 'ds:'
            return pfx + segp + '[' + inner + ']'
        return pfx + segp + name + (('[' + '+'.join(regs) + ']') if regs else '')

    def dbline(s, o, i, note=''):
        raw = s.b(o, i.len); fl = s.fields(i, o)
        parts = []; k = 0
        for at, sz, txt, kind in sorted(fl):
            if k < at: parts.append('db      ' + ','.join(hb(x) for x in raw[k:at]))
            if kind == 'far': parts.append(f'dd      {txt}')
            elif kind == 'self': parts.append(f'dw      offset {txt}'); parts.append(f'dw      seg {txt}')
            elif kind == 'seg': parts.append(f'dw      {txt if s.direct(txt) else "seg " + txt}')
            else: parts.append('db      ' + ','.join(hb(x) for x in raw[at:at + sz]))
            k = at + sz
        if k < len(raw): parts.append('db      ' + ','.join(hb(x) for x in raw[k:]))
        txt = s.fmt.format(i)
        return '\n'.join('        ' + p for p in parts[:-1]) + ('\n' if len(parts) > 1 else '') + f'        {parts[-1]:<40}; {txt} {note}'.rstrip()


OK_CPU = {CpuidFeature.INTEL8086, CpuidFeature.INTEL186, CpuidFeature.INTEL386,
          CpuidFeature.FPU, CpuidFeature.FPU287, CpuidFeature.FPU387}


def plausible(i):
    """An instruction the original tools could have written: valid, at most 386/387."""
    return i.code != 0 and i.mnemonic != Mnemonic.SALC and all(f in OK_CPU for f in i.cpuid_features())


def hx(v):
    if v < 10: return str(v)
    h = f'{v:X}h'
    return '0' + h if h[0] in 'ABCDEF' else h


def hb(x):
    h = f'{x:X}h'
    return '0' + h if h[0] in 'ABCDEF' else h


# ---------- --fix: assemble, compare, rewrite
def check(g, text):
    from omf import module_masked
    import copy, build
    d = tempfile.mkdtemp(prefix='asmgen-'); src = os.path.join(d, 'DRAFT.ASM')
    open(src, 'w').write(text)
    # build into a private directory, never the project's build
    cfg = copy.copy(CFG); cfg.build = os.path.join(d, 'out')
    build.build(cfg, [src])
    log = open(os.path.join(cfg.build, 'DRAFT', 'BUILD.LOG'), encoding='latin1').read()
    errs = [(int(m.group(1)), m.group(2)) for m in re.finditer(r'\*\*Error\*\* \S+\((\d+)\) (.*)', log)]
    obj = None if errs else open(os.path.join(cfg.build, 'DRAFT', 'DRAFT.OBJ'), 'rb').read()
    shutil.rmtree(d, ignore_errors=True)
    if errs: return errs, None
    _, segs, data, mask, _ = module_masked(obj)
    ci = next(k for k, (sn, cn, ln) in enumerate(segs, 1) if (sn == PLAN['segment'] if PLAN else CFG.is_code_class(cn)))
    return [], (bytes(data[ci]), bytes(mask[ci]))


def compare(g, obj, mask):
    """Item by item: the segment offsets whose assembly differs, and how."""
    bad = {}; p = 0
    for kind, o, n, _ in g.items:
        if p >= len(obj): bad[o] = 'short-obj'; break
        want = g.b(o, n)
        if kind == 'room': p += n; continue             # (objasm.py: what comes from the C)
        if kind in ('data', 'multi'):
            got = obj[p:p + n]
            if any(not mask[p + k] and got[k] != want[k] for k in range(min(n, len(got)))):
                bad[o] = 'data'; g.evidence[o] = (want.hex(), bytes(got).hex())
            p += n; continue
        L = g.length(obj, p)
        ori = g.ins.get(o)
        isjump = ori is not None and g.branch_target(ori) is not None and ori.mnemonic != Mnemonic.CALL
        iscall = ori is not None and g.branch_target(ori) is not None and ori.mnemonic == Mnemonic.CALL
        if iscall and n == L and obj[p] == want[0]:
            pass        # a near call: its displacement settles once every length agrees
        elif isjump:
            while p + L < len(obj) and obj[p + L] == 0x90 and L < n: L += 1
            if L != n or obj[p] != want[0]: bad[o] = 'longer' if L > n else 'shorter'
        else:
            # merged push cs; call: TASM writes it as one item
            if n > L and obj[p] == 0x0E:
                L = 1 + g.length(obj, p + 1)
                if n > L and obj[p + L] == 0x90: L += 1
                if g.settles and L == n and obj[p + 1] == want[1] == 0xE8: p += L; continue
            got = obj[p:p + L]
            if L != n or any(not mask[p + k] and got[k] != want[k] for k in range(L)):
                bad[o] = 'bytes'; g.evidence.setdefault(o, (want.hex(), bytes(got).hex()))
        p += L
    return bad


def mend(g, o, why):
    """how the item at o, which assembled to other bytes, is written the next time"""
    g.fix[o] = {'longer': 'short', 'shorter': 'nearbytes'}.get(why, 'db') if g.fix.get(o) is None else 'db'


def main():
    global PLAN
    path, a = config.pop_config(sys.argv[1:]); setup(config.load(path))
    if '--plan' in a:
        import json
        PLAN = json.load(open(a[a.index('--plan') + 1]))
        del a[a.index('--plan'):a.index('--plan') + 2]
    g = Gen(a[0], keep_db='--keep-db' in a, no_near_names='--no-near-names' in a)
    text = g.run()
    if '--refs' in a:
        import json
        print(json.dumps({'near': sorted(f'{p:04X}:{o:04X}' for p, o in g.refs['near']),
                          'far': sorted(f'{p:04X}:{o:04X}' for p, o in g.refs['far']),
                          'seg': sorted(f'{p:04X}' for p in g.refs['seg'])}))
        return
    if '--fix' in a:
        for rnd in range(8):
            errs, res = check(g, text)
            lines = text.split('\n')
            if errs:
                for ln, msg in errs:
                    print(f'round {rnd}: error line {ln}: {msg}: {lines[ln - 1].strip()}', file=sys.stderr)
                # map the line back to an item: the nearest instruction line above it
                changed = False
                for ln, msg in errs:
                    o = line_offset(g, lines, ln)
                    if o is not None and g.fix.get(o) != 'db': g.fix[o] = 'db'; changed = True
                if not changed: break
                text = g.run(); continue
            obj, mask = res
            bad = compare(g, obj, mask)
            print(f'round {rnd}: {len(bad)} items differ', file=sys.stderr)
            if not bad: break
            for o, why in bad.items(): mend(g, o, why)
            text = g.run()
    sys.stdout.write(text)
    if '--items' in a:
        import json
        out = []
        # what names each place in the unit: a branch, a word immediate, a cs: displacement
        names = {}
        for o, i in g.ins.items():
            if g.fix.get(o) in ('db', 'data'): continue
            t = g.branch_target(i)
            if t is not None: names.setdefault(t, []).append(o)
            for k in range(i.op_count):
                if i.op_kind(k) == OpKind.IMMEDIATE16: names.setdefault(i.immediate16, []).append(o)
                elif i.op_kind(k) == OpKind.MEMORY and i.memory_segment == Register.CS and i.memory_displ_size:
                    names.setdefault(i.memory_displacement & 0xFFFF, []).append(o)
        for kind, o, n, _ in g.items:
            if kind == 'data':
                how = 'data'
                refs = sorted({r for t in range(o, o + n) for r in names.get(t, [])})
                out.append({'off': o, 'len': n, 'how': how, 'evidence': None, 'refs': refs,
                            'what': 'offset table' if o in g.offtables else None})
                continue
            elif kind == 'multi': how = 'directive'
            elif o in g.dbwhy: how = 'bytes: ' + g.dbwhy[o]
            else: how = 'instruction'
            out.append({'off': o, 'len': n, 'how': how, 'evidence': g.evidence.get(o)})
        json.dump({'segoff': g.lo, 'items': out}, open(a[a.index('--items') + 1], 'w'))


def line_offset(g, lines, ln):
    """The segment offset of the item a source line (1-based) belongs to."""
    j = ln - 1 - g.hdrlines; best = None
    for kind, o, n, l0 in g.items:
        if l0 <= j: best = o
        else: break
    return best


if __name__ == '__main__':
    main()

"""Does the stage find the switches of each file? Programs of invented files (switchprogs.py), each file under switches
chosen by a seed, and what the stage says of each compared with the truth:

    python3 tools/tests/switchtruth.py make DIR SEEDS          programs of the seeds (1-10,15): DIR/sN, and the list DIR/programs.toml
    python3 tools/sieve.py programs DIR/programs.toml --out OUT --cache CACHE --processes N       the stage on them
    python3 tools/tests/switchtruth.py score DIR OUT [--list] [--cost]

The model goes with the seed: small, medium, compact, large, huge. In a program of an odd seed each file has switches of its
own; in one of an even seed they are the program's, and a file has another of each now and then. score works on any
program that has its objects, its P.MAP and a plan.json ({"modules": [[file, switches], ...]}).

For each file and switch: right or wrong, and whether the stage says that the code settles it. Line numbers are -y in some programs and -v in others, which are the
same code, and a file that has them and no -O counts as one without: nothing of it is in the code. A file's switches are those of
the module that has most of its functions; `parted` counts the functions in a module that is mostly another file's. --cost: the
functions not found are decompiled under their true switches too, and those found so are what the wrong switches cost."""
import concurrent.futures as cf, json, os, random, re, sys
from collections import Counter, defaultdict
here = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(here)); sys.path.insert(0, here)
import switchprogs

NAMES = {'N': '-N', 'k': '-k-', 'G': '-G', 'O': '-O', 'Z': '-Z', '1': '-1', 'Y': '-Y', 'y': '-y'}
SHARE = {'N': .3, 'k': .45, 'G': .5, 'O': .6, 'Z': .35, '1': .25, 'Y': .3, 'y': .45} # how often a file, or a program, has it
OTHER = .15                                                                        # how often a file has not what its program has


def plan(seed):
    """(model, [(file, switches)]) of a seed"""
    R = random.Random(f'switches {seed}'); model = 'smclh'[seed % 5]; ended = sorted(switchprogs.ENDED); files = ['BASE', *R.sample(ended, 3), *R.sample(sorted(set(switchprogs.FILES) - set(ended)), 6)]
    has = [x for x in NAMES if x != 'Y' or model in 'mlh']; base = {x: R.random() < SHARE[x] for x in has}
    # few programs mix processors
    if R.random() < .5: base['1'] = False; has.remove('1')
    def of(): return {x: base.get(x, False) != (R.random() < OTHER) if seed % 2 == 0 else R.random() < SHARE[x] for x in has}
    names = {**NAMES, 'y': '-v' if seed % 3 == 0 else '-y'}; return model, [(n, ' '.join(names[x] for x, v in of().items() if v)) for n in ('MAIN', *files)]


def build(d, seed):
    """the program of a seed, in d"""
    from ruleprogs import EMU, PROGS
    from test_rules import make
    model, P = plan(seed); os.makedirs(d, exist_ok=True)
    src = {'MAIN': switchprogs.main([n for n, _ in P if n not in ('MAIN', 'BASE')]), 'BASE': switchprogs.BASE}
    make(d, next(iter(PROGS.values()))._replace(model=model, files={n: (sw, src.get(n) or switchprogs.HEAD + switchprogs.FILES[n]) for n, sw in P}, libs=EMU, link='/c/m/s/l', first=(), objs=()))
    json.dump(dict(model=model, modules=P), open(os.path.join(d, 'plan.json'), 'w'), indent=1); return d


def seeds(text): return [n for x in text.split(',') for a, _, b in [x.partition('-')] for n in range(int(a), int(b or a) + 1)]


def given(opts, x):
    o = opts.split(); return '-O' in o and ('-y' in o or '-v' in o) if x == 'y' else NAMES[x] in o or x == 'Y' and '-Yo' in o


def truth(d):
    """[(first byte, last, file, its switches)], where the stage has the code: true_program lays an overlay's out so"""
    import objtruth
    def of(out):
        J = json.load(open(os.path.join(d, 'plan.json'))); sw = {n.upper(): o for n, o, *_ in J['modules']}
        return [(a, b, n, sw[n.upper()]) for a, b, n in objtruth.true_program(d, out)['spans'] if n.upper() in sw]
    return of


def scored(d, out):
    """(rows, {switch: Counter}, functions): a row for each true file: file, switch, what the stage gives, whether it says so"""
    F = json.load(open(os.path.join(out, 'exe2c.json'))); T = truth(d)(out); rows = []; C = defaultdict(Counter); by = defaultdict(list)
    mods = {l.split('\t')[0]: l.rstrip('\n').split('\t') for l in open(os.path.join(out, 'switches.tsv')) if l[0] != '#'}; mine = lambda a: next((t for t in T if t[0] <= a < t[1]), None)
    for f in F:
        f['file'] = mine(f['start'])
        if f['file']: by[f['module']].append(f)
    most = {m: Counter(f['file'][2] for f in L).most_common(1)[0][0] for m, L in by.items()}
    for t in T:
        L = [f for f in F if f['file'] == t]
        if not L: continue
        m = Counter(f['module'] for f in L).most_common(1)[0][0]; opts = next(f['opts'] for f in L if f['module'] == m); C['files']['all'] += 1; C['files']['parted'] += sum(most[f['module']] != t[2] for f in L); ok = True
        for x in NAMES:
            v, w = given(opts, x), given(t[3], x); ok &= v == w; how = ('open' if NAMES[x] in mods[m][5].split() else 'said') + (', right' if v == w else ', wrong'); C[x][how] += 1; rows.append((t[2], x, w, how, m, len(L)))
        C['files']['all right'] += ok
    return rows, C, F


def cost(d, out, F, budget=400):
    """[(function, file, its switches in the stage, the true ones)] of those not exact that are so under the true switches"""
    import exe2c, tcc101
    left = [f for f in F if f['file'] and f['verdict'] != 'EXACT']; args = os.environ['EXHUME_DECOMPILER'], str(tcc101.default_library()), _include(out)
    own = lambda o: sorted(x.replace('-Yo', '-Y').replace('-v', '-y') for x in o.split() if x not in ('-y', '-v') or given(o, 'y'))
    jobs = [(f['start'], os.path.join(out, 'objects', f['module'] + '.OBJ'), f['name'], true(f), budget) for f in left if own(f['opts']) != own(' '.join(true(f)))]
    if not jobs: return []
    exe2c._start(*args); got = {j[0]: exe2c._run(j)[1]['verdict'] for j in jobs}
    return [(f['name'], f['file'][2], f['opts'], ' '.join(true(f))) for f in left if got.get(f['start']) == 'EXACT']


def true(f): return [next(x for x in f['opts'].split() if x.startswith('-m')), *(x for x in f['file'][3].split() if not x.startswith('-m'))]


def _include(out):
    h = os.path.join(out, 'headers')
    if os.path.isdir(h): return h
    import includes
    home = os.environ.get('EXHUME_TC')
    if includes.installed(home): return home
    includes.root(home, h); return h


def one(job):
    d, out, dear = job
    try: rows, C, F = scored(d, out)
    except FileNotFoundError as e: return d, None, None, str(e), ()
    return d, rows, C, Counter(f['verdict'] for f in F if f['file']), cost(d, out, F) if dear else ()


def main(a):
    dear, listed = '--cost' in a, '--list' in a; a = [x for x in a if x[:2] != '--']
    if a[0] == 'make':
        S = seeds(a[2]); D = os.path.abspath(a[1])
        with cf.ProcessPoolExecutor(5) as ex: list(ex.map(build, [os.path.join(D, f"s{n}") for n in S], S))
        open(os.path.join(D, 'programs.toml'), 'w').write(''.join(f'[[program]]\nname = "s{n}"\nconfig = "s{n}/exhume.toml"\nsteps = ["objects", "switches", "decompile", "judge"]\n\n' for n in S)); return
    where = [(os.path.join(a[1], n), os.path.join(a[2], n, 'build', 'exe2c')) for n in sorted(os.listdir(a[2])) if os.path.exists(os.path.join(a[1], n, 'plan.json'))]
    total = defaultdict(Counter); V = Counter(); lost = Counter(); n = 0
    with cf.ProcessPoolExecutor(5) as ex:
        for d, rows, C, v, dearly in ex.map(one, [(*w, dear) for w in where]):
            p = os.path.basename(d)
            if rows is None: print(f'{p}: no result: {v}'); continue
            for x in C: total[x] += C[x]
            V += v; n += 1; wrong = [(f, x, w, how, m, k) for f, x, w, how, m, k in rows if 'wrong' in how]
            if listed: print(f"{p}: {C['files']['all right']} of {C['files']['all']} files, {C['files']['parted']} functions parted" + ''.join(f'\n    {f} ({k} functions, in {m}): {"" if w else "not "}{NAMES[x]}, {how}' for f, x, w, how, m, k in wrong))
            for f, file, had, right in dearly:
                k = ' '.join(sorted(set(had.split()) ^ set(right.replace('-v', '-y').split()) - {'-Yo'})); lost[k] += 1
                if listed: print(f'    {f} of {file}: exact under {right}, not under {had}')
    print(f"{n} programs, {total['files']['all']} files, {total['files']['all right']} with all their switches right; {total['files']['parted']} functions with another file's; " + ', '.join(f'{v} {k}' for k, v in V.items()))
    print('switch   said: right  wrong   open: right  wrong')
    for x in NAMES: c = total[x]; print(f"{NAMES[x]:6} {c['said, right']:12} {c['said, wrong']:6} {c['open, right']:13} {c['open, wrong']:6}")
    if dear: print(f'{sum(lost.values())} functions exact under the true switches only; by the switches that differ:', dict(lost.most_common()))


if __name__ == '__main__': main(sys.argv[1:])

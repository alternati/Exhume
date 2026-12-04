"""Check the parts of the merge rule that the gates do not: a file is merged only when it
passes match and verify AND has finished its skill (match-file for C, match-asm for assembly).

    python3 tools/mergecheck.py src/FILE.C|ASM [--no-build]

FAIL (exit 1):
  - match.py's per-row count is not the whole segment: rows that do not match, or rows that
    match.py cannot find (an asm row label that is not public), even when the segment matches;
  - an assembly `db` whose comment is an instruction (a fallback, skills/match-asm step 4),
    unless the comment says why the assembler cannot make it ("cannot", "never", "no form").
WARN (for the reviewer):
  - a memory operand or `offset` written as a number of three or more hex digits (an address
    written as a number?);
  - `goto` in C (copying the original's jumps rather than finding the structured shape).
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
MNEM = (r'(mov|test|loop\w*|call|jmp|j[a-z]{1,3}|add|adc|sub|sbb|cmp|push|pop|ret\w*|and|or|xor|'
        r'inc|dec|lea|les|lds|int|shl|shr|sar|sal|rol|ror|rcl|rcr|mul|imul|div|idiv|neg|not|'
        r'xchg|in|out|rep\w*|movs\w|stos\w|lods\w|scas\w|cmps\w|cbw|cwd|enter|leave|nop)')
REG = r'\b(a[xlh]|b[xlhp]|c[xlhs]|d[xlhis]|es|s[ip]|ss)\b'
# the comment must read as an instruction: a mnemonic, then operands (a register, [ or ,) or nothing
DB_FALLBACK = re.compile(r'^\s*(\w+\s+)?db\s[^;]*;\s*' + MNEM + r'(\s*$|\s+[^;]*?(\[|,|' + REG + r'|\b[A-Z_]\w*[0-9A-F]{4}\b|\b[0-9][0-9A-F]*h\b))', re.I)
REASON = re.compile(r'cannot|never|no form|not encodable', re.I)
NUM_MEM = re.compile(r'((?:ds|es|cs|ss):\[[0-9][0-9A-F]{2,}h\]|\[(?:bx|si|di|bp)\s*\+\s*[0-9][0-9A-F]{2,}h\]'
                     r'|offset\s+[0-9][0-9A-F]{2,}h?\b)', re.I)


def main():
    a = sys.argv[1:]
    if not a or a[0].startswith('-'):
        print(__doc__); return 2
    src = a[0]; fails = []; warns = []
    cmd = [sys.executable, os.path.join(HERE, 'match.py'), src] + (['--no-build'] if '--no-build' in a else [])
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    last = [l for l in out.splitlines() if l.startswith('-- ')]
    m = re.search(r'(\d+)/(\d+) bytes', last[-1]) if last else None
    if last and last[-1].startswith('-- data-only unit') and 'WHOLE SEGMENT MATCHES' in last[-1]:
        pass   # no code and no rows: verify.py alone judges a data-only file
    elif not m or 'WHOLE SEGMENT MATCHES' not in last[-1]:
        fails.append('match: ' + (last[-1] if last else 'no result'))
    elif m.group(1) != m.group(2):
        fails.append(f'match: rows cover {m.group(1)} of {m.group(2)} bytes although the segment matches '
                     '(a row label not public, or a row that is not a function)')
    is_asm = src.upper().endswith('.ASM')
    for n, line in enumerate(open(src, encoding='latin1'), 1):
        code = line.split(';', 1)[0] if is_asm else line.split('//', 1)[0]
        if is_asm and DB_FALLBACK.match(line) and not REASON.search(line):
            fails.append(f'{src}:{n}: db fallback without a reason: {line.strip()}')
        if NUM_MEM.search(code):
            warns.append(f'{src}:{n}: number used as an address? {line.strip()}')
        if not is_asm and re.search(r'\bgoto\b', code):
            warns.append(f'{src}:{n}: goto: {line.strip()}')
    for w in warns: print('WARN', w)
    for f in fails: print('FAIL', f)
    print(f'-- mergecheck: {len(fails)} failures, {len(warns)} warnings')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

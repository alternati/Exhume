"""asmgen.py's default mode (no --plan: an IDA listing read by segment, the target table's procs)
on a synthetic program, for five changes made for Bumpy outside plan mode. No game data,
no DOS, no assembler: asmgen without --fix only decodes and writes the source.

    .venv/bin/python -m unittest tools.tests.test_asmgen
"""
import os, sys, json, struct, tempfile, subprocess, unittest
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# seg000 at paragraph 0 (0x30 bytes), seg001 at paragraph 3, DGROUP at paragraph 4.
#   0000 B8 03 00     mov ax,seg001          the word is relocated: a segment value of 3
#   0003 2E 8B 01     mov ax,cs:[bx+di]      no displacement
#   0006 3E FF 56 00  call word ptr ds:[bp]  a DS prefix on an indirect call (iced: notrack)
#   000A C3           ret
#   000B B8           db (the listing's)     decodes as mov ax,90C3h, over the proc at 000C
#   000C C3           sub_C: ret
#   000D 90 C3        db (the listing's)
#   000F E9 00 80     byte_1000F: db         decodes as jmp near 8012h, out of the segment (named,
#                                            so asmgen tries it as a run of its own)
#   0012 E9 F7 FF     sub_12: jmp near sub_C (backward, in reach of a short jump)
#   0015 00 x 1B
SEG0 = bytes.fromhex('B80300' '2E8B01' '3EFF5600' 'C3' 'B8' 'C3' '90C3' 'E90080' 'E9F7FF') + bytes(0x1B)
SEG1 = b'\xC3' + bytes(15)
DATA = bytes(16)
LISTING = """; Base Address: 1000h Range: 10000h - 10050h Loaded length: 50h
seg000 segment byte public 'CODE' use16
sub_10000 proc near
                mov     ax, seg seg001
                mov     ax, cs:[bx+di]
                call    word ptr ds:[bp+0]
                retn
sub_10000 endp
                db 0B8h
sub_1000C proc near
                retn
sub_1000C endp
                db 90h, 0C3h
byte_1000F      db 0E9h, 0, 80h
sub_10012 proc near
                jmp     near ptr sub_1000C
sub_10012 endp
                db 1Bh dup(0)
seg000 ends
seg001 segment byte public 'CODE' use16
sub_10030 proc far
                retf
sub_10030 endp
                db 0Fh dup(0)
seg001 ends
dseg segment byte public 'DATA' use16
byte_10040 db 10h dup(0)
dseg ends
end
"""


def exe(image, relocs, ss):
    h = struct.pack('<14H', 0x5A4D, (32 + len(image)) % 512, (32 + len(image) + 511) // 512, len(relocs), 2, 0,
                    0xFFFF, ss, 0x10, 0, 0, 0, 0x1C, 0)
    h += b''.join(struct.pack('<HH', o, s) for s, o in relocs)
    return h + bytes(32 - len(h)) + image


class DefaultMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); r = self.tmp.name
        def put(name, data):
            p = os.path.join(r, name); os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb' if isinstance(data, bytes) else 'w') as f: f.write(data)
        put('T.EXE', exe(SEG0 + SEG1 + DATA, [(0, 1)], 4))
        put('T.asm', LISTING)
        put('targets/seg000.tsv', '# segment seg000 base 0x20 size 0x30 org 0x0\n'
            'sub_10000\tsub_10000\t0x0\t0xC\nsub_1000C\tsub_1000C\t0xC\t0x6\nsub_10012\tsub_10012\t0x12\t0x1E\n')
        put('targets/X.tsv', '# segment X base 0x32 size 0x3 org 0x12\nsub_10012\tsub_10012\t0x0\t0x3\n')
        put('map/segments.tsv', '# name\tfile offset\nseg000\t20\nseg001\t50\n')
        put('map/procs.tsv', '# segment\tname\toffset\n')
        put('symbols.tsv', '# name\taddress\tname source\n')
        put('plan.json', json.dumps({'segment': '_TEXT', 'align': 'byte', 'class': 'CODE',
                                     'names': {'0000:000C': '_sub_1000C'}, 'segsyms': {}, 'exports': {}}))
        self.cfg = os.path.join(r, 'exhume.toml')
        put('exhume.toml', f'[project]\nname = "T"\nroot = "{r}"\n[binary]\nexe = "{r}/T.EXE"\n'
                           f'dgroup_para = 4\nlisting = "{r}/T.asm"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def asmgen(self, unit='seg000', *args):
        r = subprocess.run([sys.executable, os.path.join(TOOLS, 'asmgen.py'), '--config', self.cfg, unit, *args],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def items(self):
        p = os.path.join(self.tmp.name, 'items.json')
        self.asmgen('seg000', '--items', p)
        with open(p) as f: return {x['off']: x for x in json.load(f)['items']}

    # 1. try_code: bytes the listing left as data are not code when their decode runs over a
    #    known start of code, or is a near branch out of the unit
    def test_try_code_rejects_overlap(self):
        src = self.asmgen()
        self.assertNotIn('90C3h', src)                  # mov ax,90C3h would run over sub_1000C
        self.assertIn('_sub_1000C proc near\n        ret\n', src)
        self.assertEqual(self.items()[0xB]['how'], 'data')

    def test_try_code_rejects_branch_out_of_unit(self):
        it = self.items()
        self.assertEqual(it[0xF]['how'], 'data')        # not an instruction written as bytes
        self.assertNotIn('target outside the segment', self.asmgen())

    # 2. a cs: operand with no displacement gets no label
    def test_no_label_without_displacement(self):
        src = self.asmgen()
        self.assertRegex(src, r'\n        mov     ax,word ptr cs:\[bx\+di\]\n')
        self.assertEqual(self.items()[0x3]['how'], 'instruction')

    # 3. a relocated segment value of 0 to 9 (iced writes it bare) is named
    def test_small_segment_value_named(self):
        src = self.asmgen()
        self.assertRegex(src, r'\n        mov     ax,seg seg001\n')

    # 4. iced's notrack (its name for a DS prefix on an indirect call) is not in the source
    def test_notrack(self):
        src = self.asmgen()
        self.assertNotIn('notrack', src)
        self.assertRegex(src, r'\n        call    word ptr ds:\[bp\]\n')

    # 5. a backward near jump TASM would shorten is written as bytes only when its target is in
    #    the unit: one to another module is `jmp NAME`, which TASM cannot shorten. In default
    #    mode a target outside the unit has no name, so only plan mode reaches the rule; there
    #    sub_10012 alone is a unit and sub_1000C another's.
    def test_backward_near_jump_out_of_unit(self):
        src = self.asmgen('X', '--plan', os.path.join(self.tmp.name, 'plan.json'))
        self.assertIn('        jmp     _sub_1000C\n', src)
        self.assertNotIn('_sub_1000C-$-2', src)
        self.assertIn('extrn   _sub_1000C:near', src)

    def test_backward_near_jump_in_unit(self):
        # inside the unit the rule still writes the bytes (TASM would make it a short jump)
        src = self.asmgen()
        self.assertIn('        db      0E9h\n        dw      _sub_1000C-$-2\n', src)


if __name__ == '__main__':
    unittest.main()

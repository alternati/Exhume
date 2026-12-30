"""tools/rebuild.py, tools/listing.py and asmgen.py's plan mode on a synthetic program: no game
data, no DOS, no assembler (asmgen without --fix only decodes and writes the source).

    .venv/bin/python -m unittest discover -s tools/tests -t .
"""
import os, sys, json, struct, tempfile, types, subprocess, unittest
TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS)
import rebuild

# A code segment at paragraph 0 (0x20 bytes) and DGROUP at paragraph 2.
#   0000 BB 10 00     mov bx,0010h        the offset table's address
#   0003 2E FF 11     call cs:[bx+di]     no displacement: no label may stand for it
#   0006 EB 0C        jmp short 0014h     into bytes the listing left as data
#   0008 C3           ret                 (the table's first entry, known code)
#   0009 00 x7                            zeros
#   0010 08 00 18 00                      the table: 0008h, 0018h
#   0014 B8 01 00 C3  mov ax,1 / ret      data in the listing, reached by the jmp
#   0018 B8 02 00 C3  mov ax,2 / ret      data in the listing, reached through the table
#   001C 3E FF 56 00  notrack call ds:[bp+0]   (iced names the DS prefix notrack)
CODE = bytes.fromhex('BB1000' '2EFF11' 'EB0C' 'C3' + '00' * 7 + '08001800' 'B80100C3' 'B80200C3' '3EFF5600')
DATA = bytes(16)
LISTING = """; Base Address: 1000h Range: 10000h - 10030h Loaded length: 30h
seg000 segment byte public 'CODE' use16
sub_10000 proc near
                mov     bx, 10h
                call    word ptr cs:[bx+di]
                jmp     short loc_10014
sub_10000 endp
sub_10008 proc near
                retn
sub_10008 endp
                db 7 dup(0)
                db 8, 0, 18h, 0
loc_10014:
                db 0B8h, 1, 0, 0C3h
                db 0B8h, 2, 0, 0C3h
sub_1001C proc near
                call    word ptr ds:[bp+0]
sub_1001C endp
seg000 ends
dseg segment byte public 'DATA' use16
byte_10020 db 10h dup(0)
dseg ends
end
"""


def mz(image, ss, sp=0x10):
    h = struct.pack('<14H', 0x5A4D, (32 + len(image)) % 512, (32 + len(image) + 511) // 512, 0, 2, 0, 0xFFFF,
                    ss, sp, 0, 0, 0, 0x1C, 0)
    return h + bytes(32 - len(h)) + image


class Synthetic(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); r = self.tmp.name
        def put(name, data, mode='w'):
            with open(os.path.join(r, name), mode) as f: f.write(data)
        put('T.EXE', mz(CODE + DATA, 2), 'wb'); put('T.asm', LISTING)
        os.mkdir(os.path.join(r, 'targets'))
        put(os.path.join('targets', 'U.tsv'), 
            '# segment U base 0x20 size 0x20 org 0x0\nsub_10000\tsub_10000\t0x0\t0x8\n'
            'sub_10008\tsub_10008\t0x8\t0x14\nsub_1001C\tsub_1001C\t0x1C\t0x4\n')
        put('symbols.tsv', '# name\taddress\tname source\n')
        self.cfg = os.path.join(r, 'exhume.toml')
        put('exhume.toml', f'[project]\nname = "T"\nroot = "{r}"\ntargets = "{r}/targets"\n'
                                  f'symbols = "{r}/symbols.tsv"\n[binary]\nexe = "{r}/T.EXE"\n'
                                  f'dgroup_para = 2\nlisting = "{r}/T.asm"\n')
        self.plan = os.path.join(r, 'plan.json')
        put('plan.json', json.dumps({'segment': '_TEXT', 'align': 'byte', 'class': 'CODE', 'names': {}, 'segsyms': {}, 'exports': {}}))

    def tearDown(self):
        self.tmp.cleanup()

    def asmgen(self):
        r = subprocess.run([sys.executable, os.path.join(TOOLS, 'asmgen.py'), '--config', self.cfg, 'U', '--plan', self.plan],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_listing_walk(self):
        import config, listing
        L = listing.walk(config.load(self.cfg))
        self.assertEqual(sorted(L.code), [0x0, 0x3, 0x6, 0x8, 0x1C])
        self.assertEqual(L.procs, {0x0: 'sub_10000', 0x8: 'sub_10008', 0x1C: 'sub_1001C'})
        self.assertEqual(L.mismatch, [])

    def test_offset_table_and_branch_into_data(self):
        src = self.asmgen()
        # the table is written as offsets, and its address as `offset`
        self.assertIn('dw      _sub_10008,L0018', src)
        self.assertIn('mov     bx,offset L0010', src)
        # the code the listing left as data is instructions
        self.assertIn('mov     ax,1', src)
        self.assertIn('mov     ax,2', src)

    def test_no_label_for_a_missing_displacement(self):
        src = self.asmgen()
        self.assertRegex(src, r'call\s+word ptr cs:\[bx\+di\]')

    def test_notrack(self):
        src = self.asmgen()
        self.assertNotIn('notrack', src)
        self.assertRegex(src, r'call\s+word ptr ds:\[bp\]')


    def test_unit_starting_with_data(self):
        # a unit that starts at the table: its first row is a label, and nothing there is decoded
        with open(os.path.join(self.tmp.name, 'targets', 'V.tsv'), 'w') as f:
            f.write('# segment V base 0x30 size 0x4 org 0x10\nbyte_10010\tbyte_10010\t0x0\t0x4\n')
        r = subprocess.run([sys.executable, os.path.join(TOOLS, 'asmgen.py'), '--config', self.cfg, 'V', '--plan', self.plan],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('_byte_10010 label byte', r.stdout)
        self.assertNotIn('proc', r.stdout)
        self.assertIn('db      8h,0h,18h,0h', r.stdout)


class Helpers(unittest.TestCase):
    def test_align_for(self):
        self.assertEqual(rebuild.align_for(0x10, 0x10, True), 'byte')
        self.assertEqual(rebuild.align_for(0x11, 0x12, True), 'word')
        self.assertEqual(rebuild.align_for(0x11, 0x20, True), 'para')
        # TLINK puts a dword-aligned segment on a paragraph: a gap only dword explains is data
        self.assertIsNone(rebuild.align_for(0x56EA, 0x56EC, True))
        self.assertIsNone(rebuild.align_for(0x11, 0x12, False))

    def test_masked_find(self):
        hay = bytes.fromhex('0011223344556677')
        self.assertEqual(rebuild.masked_find(hay, bytes.fromhex('22FF44'), [0, 1, 0]), [2])
        self.assertEqual(rebuild.masked_find(hay, bytes.fromhex('2299'), [0, 0]), [])

    def test_restyle_header(self):
        # TLINK's relocations in its own order and form; the original's sorted and normalised
        img = bytes(64)
        def exe(rels, table, hdrpara, minalloc):
            h = struct.pack('<14H', 0x5A4D, 0, 0, len(rels), hdrpara, minalloc, 0xFFFF, 0, 0, 0, 0, 0, table, 0)
            h += bytes(table - len(h)) + b''.join(struct.pack('<HH', o, s) for o, s in rels)
            h += bytes(hdrpara * 16 - len(h)); total = len(h) + len(img)
            h = bytearray(h); struct.pack_into('<HH', h, 2, total % 512, (total + 511) // 512)
            return bytes(h) + img
        tl = exe([(0x22, 1), (0x05, 0)], 0x3E, 5, 0)
        orig = exe([(0x5, 0), (0x2, 3)], 0x1C, 32, 0xD3)
        with tempfile.TemporaryDirectory() as d:
            notes = rebuild.restyle_header(tl, orig, os.path.join(d, 'o.exe'))
            with open(os.path.join(d, 'o.exe'), 'rb') as f: self.assertEqual(f.read(), orig)
        self.assertIn('min alloc 0xd3 from the original (the link gives 0x0)', notes)
        # zeros behind the image: written only where the header is no linker's, since a link that lacks some of the program's is not equal
        def again(tl, o, same, denied=(), header=True, padded=0):
            with tempfile.TemporaryDirectory() as d:
                rebuild.restyle_header(tl, o, os.path.join(d, 'o.exe'), types.SimpleNamespace(denied=set(denied), header=header, padded=padded))
                with open(os.path.join(d, 'o.exe'), 'rb') as f: self.assertEqual(f.read() == o, same)
        more = bytearray(orig + bytes(16)); struct.pack_into('<HH', more, 2, len(more) % 512, (len(more) + 511) // 512); more = bytes(more)
        again(tl, more, True, header=False, padded=16); again(tl, more, False)
        # other paragraphs, or another order: only where something shows that no linker wrote them
        again(tl, exe([(0x2, 3), (0x05, 0)], 0x3E, 5, 0), True, ['frames']); again(tl, exe([(0x2, 3), (0x05, 0)], 0x3E, 5, 0), False)
        three = exe([(0x22, 1), (0x05, 0), (0x8, 0)], 0x3E, 5, 0); mixed = exe([(0x05, 0), (0x22, 1), (0x8, 0)], 0x3E, 5, 0); again(three, mixed, True, ['frames', 'order'])
        with self.assertRaises(SystemExit): again(three, mixed, True, ['frames'])
        bad = exe([(0x24, 1), (0x05, 0)], 0x3E, 5, 0)
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            rebuild.restyle_header(bad, orig, os.path.join(d, 'o.exe'))


if __name__ == '__main__':
    unittest.main()

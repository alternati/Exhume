"""mergecheck.py on invented sources: what it refuses, and what it only warns of. match.py is stood in for, so no compiler and no game.

    python3 -m unittest tools.test_mergecheck"""
import contextlib, io, os, sys, tempfile, types, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mergecheck

WHOLE = '-- 40/40 bytes match, WHOLE SEGMENT MATCHES\n'


class Mergecheck(unittest.TestCase):
    def run_on(self, name, text, match=WHOLE):
        """(exit code, what it prints) for a source with this text"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, name); out = io.StringIO()
            with open(p, 'w', encoding='latin1') as f: f.write(text)
            with mock.patch.object(sys, 'argv', ['mergecheck.py', p]), contextlib.redirect_stdout(out), \
                    mock.patch.object(mergecheck.subprocess, 'run', return_value=types.SimpleNamespace(stdout=match)):
                code = mergecheck.main()
        return code, out.getvalue()

    def test_clean(self):
        code, out = self.run_on('A.ASM', '  mov ax,[bp+6]\n  db 3,7,9 ; the three steps\n')
        self.assertEqual(code, 0, out); self.assertIn('0 failures, 0 warnings', out)

    def test_instructions_as_bytes(self):
        """a db whose comment is the instruction it stands for is refused, once for each"""
        code, out = self.run_on('A.ASM', '  db 89h,0C3h ; mov bx,ax\nS1234_0010 db 0EBh,0FEh ; jmp S1234_0010\n  db 0C3h ; ret\n')
        self.assertEqual(code, 1, out); self.assertIn('3 failures', out); self.assertEqual(out.count('db fallback without a reason'), 3)

    def test_with_a_reason(self):
        code, out = self.run_on('A.ASM', '  db 89h,0C3h ; mov bx,ax: TASM cannot make this form\n')
        self.assertEqual(code, 0, out)

    def test_rows_do_not_cover(self):
        """the segment matches, but a row is missing from the count"""
        code, out = self.run_on('A.ASM', '  ret\n', '-- 30/40 bytes match, WHOLE SEGMENT MATCHES\n')
        self.assertEqual(code, 1, out); self.assertIn('rows cover 30 of 40', out)

    def test_does_not_match(self):
        self.assertEqual(self.run_on('A.C', 'int f(void) { return 1; }\n', '-- 30/40 bytes match\n')[0], 1)
        self.assertEqual(self.run_on('A.C', 'int f(void) { return 1; }\n', '')[0], 1)

    def test_warnings(self):
        """an address written as a number, and goto in C: for the reviewer, not refused"""
        code, out = self.run_on('A.ASM', '  mov ax,ds:[5593h]\n  mov di,offset 5593h\n')
        self.assertEqual(code, 0, out); self.assertIn('2 warnings', out)
        code, out = self.run_on('A.C', 'void f(void) { goto end; end: ; }\n')
        self.assertEqual(code, 0, out); self.assertIn('1 warnings', out)


if __name__ == '__main__': unittest.main()

"""tools/fingerprint.py on EXEs made here: a header with the linker's mark and nothing else.

    .venv/bin/python -m unittest tools.tests.test_fingerprint
"""
import os, struct, subprocess, sys, tempfile, unittest
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fingerprint.py')


def said(mark, text=b''):
    img = (text + bytes(64))[:64] if len(text) < 64 else text; n = 512 + len(img)
    h = struct.pack('<14H', 0x5A4D, n % 512, (n + 511) // 512, 0, 32, 0, 0xFFFF, 0, 128, 0, 0, 0, 0x3E, 0) + bytes([1, 0, 0xFB, mark])
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'A.EXE')
        with open(p, 'wb') as f: f.write(h + bytes(512 - len(h)) + img)
        return subprocess.run([sys.executable, TOOL, p], capture_output=True, text=True).stdout


class Mark(unittest.TestCase):
    def test_one_mark_for_three_linkers(self):
        """Turbo C++ 1.01's TLINK 3.01 writes the mark that Borland C++ 2.0's TLINK 4.0 does"""
        l = next(x for x in said(0x30, b'Turbo C++ - Copyright 1990 Borland Intl.').split('\n') if 'linker marker' in x); self.assertIn('3.01 or 4.0', l); self.assertIn('does not tell which', l)

    def test_the_others(self):
        self.assertIn('Turbo C 2.x', said(0x20)); self.assertIn('TLINK 6.1', said(0x61)); self.assertIn('not yet measured', said(0x77))


if __name__ == '__main__': unittest.main()

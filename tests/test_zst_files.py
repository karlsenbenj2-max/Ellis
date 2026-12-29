# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A single file packed as .zst (Zstandard). All samples are made here and only read."""
import glob
import io
import os
import random
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import zstfile as Z
from tests.test_attached_files import SCRIPT, rate
from tests.test_newer_packing import BAD

SKIPPED = struct.pack('<II', 0x184D2A53, 5) + b'12345'
TEXT = b'Good morning, this is a note for tomorrow.\r\n' * 9000
PROGRAM = BAD + bytes(range(256)) * 40


def frame(b, says=True, kind=0, check=False, step=100000):
    """A packed part: the bytes as they are, or (kind 1) one byte that is repeated. says: whether it names its size."""
    out = Z.MARK + (bytes([0xA0 | check << 2]) + struct.pack('<I', len(b)) if says else bytes([check << 2, 0x60]))
    rows = [b[i:i + step] for i in range(0, len(b), step)] or [b'']
    for k, x in enumerate(rows):
        out += struct.pack('<I', len(x) << 3 | kind << 1 | (k == len(rows) - 1))[:3] + (x[:1] if kind == 1 else x)
    return out


def inside(r):
    return [m['name'] for m in r.get('members', [])]


def reasons(r):
    return ' | '.join(x[1] for x in r['reasons'])


def with_window(b, log):
    """The same packed part, which now asks for a window of 2 ** log bytes."""
    how, at = b[4], 5 if b[4] & 32 else 6
    return b[:4] + bytes([how & ~32, log - 10 << 3]) + b[at:]


class LargeWindow(unittest.TestCase):
    def test_a_part_that_asks_for_much(self):
        for what, b in {'says its size': frame(TEXT), 'does not': frame(TEXT, False), 'with others': None}.items():
            b = frame(b'first ') + with_window(frame(TEXT), 28) if b is None else with_window(b, 31)
            want = b'first ' + TEXT if what == 'with others' else TEXT
            with self.subTest(what):
                self.assertEqual(b''.join(Z.unpack(b, E.TAR_EXE, _env.work_dir('window'), lambda: 60)), want)

    def test_really_packed_and_as_a_tar(self):
        d = _env.work_dir('window2')
        with open(os.path.join(d, 'run.ps1'), 'wb') as f:
            f.write(SCRIPT + b'\n# ' + b'and so on ' * 20000)
        for log in (27, 28, 31):
            p = os.path.join(d, f'{log}.tar.zst')
            if subprocess.run([E.TAR_EXE, '--zstd', '--options', f'zstd:long={log}', '-cf', p, '-C', d, 'run.ps1'], capture_output=True).returncode:
                self.skipTest('this tar.exe cannot make one')
            with open(p, 'rb') as f:
                r = rate('a.tar.zst', f.read())
            self.assertGreaterEqual(r['score'], 60, log)
            self.assertFalse(r['incomplete'], (log, reasons(r)))

    def test_a_script(self):
        r = rate('run.ps1.zst', with_window(frame(SCRIPT), 30))
        self.assertEqual((r['level'], r['incomplete']), ('critical', False))

    def test_the_start(self):
        small, large = frame(TEXT), with_window(frame(TEXT), 29)
        self.assertEqual(Z._start(small, 0), (9, small[:9], False))
        self.assertEqual(Z._start(large, 0), (10, large[:5] + bytes([17 << 3]) + large[6:10], True))
        one = Z.MARK + bytes([0xA0]) + struct.pack('<I', 200 << 20)         # the window is as large as what is in it
        self.assertEqual(Z._start(one, 0), (9, Z.MARK + bytes([0x80, 17 << 3]) + one[5:], True))

    def test_what_nothing_would_show_is_not_taken_for_whole(self):
        with mock.patch.object(Z, 'WINDOW', 100_000):
            b = with_window(frame(TEXT), 18)
            self.assertTrue(Z._unsure(b, Z.parts(b)[0][0]))
            self.assertFalse(Z._unsure(with_window(frame(TEXT, check=True), 18), (0, 0, len(TEXT), True)))      # a checksum shows it
            self.assertFalse(Z._unsure(b, (0, 0, 90_000, True)))                                                 # too short to do it
            with self.assertRaises(Z.Broken):
                list(Z.unpack(b, E.TAR_EXE, _env.work_dir('window3'), lambda: 60))


class Parts(unittest.TestCase):
    def test_where_they_are(self):
        a, b, c = frame(TEXT), frame(b'abc', False), frame(b'')
        rows, whole = Z.parts(a + SKIPPED + b + c)
        self.assertTrue(whole)
        self.assertEqual([x[:2] for x in rows], [(0, len(a)), (len(a) + 13, len(a) + 13 + len(b)), (len(a) + 13 + len(b), len(a) + 13 + len(b) + len(c))])
        self.assertEqual([x[2:] for x in rows], [(len(TEXT), True), (3, False), (0, True)])

    def test_what_is_not_whole(self):
        a = frame(TEXT)
        for what, b in {'cut': a[:-9], 'other data behind': a + b'more of it', 'a skipped part that is cut': a + SKIPPED[:-1], 'nothing': b'x' * 50}.items():
            with self.subTest(what):
                self.assertFalse(Z.parts(b)[1])
        self.assertEqual(len(Z.parts(a[:-9])[0]), 1)

    def test_limits(self):
        self.assertFalse(Z.parts(frame(b'a') * (Z.MOST_PARTS + 5))[1])
        with mock.patch.object(Z, 'MOST_BLOCKS', 50):
            self.assertFalse(Z.parts(frame(b'a' * 100, step=1))[1])
            self.assertFalse(Z.parts(SKIPPED * 60)[1])
        rows, whole = Z.parts(frame(TEXT), most=5000)
        self.assertEqual((rows[0][1], whole), (5000, False))

    def test_any_bytes(self):
        """Damaged data ends the search, it never fails."""
        rnd, good = random.Random(5), frame(TEXT[:900], step=50) + SKIPPED + frame(TEXT[:300], False)
        for _ in range(1500):
            b = bytearray(good)
            for _ in range(rnd.randrange(1, 9)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            for start, end, size, sure in Z.parts(bytes(b[:rnd.randrange(1, len(b))]))[0]:
                self.assertLess(start, end)
                self.assertGreaterEqual(size, 0)


@unittest.skipUnless(os.path.isfile(E.TAR_EXE or '') and b'zstd' in subprocess.run([E.TAR_EXE, '--version'], capture_output=True).stdout,
                     'needs a tar.exe that reads zst')
class Opened(unittest.TestCase):
    def unpacked(self, b):
        with tempfile.TemporaryDirectory() as d:
            out = b''
            try:
                for x in Z.unpack(b, E.TAR_EXE, d, lambda: 30):
                    out += x
            except Z.Broken as e:
                return out, str(e)
            return out, ''

    def test_what_comes_out(self):
        for what, b, want in (('one part', frame(TEXT), TEXT), ('without its size', frame(TEXT, False), TEXT), ('small, without its size', frame(b'abc', False), b'abc'),
                              ('several', frame(TEXT) + SKIPPED + frame(b'one ', False) + frame(b'') + frame(b'two'), TEXT + b'one two'),
                              ('one byte again and again', frame(b'a' * 250000, False, 1), b'a' * 250000), ('begins with a skipped part', SKIPPED + frame(TEXT), TEXT)):
            with self.subTest(what):
                self.assertEqual(self.unpacked(b), (want, ''))

    def test_damaged(self):
        out, why = self.unpacked(frame(TEXT) + frame(TEXT, check=True) + b'\0\0\0\0')         # (a wrong checksum)
        self.assertTrue(why)
        self.assertTrue(out.startswith(TEXT))
        self.assertTrue(self.unpacked(frame(TEXT) + b'something else')[1])
        self.assertEqual(self.unpacked(b'x' * 90), (b'', 'no packed part'))

    def test_a_program(self):
        for name, b in (('tool.exe.zst', frame(PROGRAM)), ('tool.exe.zst', frame(PROGRAM, False)), ('notes.zst', frame(PROGRAM[:500], False) + SKIPPED + frame(PROGRAM[500:]))):
            with self.subTest(name, n=len(b)):
                r = rate(name, b)
                self.assertEqual(inside(r), [name[:-4]])
                self.assertGreaterEqual(r['score'], 19)               # (the most that such signs of a program in an archive give)
                self.assertFalse(r['incomplete'])

    def test_a_script(self):
        for b in (frame(SCRIPT), frame(SCRIPT, False), SKIPPED + frame(SCRIPT[:90]) + frame(SCRIPT[90:])):
            r = rate('run.ps1.zst', b)
            self.assertEqual((r['level'], inside(r)), ('critical', ['run.ps1']))

    def test_a_note(self):
        r = rate('note.txt.zst', frame(TEXT))
        self.assertEqual((r['score'], r['incomplete'], inside(r)), (0, False, ['note.txt']))

    def test_in_a_zip(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('run.ps1.zst', frame(SCRIPT))
        self.assertEqual(rate('a.zip', b.getvalue())['level'], 'critical')

    def test_an_archive_that_tar_did_not_see(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w') as t:
            i = tarfile.TarInfo('tool.exe')
            i.size = len(PROGRAM)
            t.addfile(i, io.BytesIO(PROGRAM))
        for packed in (SKIPPED + frame(b.getvalue(), False), frame(b.getvalue()[:700]) + SKIPPED + frame(b.getvalue()[700:])):
            r = rate('a.tar.zst', packed)
            self.assertIn('tool.exe', inside(r))
            self.assertGreaterEqual(r['score'], 19)

    def test_not_all_of_it(self):
        for what, b in {'cut': frame(TEXT)[:-50], 'something behind it': frame(TEXT) + b'more of it, and more'}.items():
            with self.subTest(what):
                r = rate('note.txt.zst', b)
                self.assertTrue(r['incomplete'])
                self.assertIn('could not all be unpacked', reasons(r) + str(r['details']))
        self.assertEqual(rate('run.ps1.zst', frame(SCRIPT) + b'something else')['level'], 'critical')

    def test_gigabytes_out_of_nothing(self):
        r = rate('a.txt.zst', frame(b'a' * (1 << 17), False, 1, step=1 << 17)[:-4] + (struct.pack('<I', (1 << 17) << 3 | 2)[:3] + b'a') * 9000 +
                 struct.pack('<I', 1)[:3])
        self.assertTrue(r['bomb'])

    def test_data_of_programs_is_only_noted(self):
        with mock.patch.object(E, 'analyze_zst', side_effect=AssertionError):
            r = rate('level.dat', frame(TEXT))
        self.assertEqual((r['score'], r['incomplete']), (0, False))

    def test_the_second_way(self):
        """tar.exe gave up on the last 135 KB of a scene that comes with Blender, when its parts were in the frame of a zip."""
        data = [os.urandom(300_000), b'x' * 70_000, os.urandom(1000)]
        packed, d = b''.join(map(frame, data)), _env.work_dir('second')
        self.assertEqual(b''.join(Z.unpack(packed, E.TAR_EXE, d, lambda: 60)), b''.join(data))
        real = Z._wrap

        def half(what, rows, sizes, out):                       # the first way stops within the second part
            real(what, [rows[0], (rows[1][0], rows[1][1] - 30_000, *rows[1][2:]), rows[2]], sizes, out)
        with mock.patch.object(Z, '_wrap', half):
            self.assertEqual(b''.join(Z.unpack(packed, E.TAR_EXE, d, lambda: 60)), b''.join(data))

    def test_nothing_is_left_behind(self):
        for b in (frame(TEXT, False), frame(TEXT)[:-9], b'\x28\xb5\x2f\xfd' + b'\xff' * 60):
            rate('note.txt.zst', b)
        self.assertEqual(glob.glob(os.path.join(E.APP_DIR, 'unpack-*')), [])

    def test_a_tar_that_cannot(self):
        with mock.patch.object(Z, 'unpack', side_effect=OSError):
            r = rate('run.ps1.zst', frame(TEXT))
        self.assertTrue(r['incomplete'])


if __name__ == '__main__':
    unittest.main()

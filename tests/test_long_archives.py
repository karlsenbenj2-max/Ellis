# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A harmful file behind a large harmless one, in every kind of packed tar and in an archive inside an archive. Only the first 64 MB of
what a .tar.gz unpacks to were read. The limits are made small here. Files made here, in memory only."""
import io
import random
import sys
import tarfile
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate, zipped
from tests.test_build_files import HARM

SMALL = 4096                                                    # what stands for a megabyte: 64 of them are 256 KB
LARGE = random.Random(3).randbytes(700_000)
MODES = {'a.tar': 'w', 'a.tar.gz': 'w:gz', 'a.tar.xz': 'w:xz', 'a.tar.bz2': 'w:bz2'}


def tar(mode, files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        for name, d in files:
            i = tarfile.TarInfo(name)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    return b.getvalue()


def pieces(d, size=5000):
    return iter([d[i:i + size] for i in range(0, len(d), size)])


class LongArchives(unittest.TestCase):
    def test_behind_a_large_file(self):
        for name, mode in MODES.items():
            d = tar(mode, [('p/big.bin', LARGE), ('p/run.ps1', HARM.encode()), ('p/more.bin', LARGE[:100_000])])
            with self.subTest(name), mock.patch.object(E, 'MB', SMALL):
                r = rate(name, d)
                self.assertGreaterEqual(r['score'], 60)
                self.assertFalse(r['incomplete'], r['details'])
                r = rate('a.zip', zipped({name: d}))
                self.assertGreaterEqual(r['score'], 60)
                self.assertFalse(r['incomplete'], r['details'])

    def test_a_harmless_long_one_is_checked_completely(self):
        for name, mode in MODES.items():
            with self.subTest(name), mock.patch.object(E, 'MB', SMALL):
                r = rate(name, tar(mode, [('p/big.bin', LARGE), ('p/words.txt', b'a few words\n')]))
                self.assertEqual((r['score'], r['incomplete']), (0, False), r['reasons'])

    def test_a_large_zip_in_a_zip(self):
        inner = zipped({'big.bin': LARGE, 'run.ps1': HARM.encode()})
        self.assertGreater(len(inner), 64 * SMALL)
        with mock.patch.object(E, 'MB', SMALL):
            self.assertGreaterEqual(rate('a.zip', zipped({'inner.zip': inner}))['score'], 60)
        self.assertEqual([E.read_most('a.zip', E.GB, d) // E.MB for d in (0, 1, 2)], [256, 64, 64])      # not all of them in memory at once

    def test_a_program_is_read_whole_or_as_before(self):
        def most(size, depth=0, **left):
            return E.read_most('a.exe', size * E.MB, depth, {**E.new_ctx(), **left}) // E.MB
        self.assertEqual((most(100), most(256), most(900), most(100, 1)), (256, 256, 256, 64))
        # when much was read before, or little time is left, the rest of the archive matters more
        self.assertEqual((most(100, budget=500 * E.MB), most(100, deadline=time.time() + 30)), (64, 64))

    def test_a_large_program_in_a_zip_is_checked_to_its_end(self):
        with open(sys.executable, 'rb') as f:
            d = f.read()
        kb = len(d) // 100                                                      # so large that it is over 64 "MB" and under 256
        with mock.patch.object(E, 'MB', kb):
            self.assertTrue(rate('a.zip', zipped({'in.zip': zipped({'a.exe': d})}))['incomplete'])          # too deep for that
            r = rate('a.zip', zipped({'a.exe': d}))
        self.assertFalse(r['incomplete'], r['details'])

    def test_far_into_a_program_too_large_to_read_whole(self):
        with open(sys.executable, 'rb') as f:
            d = f.read()
        kb = len(d) // 40                                                       # the program itself is 40 "MB"
        noise = random.Random(5).randbytes(kb)
        for more, least, most in ((b'', 0, 19), (b'\n' + HARM.encode() + b'\n', 20, 100)):
            with mock.patch.object(E, 'MB', kb):
                r = rate('a.zip', zipped({'a.exe': d + noise * 100 + more + noise * 160}))
            got = [m['score'] for m in r['members']]
            self.assertTrue(least <= max(got) <= most, (got, r['reasons']))
            self.assertTrue(r['incomplete'])                                    # the rest was not read, and that is said

    def test_large_scripts_do_not_use_up_the_time_of_a_small_one(self):
        filler = b'// a note about nothing at all, really\n' * 3000
        files = {**{f'a{i}.ps1': filler for i in range(8)}, 'z.ps1': HARM.encode()}
        clock = [time.time()]
        real = E.analyze_blob

        def slow(r, name, data, *a, **k):                                       # as if each large one took 20 of the 90 seconds
            clock[0] += 20 if len(data) == len(filler) else 0
            return real(r, name, data, *a, **k)
        with mock.patch.object(E, 'analyze_blob', slow), mock.patch.object(E.time, 'time', lambda: clock[0]):
            r = E.new_result('a.zip')
            slow(r, 'a.zip', zipped(files), E.new_ctx(), 0)
            E.finalize(r)
        self.assertGreaterEqual(r['score'], 60)
        self.assertTrue(r['incomplete'])

    def test_a_limit_is_said(self):
        d = tar('w:gz', [('p/big.bin', LARGE), ('p/run.ps1', HARM.encode())])
        with mock.patch.object(E, 'GB', 60_000):                              # 4 of them are the most that is unpacked
            r = rate('a.tar.gz', d)
        self.assertTrue(r['incomplete'])
        self.assertNotIn('damaged', ' '.join(t for _, t, _ in r['reasons']))

    def test_a_damaged_end_is_said_and_what_comes_before_it_is_seen(self):
        for name, mode in MODES.items():
            d = tar(mode, [('p/run.ps1', HARM.encode()), ('p/big.bin', LARGE)])
            with self.subTest(name):
                r = rate(name, d[:len(d) // 2])
                self.assertTrue(r['incomplete'])
                if 'bz2' not in name:                                           # (packed in blocks of 900 KB: half of one is nothing)
                    self.assertGreaterEqual(r['score'], 60)

    def test_far_too_much_is_still_a_bomb(self):
        with mock.patch.multiple(E, MB=SMALL, GB=10_000_000):
            r = rate('a.tar.gz', tar('w:gz', [('p/zeros.bin', bytes(30_000_000))]))
        self.assertTrue(r['bomb'])


class Unpacked(unittest.TestCase):
    def test_reads_like_a_file(self):
        d, rnd = random.Random(4).randbytes(900_000), random.Random(5)
        out, f = E._Unpacked(pieces(d), E.new_ctx()), io.BytesIO(d)
        while f.tell() < len(d):
            to = max(0, f.tell() + rnd.choice((-1, -1, 0, 512, 100_000)))
            f.seek(to)
            out.seek(to)
            n = rnd.choice((1, 512, 512, 70_000))
            self.assertEqual(out.read(n), f.read(n))
            self.assertEqual(out.tell(), f.tell()) if to < len(d) else None
            self.assertLess(len(out.buf), 200_000)                              # what was passed is not kept
        self.assertEqual((out.read(5), out.total, out.cut), (b'', len(d), False))
        self.assertRaises(OSError, out.seek, 0)

    def test_the_rest_is_counted(self):
        out = E._Unpacked(pieces(bytes(500_000)), E.new_ctx())
        out.read(10)
        out.to_the_end()
        self.assertEqual((out.total, out.stopped), (500_000, False))
        out = E._Unpacked(pieces(bytes(500_000)), E.new_ctx(), most=100_000)
        out.to_the_end()
        self.assertEqual((out.total, out.stopped, out.cut), (105_000, True, True))

    def test_time_is_up(self):
        out = E._Unpacked(pieces(bytes(500_000)), {**E.new_ctx(), 'deadline': 0})
        self.assertEqual((len(out.read(400_000)), out.stopped), (5000, True))


if __name__ == '__main__':
    unittest.main()

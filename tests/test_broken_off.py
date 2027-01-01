# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""7Z and CAB archives whose download broke off: they say themselves how long they are. (Zip archives: test_zip_lists.py.)"""
import struct
import unittest
import zlib

from tests import _env  # noqa: F401
import engine as E


def seven(length=5000, there=1000, right=True):
    start = struct.pack('<QQI', length - 32 - 40, 40, 1)
    return b"7z\xbc\xaf'\x1c\0\4" + struct.pack('<I', zlib.crc32(start) ^ (not right)) + start + b'\x5a' * (there - 32)


def cabinet(length=5000, there=1000):
    return b'MSCF\0\0\0\0' + struct.pack('<IIIIBBHHHHH', length, 0, 44, 0, 3, 1, 1, 1, 0, 0, 0) + b'\x5a' * (there - 36)


def rate(name, data):
    r = E.new_result('C:\\x\\' + name)
    r['name'] = name
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r


class BrokenOff(unittest.TestCase):
    def test_what_they_say(self):
        self.assertEqual(E.length_said(seven(), '7z'), 5000)
        self.assertEqual(E.length_said(seven(right=False), '7z'), 0)
        self.assertEqual(E.length_said(cabinet(), 'cab'), 5000)
        for kind in ('7z', 'cab', 'rar', 'zst'):
            self.assertEqual(E.length_said(b'', kind), 0)

    @unittest.skipUnless(E.IS_WINDOWS, 'needs the tar program of Windows')
    def test_rated(self):
        for name, half, whole in (('a.7z', seven(), seven(1000)), ('a.cab', cabinet(), cabinet(1000))):
            with self.subTest(name):
                r = rate(name, half)
                self.assertLess(r['score'], 20, r['reasons'])
                self.assertTrue(r['incomplete'])                  # (never "No threats found")
                self.assertGreaterEqual(rate(name, whole)['score'], 20)     # whole, but it cannot be opened
        self.assertGreaterEqual(rate('a.7z.001', seven())['score'], 20)     # the first of several parts is meant to be short


if __name__ == '__main__':
    unittest.main()

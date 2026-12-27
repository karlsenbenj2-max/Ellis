# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files in a zip that are packed with Zstandard or XZ. Windows 11 opens such a zip, so a program in it has to be looked at.
All samples are made here and only read."""
import glob
import io
import lzma
import os
import struct
import unittest
import zipfile
import zlib
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_fp_fixes import pe

INJECTS = [x.replace('~~', '') for x in ('WriteProcess~~Memory', 'CreateRemote~~Thread', 'VirtualAlloc~~Ex', 'OpenProcess')]
BAD = pe(INJECTS)


def zstd(b):
    """A Zstandard frame that holds the bytes as they are."""
    out = b'\x28\xb5\x2f\xfd' + b'\xa0' + struct.pack('<I', len(b))
    parts = [b[i:i + 100000] for i in range(0, len(b), 100000)] or [b'']
    for k, x in enumerate(parts):
        out += struct.pack('<I', len(x) << 3 | (k == len(parts) - 1))[:3] + x
    return out


PACK = {0: lambda b: b, 8: lambda b: zlib.compress(b, 9)[2:-4], 93: zstd, 95: lambda b: lzma.compress(b)}


def pack(*files, crc=0):
    """A zip of (name, bytes, method); a fourth value replaces the packed bytes."""
    out, table = b'', b''
    for name, b, how, *more in files:
        raw, n = more[0] if more else PACK[how](b), name.encode()
        head = struct.pack('<HHHHHIIIHH', 63, 0, how, 0, 0x5a21, zlib.crc32(b) ^ crc, len(raw), len(b), len(n), 0)
        table += b'PK\1\2' + struct.pack('<H', 63) + head + struct.pack('<HHHII', 0, 0, 0, 0, len(out)) + n
        out += b'PK\3\4' + head + n + raw
    return out + table + struct.pack('<4sHHHHIIH', b'PK\5\6', 0, 0, len(files), len(files), len(table), len(out), 0)


def rate(b, name='a.zip'):
    r, ctx = E.new_result(name, len(b)), E.new_ctx()
    ctx['aegis'] = False
    E.analyze_blob(r, name, b, ctx, 0)
    return E.finalize(r) or r


def member(r, name):
    return next((m['score'] for m in r['members'] if m['name'] == name), None)


def reads(how):
    return bool(E.TAR_EXE and os.path.isfile(E.TAR_EXE)) and member(rate(pack(('a.txt', b'abc', how))), 'a.txt') is not None


CAN = {93: reads(93), 95: reads(95)}
TEXT = b'just some text\n' * 30


@unittest.skipUnless(CAN[93], "this PC's tar cannot read Zstandard in a zip")
class Packed(unittest.TestCase):
    def left(self):
        return glob.glob(os.path.join(E.APP_DIR, 'unpack-*'))

    def test_the_same_result_as_any_other_zip(self):
        plain = rate(pack(('a.txt', TEXT, 8), ('tool.dll', BAD, 8)))
        self.assertGreaterEqual(member(plain, 'tool.dll'), 20)
        for how in [k for k, v in CAN.items() if v]:
            with self.subTest(how):
                r = rate(pack(('a.txt', TEXT, how), ('tool.dll', BAD, how)))
                self.assertEqual((r['score'], r['level'], r['incomplete']), (plain['score'], plain['level'], False), r['reasons'])
                self.assertEqual(member(r, 'tool.dll'), member(plain, 'tool.dll'))
        self.assertEqual(self.left(), [])

    def test_a_program_with_a_harmless_name(self):
        """Large files with such a name are only opened when they begin like a program."""
        big = BAD + bytes(3 << 20)
        for how in (8, 93):
            with self.subTest(how):
                self.assertGreaterEqual(member(rate(pack(('1.dat', bytes(3 << 20), how), ('photo.dat', big, how), ('2.dat', bytes(3 << 20), how))), 'photo.dat') or 0, 20)

    def test_many_and_mixed(self):
        files = [(f'{i}.txt', TEXT + b'%d' % i, (0, 8, 93)[i % 3]) for i in range(150)] + [('x/tool.dll', BAD, 93), ('empty.txt', b'', 0)]
        r = rate(pack(*files))
        self.assertFalse(r['incomplete'], r['reasons'])
        self.assertGreaterEqual(member(r, 'x/tool.dll'), 20)

    def test_a_damaged_file_does_not_hide_the_others(self):
        broken = zstd(TEXT)[:-9]
        files = [('0.dll', BAD, 93, broken), ('a.dll', BAD, 93, b'\0' * 50), ('tool.dll', BAD, 93), ('b.txt', TEXT, 93, broken), ('c.txt', TEXT, 93)]
        r = rate(pack(*files))
        self.assertGreaterEqual(member(r, 'tool.dll') or 0, 20, r['reasons'])
        self.assertIsNotNone(member(r, 'c.txt'))
        self.assertTrue(r['incomplete'])
        self.assertTrue(any('2 program/script file(s) packed in a way' in x[1] for x in r['reasons']), r['reasons'])
        self.assertEqual(self.left(), [])

    def test_a_false_checksum(self):
        r = rate(pack(('tool.dll', BAD, 93), crc=1))
        self.assertTrue(r['incomplete'])
        self.assertTrue(any('packed in a way' in x[1] for x in r['reasons']), r['reasons'])

    def test_a_zip_in_a_zip(self):
        r = rate(pack(('in.zip', pack(('tool.dll', BAD, 93), ('a.txt', TEXT, 93)), 93), ('b.txt', TEXT, 93)))
        self.assertGreaterEqual(member(r, 'in.zip'), 14)
        self.assertEqual(self.left(), [])

    def test_no_copy_stays_when_something_fails(self):
        with mock.patch.object(E, 'worst_of', side_effect=MemoryError), self.assertRaises(MemoryError):
            E.analyze_zip(E.new_result('a.zip'), io.BytesIO(pack(('a.txt', TEXT, 93))), 'a.zip', E.new_ctx(), 0)
        self.assertEqual(self.left(), [])

    def test_a_locked_file_is_not_tried(self):
        b = bytearray(pack(('tool.dll', BAD, 93)))
        for sign, at in ((b'PK\3\4', 6), (b'PK\1\2', 8)):
            b[b.index(sign) + at] |= 1
        self.assertTrue(any('password-protected' in x[1] for x in rate(bytes(b))['reasons']))


class Without(unittest.TestCase):
    def test_a_pc_that_cannot_unpack_it(self):
        with mock.patch.object(E, 'TAR_EXE', None):
            r = rate(pack(('tool.dll', BAD, 93), ('a.txt', TEXT, 8)))
        self.assertTrue(r['incomplete'])
        self.assertTrue(any('packed in a way Ellis cannot unpack' in x[1] for x in r['reasons']))
        self.assertIsNotNone(member(r, 'a.txt'))

    def test_the_samples_are_right(self):
        with zipfile.ZipFile(io.BytesIO(pack(('a.txt', TEXT, 8), ('b.txt', TEXT, 0)))) as z:
            self.assertIsNone(z.testzip())


if __name__ == '__main__':
    unittest.main()

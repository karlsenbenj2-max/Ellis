# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Programs whose headers mislead a reader that takes them at their word, and functions that a program loads late. The samples
are built in memory out of harmless bytes; nothing is run."""
import struct
import unittest

from tests import _env  # noqa: F401
import engine as E
import netcode
from tests._netprog import program
from tests.test_fp_fixes import TOOLKIT, pe

OPT, TABLE, BASE = 0x80 + 24, 0x80 + 24 + 224, 0x10000000


def seen(b):
    """The number of functions Ellis finds in this program, and what it says about it."""
    r = E.new_result('a.dll', len(b))
    E.analyze_pe(r, bytes(b), len(b))
    return r['details'].get('imports'), sorted(x[1] for x in r['reasons'])


def raised(b, by=0x1FF, table=TABLE, n=3):
    """The same program with every section's place in the file given a little too high."""
    b = bytearray(b)
    for i in range(n):
        at = table + 40 * i + 20
        struct.pack_into('<I', b, at, struct.unpack_from('<I', b, at)[0] + by)
    return b


def many_sections(b, more):
    """The same program with this many empty sections in front of its own."""
    room = 0x4000
    head, secs = bytearray(b[:TABLE]), raised(b, room)[TABLE:TABLE + 120]
    struct.pack_into('<H', head, 0x80 + 6, 3 + more)
    struct.pack_into('<I', head, OPT + 60, 0x400 + room)
    empty = struct.pack('<8sIIIIIIHHI', b'.x', 0, 0, 0, 0, 0, 0, 0, 0, 0x40000040)
    front = bytes(head) + empty * more + bytes(secs)
    return front + bytes(0x400 + room - len(front)) + b[0x400:]


def late(b, old=False):
    """The same program that loads its functions only when they are called. old: with addresses instead of distances."""
    b, add = bytearray(b), BASE if old else 0
    b[0x600:0x614] = bytes(20)
    struct.pack_into('<II', b, OPT + 96 + 8, 0, 0)
    struct.pack_into('<II', b, OPT + 96 + 8 * 13, 0x2040, 64)
    struct.pack_into('<IIIII', b, 0x640, 0 if old else 1, 0x2080 + add, 0, 0x2100 + add, 0x2100 + add)
    return b


class Sections(unittest.TestCase):
    def setUp(self):
        self.plain = pe(TOOLKIT)
        self.want = seen(self.plain)
        self.assertEqual(self.want[0], '1 libraries, %d functions' % len(TOOLKIT))

    def test_a_place_that_is_a_little_too_high(self):
        for by in (1, 0x10, 0x1FF):
            self.assertEqual(seen(raised(self.plain, by)), self.want, by)

    def test_more_sections_than_old_windows_took(self):
        for n in (1, 90, 96, 300):
            self.assertEqual(seen(many_sections(self.plain, n)), self.want, n)

    def test_programs_laid_out_as_in_memory_are_taken_at_their_word(self):
        self.assertEqual([E.file_place(0x3FF, x) for x in (0x1000, 0x2000, 0x200, 16)], [0x200, 0x200, 0x3FF, 0x3FF])

    def test_dotnet(self):
        b = program({'Main': []})
        opt = struct.unpack_from('<H', b, struct.unpack_from('<I', b, 60)[0] + 20)[0]
        e = struct.unpack_from('<I', b, 60)[0]
        n = struct.unpack_from('<H', b, e + 6)[0]
        self.assertIsNotNone(netcode.read(bytes(b)))
        if struct.unpack_from('<I', b, e + 56)[0] >= 0x1000 and not any(
                struct.unpack_from('<I', b, e + 24 + opt + 40 * i + 20)[0] % 512 for i in range(n)):
            self.assertIsNotNone(netcode.read(bytes(raised(b, 0x1FF, e + 24 + opt, n))))


class Late(unittest.TestCase):
    def test_functions_loaded_late_count(self):
        plain = pe(TOOLKIT)
        for old in (False, True):
            self.assertEqual(seen(late(plain, old)), seen(plain), old)

    def test_the_start_library_of_chromium(self):
        names = sorted(E._CHROME_ELF)
        self.assertTrue(E.known_library(names, ['KERNEL32.dll', 'winmm.dll', 'dbghelp.dll'], 1 << 20))
        for net in ('winhttp.dll', 'wininet.dll', 'ws2_32.dll', 'urlmon.dll'):
            self.assertFalse(E.known_library(names, ['kernel32.dll', net], 1 << 20), net)

    def test_damaged_lists_do_no_harm(self):
        b = late(pe(TOOLKIT))
        for at in range(0x640, 0x654, 4):
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF, len(b) - 2):
                c = bytearray(b)
                struct.pack_into('<I', c, at, value)
                self.assertIsNotNone(seen(c)[0])
        for place in (1, 0x25F0, 0x41F0, 0xFFFFFFF0):
            c = bytearray(b)
            struct.pack_into('<I', c, OPT + 96 + 8 * 13, place)
            self.assertIsNotNone(seen(c)[0])


if __name__ == '__main__':
    unittest.main()

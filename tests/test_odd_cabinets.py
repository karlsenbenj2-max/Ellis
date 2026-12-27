# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Cabinets (.cab) that Windows opens although tar.exe calls them damaged. They are built here, out of harmless files and one
script that only looks harmful, and are never opened by anything but Ellis."""
import io
import os
import random
import struct
import time
import unittest
from unittest import mock

from tests import _env
import cabgaps
import engine as E
from tests.test_attached_files import CLEAN, SCRIPT, rate

SCRIPT, CLEAN = (x if isinstance(x, bytes) else x.encode() for x in (SCRIPT, CLEAN))


def cabinet(rows, stream, number=0, blocks=0, folders=1, extra=b'', where=0):
    """A cabinet that stores `stream` as it is. rows: (name, start, size). blocks, folders: how many more than there are it
    claims. extra: bytes in front of every block's data."""
    listed = b''.join(struct.pack('<IIHHHH', size, start, 0, 0x5C21, 0, 0x20) + name.encode() + b'\0' for name, start, size in rows)
    pieces = [stream[i:i + 0x8000] for i in range(0, len(stream), 0x8000)]
    data = b''.join(struct.pack('<IHH', 0, len(p), len(p)) + extra + p for p in pieces)
    reserve = struct.pack('<HBB', 0, 0, len(extra)) if extra else b''
    at = 36 + len(reserve) + 8
    return b'MSCF' + struct.pack('<IIIIIBBHHHHH', 0, at + len(listed) + len(data), 0, at, 0, 3, 1, folders, len(rows), 4 if extra else 0, 7, number) + \
        reserve + struct.pack('<IHH', at + len(listed) + where, len(pieces) + blocks, 0) + listed + data


def three(body, gap=0):
    """Three files, one after the other with `gap` bytes between them; the one in the middle holds `body`."""
    rows, stream = [], b''
    for name, data in (('one.txt', b'first ' * 50), ('setup.ps1', body), ('three.txt', b'third ' * 9000)):
        rows.append((name, len(stream), len(data)))
        stream += data + b'.' * gap
    return rows, stream


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


class Odd(unittest.TestCase):
    def kinds(self, body):
        rows, stream = three(body)
        yield 'another number', cabinet(rows, stream, number=5)
        yield 'too many blocks', cabinet(rows, stream, blocks=40)
        yield 'too many packed parts', cabinet(rows, stream, folders=3)
        yield 'bytes in front of the blocks', cabinet(rows, stream, number=1, extra=b'\1\2\3')
        yield 'gaps', cabinet(*three(body, gap=7))
        yield 'the first file covers all', cabinet([('one.txt', 0, len(stream))] + rows[1:], stream)
        yield 'in the wrong order', cabinet(rows[::-1], stream, number=9)

    def test_a_harmful_file_is_found(self):
        self.assertIn(rate('a.cab', cabinet(*three(SCRIPT)))['level'], ('high', 'critical'))
        for what, b in self.kinds(SCRIPT):
            r = rate('a.cab', b)
            self.assertIn(r['level'], ('high', 'critical'), (what, why(r)))
            self.assertIn('setup.ps1', str([m['name'] for m in r['members']]) + why(r), what)

    def test_harmless_ones_stay_low(self):
        for what, b in self.kinds(CLEAN):
            r = rate('a.cab', b)
            self.assertEqual(r['level'], 'low', (what, why(r)))
            self.assertNotIn('could not open', why(r), what)

    def test_ordinary_ones_take_the_usual_way(self):
        with mock.patch.object(E, 'cab_parts', side_effect=AssertionError('not needed')):
            r = rate('a.cab', cabinet(*three(CLEAN)))
        self.assertEqual((r['level'], r['incomplete']), ('low', False), why(r))

    def test_the_file_itself_stays_as_it_is(self):
        for what, b in self.kinds(SCRIPT):
            path = os.path.join(_env.work_dir('odd-cab'), 'a.cab')
            with open(path, 'wb') as f:
                f.write(b)
            r = list(E.scan_files([path], {'defender': False, 'online': False}))[0]
            self.assertIn(r['level'], ('high', 'critical'), what)
            with open(path, 'rb') as f:
                self.assertEqual(f.read(), b, what)

    def test_files_inside_one_another_do_not_fill_the_memory(self):
        stream = b'0123456789abcdef' * 65536
        b = cabinet([('%d.txt' % i, i % 9, len(stream) - 9) for i in range(4000)], stream)
        start = time.perf_counter()
        r = rate('a.cab', b)
        self.assertTrue(r['incomplete'])
        self.assertLess(time.perf_counter() - start, 30)

    def test_a_cut_off_one_is_not_called_complete(self):
        b = cabinet(*three(SCRIPT), number=3)
        self.assertTrue(rate('a.cab', b[:-20000])['incomplete'])
        self.assertTrue(rate('a.cab', cabinet(*three(CLEAN), number=3, where=5))['incomplete'])


class Reader(unittest.TestCase):
    def test_damage_ends_in_an_answer(self):
        rows, stream = three(CLEAN)
        whole, pick = cabinet(rows, stream, extra=b'ab'), random.Random(3)
        for _ in range(4000):
            b = bytearray(whole)
            for _ in range(pick.choice((1, 2, 5))):
                b[pick.randrange(4, 160)] = pick.choice((0, 1, 4, 255, pick.randrange(256)))
            f = io.BytesIO(b)
            try:
                folders, files, _ = cabgaps.read(f, len(b))
                for folder in folders.values():
                    made, size = cabgaps.part(f, 0, folder, 50000)
                    self.assertLessEqual(size, 50000)
                    self.assertLess(len(made), len(b) + 200)
            except (cabgaps.Broken, struct.error):
                pass


if __name__ == '__main__':
    unittest.main()

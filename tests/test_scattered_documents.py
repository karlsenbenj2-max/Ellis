# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Old Office files and .msi keep their parts in small pieces anywhere in the file. The files are built in memory and never
opened."""
import random
import struct
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_deep_documents import CALL, OPENED, compound, document, module, rate, why
from tests.test_disguise import ovba_compress

NONE = 0xFFFFFFFA
MACRO = module('Private Sub Workbook_Open()', *['    Cells(%d, 1).Value = "row %d of the list"' % (i, i * 7919) for i in range(40)],
               '    ' + CALL, 'End Sub', name='ThisWorkbook')


def words(i, n):
    return b''.join(b'%d-%05d ' % (i, k) for k in range(n // 8 + 1))[:n]


def scatter(doc, seed=1):
    """The same file with all its sectors, and the small ones inside the area for small streams, in another order."""
    R, n = random.Random(seed), len(doc) // 512 - 1
    sectors = [bytearray(doc[512 + i * 512:1024 + i * 512]) for i in range(n)]
    n_fat, dir_at = struct.unpack_from('<II', doc, 44)
    mini_at = struct.unpack_from('<I', doc, 60)[0]
    fats = list(struct.unpack_from('<109I', doc, 76))[:n_fat]
    fat = [x for f in fats for x in struct.unpack('<128I', sectors[f])]

    def chain(i):
        out = []
        while i < NONE:
            out.append(i)
            i = fat[i]
        return out

    def order(count):
        new = list(range(count))
        R.shuffle(new)
        return new, lambda x: new[x] if x < count else x
    dirs, tables = chain(dir_at), chain(mini_at)
    root = struct.unpack_from('<I', sectors[dirs[0]], 116)[0]
    area = chain(root)
    table = [x for t in tables for x in struct.unpack('<128I', sectors[t])]
    small = b''.join(sectors[i] for i in area)
    new, moved = order(len(area) * 8)
    out, links = [b''] * len(new), [0xFFFFFFFF] * len(table)
    for i in range(len(new)):
        out[new[i]], links[new[i]] = small[i * 64:i * 64 + 64], moved(table[i])
    small, links = b''.join(out), struct.pack(f'<{len(links)}I', *links)
    for k, i in enumerate(area):
        sectors[i][:] = small[k * 512:k * 512 + 512]
    for k, i in enumerate(tables):
        sectors[i][:] = links[k * 512:k * 512 + 512]
    new, place = order(n)
    for i in dirs:
        for o in range(0, 512, 128):
            kind, start, size = sectors[i][o + 66], *struct.unpack_from('<II', sectors[i], o + 116)
            if kind == 2 or kind == 5:
                struct.pack_into('<I', sectors[i], o + 116, (moved if kind == 2 and size < 4096 else place)(start))
    fat2 = fat[:]
    for i in range(n):
        fat2[new[i]] = place(fat[i])
    for k, i in enumerate(fats):
        sectors[i][:] = struct.pack('<128I', *fat2[k * 128:k * 128 + 128])
    body = [b''] * n
    for i in range(n):
        body[new[i]] = bytes(sectors[i])
    head = bytearray(doc[:512])
    struct.pack_into('<I', head, 48, place(dir_at))
    struct.pack_into('<I', head, 60, place(mini_at))
    for k, i in enumerate(fats):
        struct.pack_into('<I', head, 76 + 4 * k, place(i))
    return bytes(head) + b''.join(body)


def listed(name, offset):
    """The project's list of modules, with one module in it."""
    rec = lambda kind, data: struct.pack('<HI', kind, len(data)) + data
    return ovba_compress(rec(1, struct.pack('<I', 1)) + struct.pack('<HIIH', 9, 4, 1, 2) + rec(0x19, name.encode()) + rec(0x1A, name.encode())
                         + rec(0x32, name.encode('utf-16-le')) + rec(0x31, struct.pack('<I', offset)))


class Scattered(unittest.TestCase):
    STREAMS = [('one', words(1, 40)), ('two', words(2, 700)), ('three', words(3, 5000)), ('four', words(4, 1500)), ('five', words(5, 30000))]

    def test_the_streams_are_put_together(self):
        want = [d for _, d in self.STREAMS]
        plain = compound(self.STREAMS)
        self.assertEqual(E.ole_big_streams(plain, 99, small=True), want)
        self.assertEqual(E.ole_big_streams(plain, 99, small=True, split=True), [])
        for seed in range(20):
            doc = scatter(plain, seed)
            self.assertNotEqual(doc, plain)
            self.assertEqual(E.ole_big_streams(doc, 99, small=True), want)
            self.assertIn(want[-1], E.ole_big_streams(doc, 99, small=True, split=True))

    def test_a_macro_is_read_wherever_its_pieces_are(self):
        plain = document(MACRO)
        whole = rate('a.xls', plain)
        self.assertIn(OPENED, why(whole))
        self.assertIn(whole['level'], ('medium', 'high', 'critical'))
        for seed in range(12):
            doc = scatter(plain, seed)
            self.assertNotIn(MACRO.lower(), E.vba_source(doc))                   # (in the file as it lies)
            r = rate('a.xls', doc)
            self.assertEqual((r['score'], r['level']), (whole['score'], whole['level']), why(r))

    def test_an_everyday_macro(self):
        tidy = module('Private Sub Workbook_Open()', '    Sheets("Start").Select', 'End Sub', name='ThisWorkbook')
        plain = document(tidy)
        for doc in (plain, scatter(plain, 1), scatter(plain, 2)):
            self.assertEqual(rate('a.xls', doc)['score'], 18)

    def test_the_limit_in_the_header_counts_for_nothing(self):
        doc = bytearray(compound(self.STREAMS))
        for limit in (0, 1, 4097, 0x7FFFFFFF, 0xFFFFFFFF):
            struct.pack_into('<I', doc, 56, limit)
            self.assertEqual(E.ole_big_streams(bytes(doc), 99, small=True), [d for _, d in self.STREAMS])


class AsWindows(unittest.TestCase):
    def linked(self, change):
        """A file with one stream of 20 sectors, and one link of its chain changed."""
        doc = bytearray(compound([('one', words(1, 10240)), ('two', words(2, 5000))]))
        fat = 512 + 512 * struct.unpack_from('<I', doc, 76)[0]
        struct.pack_into('<I', doc, fat + 4 * 5, change)
        return E.ole_big_streams(bytes(doc), 99)

    def test_a_chain_that_ends_too_early(self):
        """Windows reads on in the next sector of the file until it has the size."""
        self.assertEqual(self.linked(0xFFFFFFFE)[0], words(1, 10240))

    def test_a_chain_that_goes_in_a_circle(self):
        got, part = self.linked(2)[0], words(1, 10240)
        self.assertEqual(got, part[:3072])                                        # (Windows goes round and round)

    def test_a_free_sector_ends_it(self):
        self.assertEqual(self.linked(0xFFFFFFFF)[0], words(1, 3072))

    def test_a_false_size_does_not_hide_the_others(self):
        doc = bytearray(compound([('one', words(1, 5000)), ('two', words(2, 5000))]))
        at = 512 + 512 * struct.unpack_from('<I', doc, 48)[0] + 128 + 120
        for size in (0xFE001388, 0x7FFFFFFF):
            struct.pack_into('<I', doc, at, size)
            got = E.ole_big_streams(bytes(doc), 99)
            self.assertTrue(got[0].startswith(words(1, 5000)))
            self.assertEqual(got[1], words(2, 5000))
            self.assertLessEqual(len(got[0]), len(doc) + 512)

    def test_entries_that_use_up_the_reading_do_not_hide_a_macro_silently(self):
        for n in (1, 40):
            doc = bytearray(compound([('Workbook', words(1, 60000)), *(('d%02d' % i, b'') for i in range(n)), ('_VBA_PROJECT', b'\xcc\x61' + bytes(300)),
                                      ('VBA', b''), ('ThisWorkbook', bytes(700) + ovba_compress(MACRO.encode()))]))
            at = 512 + 512 * struct.unpack_from('<I', doc, 48)[0]
            for i in range(n):
                struct.pack_into('<II', doc, at + 128 * (2 + i) + 116, 0, 60000)
            r = rate('a.xls', scatter(bytes(doc)))
            self.assertTrue(OPENED in why(r) or r['incomplete'], (n, why(r)))
            self.assertEqual(OPENED in why(r), n == 1)

    def test_many_entries_on_one_circle_stay_quick(self):
        doc = bytearray(compound([('s%d' % i, words(i, 4200)) for i in range(1000)]))
        first = 512 + 512 * struct.unpack_from('<I', doc, 48)[0]
        for i in range(1, 1001):
            struct.pack_into('<II', doc, first + 128 * i + 116, 0, 0x1FFFFFFF)
        fat = 512 + 512 * struct.unpack_from('<I', doc, 76)[0]
        struct.pack_into('<I', doc, fat, 0)
        start = time.perf_counter()
        got = E.ole_big_streams(bytes(doc), 4000, small=True, split=True)
        self.assertLess(sum(map(len, got)), 3 * len(doc))
        self.assertLess(time.perf_counter() - start, 5)


class ListedModules(unittest.TestCase):
    SOURCE = MACRO[MACRO.index('Private'):]                                      # without the lines it usually begins with

    def file(self, offset, source=None, name='Tidy'):
        return compound([('Workbook', bytes(6000)), ('_VBA_PROJECT', b'\xcc\x61\x88' + bytes(700)), ('VBA', b''), ('dir', listed(name, offset)),
                         ('Tidy', bytes(700) + ovba_compress((source or self.SOURCE).encode('latin1')))])

    def test_source_that_begins_otherwise(self):
        for doc in (self.file(700), scatter(self.file(700), 3)):
            self.assertIn(self.SOURCE.lower(), E.vba_source(doc))
            self.assertIn(OPENED, why(rate('a.xls', doc)))

    def test_the_same_source_counts_once(self):
        self.assertEqual(E.vba_source(self.file(700, MACRO)).count('sub workbook_open'), 1)

    def test_a_list_that_is_wrong(self):
        for doc in (self.file(0), self.file(5_000_000), self.file(700, name='Gone'), self.file(700)[:9000]):
            self.assertIsInstance(E.vba_source(doc), str)
        for i in range(0, 400, 7):
            d = bytearray(self.file(700))
            at = d.find(listed('Tidy', 700))
            d[at + i % 90] ^= 1 << i % 8
            self.assertIsInstance(E.vba_source(bytes(d)), str)


if __name__ == '__main__':
    unittest.main()

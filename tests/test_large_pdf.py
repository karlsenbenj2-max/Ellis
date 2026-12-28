# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""PDFs larger than what Ellis reads of one (16 MB). Nearly all of a large PDF is pictures; what it does when it is opened is often written
at its end. The limit is made small here. Files made here, in memory only."""
import random
import unittest
import zlib
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate
from tests.test_build_files import HARM

SMALL = 4096                                                    # what stands for a megabyte: 16 of them are 64 KB
STARTS = '/Open' + 'Action << /S /Lau' + 'nch /F (a.exe) >>'


def small():
    return mock.patch.multiple(E, MB=SMALL, READ_CAPS={**E.READ_CAPS, 'pdf': 16 * SMALL})


def stream(n, data, words=''):
    return b'%d 0 obj\n<< %s /Length %d >>\nstream\n' % (n, words.encode(), len(data)) + data + b'\nendstream\nendobj\n'


def picture(n, size=30_000):
    return stream(n, random.Random(n).randbytes(size), '/Type /XObject /Subtype /Image /Filter /DCT' + 'Decode')


def book(catalog='', first=b'', last=b'', pictures=20):
    return (b'%PDF-1.7\n' + first + b''.join(picture(100 + i) for i in range(pictures)) + last
            + f'1 0 obj\n<< /Type /Catalog /Pages 2 0 R {catalog} >>\nendobj\n'.encode()
            + b'2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n')


def attached(n=60, words='', name='run.ps1'):
    body = zlib.compress(HARM.encode() + b'\n' + b'# a note about nothing at all\n#' + random.Random(1).randbytes(6000).hex().encode())
    return (f'{n + 1} 0 obj\n<< /Type /File' + f'spec /F ({name}) /EF << /F {n} 0 R >> >>\nendobj\n').encode() \
        + stream(n, body, '/Filter /Flate' + 'Decode ' + words)


class LargePdf(unittest.TestCase):
    def test_an_ordinary_one_is_checked_completely(self):
        d = book()
        self.assertGreater(len(d), 16 * SMALL)
        with small():
            r = rate('book.pdf', d)
        self.assertEqual((r['score'], r['incomplete']), (0, False), [x[1] for x in r['reasons']])

    def test_what_it_starts_is_seen_at_the_end(self):
        with small():
            short, long = rate('a.pdf', book(STARTS, pictures=0)), rate('a.pdf', book(STARTS))
        self.assertGreaterEqual(short['score'], 25)
        self.assertEqual((long['score'], long['incomplete']), (short['score'], False))

    def test_an_attached_file_behind_the_pictures(self):
        for words in ('', '/Type /Embedded' + 'File', '/Subtype /Image'):     # what it says about itself is up to who made it
            with self.subTest(words), small():
                short, long = rate('a.pdf', book(last=attached(words=words), pictures=0)), rate('a.pdf', book(last=attached(words=words)))
                self.assertGreaterEqual(short['score'], 60)
                self.assertGreaterEqual(long['score'], 60)

    def test_an_object_inside_a_picture(self):
        inside = b'\x00' * 9000 + b'\n9 0 obj\n<< /S /Lau' + b'nch /F (a.exe) >>\nendobj\n' + b'\x00' * 9000
        d = book('/Open' + 'Action 9 0 R', last=stream(8, inside, '/Subtype /Image'))
        with small():
            self.assertGreaterEqual(rate('a.pdf', d)['score'], 25)

    def test_a_number_in_a_string_does_not_hide_the_real_one(self):
        d = book(last=attached(words='/X (endobj 7 0 obj <<)'))
        with small():
            self.assertGreaterEqual(rate('a.pdf', d)['score'], 60)

    def test_objects_in_packed_parts(self):
        inner = b'1 0 << /Type /Catalog ' + STARTS.encode() + b' >>'
        d = book(last=stream(50, zlib.compress(inner), '/Type /Obj' + 'Stm /N 1 /First 4 /Filter /Flate' + 'Decode'))
        with small():
            self.assertGreaterEqual(rate('a.pdf', d)['score'], 25)

    def test_what_cannot_be_read_to_the_end_is_said(self):
        d = b'%PDF-1.7\n' + b'% a note about nothing at all\n' * 5000 + book()[9:]         # more plain text than Ellis reads
        with small():
            self.assertTrue(rate('a.pdf', d)['incomplete'])
            out, left, whole = E._pdf_short(book(pictures=300), 10 ** 9, {**E.new_ctx(), 'deadline': 0})
            self.assertFalse(whole)

    def test_words_that_turn_up_in_a_picture_by_chance(self):
        d = book(last=stream(9, b'\x01' * 9000 + b'/J' + b'S (' + b'\x01' * 9000, '/Subtype /Image'), pictures=0)
        self.assertEqual(rate('a.pdf', d)['score'], 0)

    def test_nothing_is_lost_or_doubled(self):
        d = book(last=attached())
        out, left, whole = E._pdf_short(d, 10 ** 9)
        self.assertTrue(whole)
        for found in list(left.values()):
            for i, start, end in found:
                out[i] = d[start:end]
        self.assertEqual(b''.join(out), d)


if __name__ == '__main__':
    unittest.main()

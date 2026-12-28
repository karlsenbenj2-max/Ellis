# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""An attachment behind much harmless text in calendar files, Outlook mails and notebooks. The limits are made small here. Files made here,
in memory only."""
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import ics, msg, one, rate
from tests.test_build_files import HARM

BAD = HARM.encode()
WORDS = b'DESCRIPTION:' + b'words and more words that say nothing at all\r\n ' * 400 + b'\r\n'


class LongMails(unittest.TestCase):
    def test_how_far_they_are_read(self):
        self.assertEqual((E.ICS_READ, E.OLE_READ, E.ONE_READ, E.RTF_READ), (128 * E.MB,) * 4)
        self.assertEqual((E.READ_CAPS['ole'], E.READ_CAPS['onenote'], E.READ_CAPS['rtf']), (E.OLE_READ, E.ONE_READ, E.RTF_READ))

    def test_a_calendar_file(self):
        d = ics(BAD).replace(b'SUMMARY:a\r\n', b'SUMMARY:a\r\n' + WORDS, 1)
        r = rate('a.ics', d)
        self.assertGreaterEqual(r['score'], 60)
        self.assertFalse(r['incomplete'])
        with mock.patch.object(E, 'ICS_READ', 5000):                    # past the limit it is said that not all of it was read
            self.assertTrue(rate('a.ics', d)['incomplete'])

    def test_the_limits_are_the_ones_that_count(self):
        for name, d, limit in (('a.msg', msg(BAD), 'OLE_READ'), ('a.one', one(BAD), 'ONE_READ')):
            with self.subTest(name):
                self.assertGreaterEqual(rate(name, d)['score'], 60)
                with mock.patch.object(E, limit, 600), mock.patch.dict(E.READ_CAPS, ole=600, onenote=600):
                    r = rate(name, d)
                self.assertLess(r['score'], 60)
                self.assertTrue(r['incomplete'])

    def test_a_setup_package_is_read_less_far(self):
        with mock.patch.object(E, 'MB', 1000), mock.patch.dict(E.READ_CAPS, ole=10 ** 9):
            self.assertTrue(rate('a.msi', msg(b'x' * 60_000))['incomplete'])


if __name__ == '__main__':
    unittest.main()

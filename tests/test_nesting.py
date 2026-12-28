# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Archives in archives in archives, and an archive of which only the first part was read."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import CLEAN, SCRIPT, zipped


def wrapped(data, times, name='a.zip', width=1):
    for i in range(times):
        data = zipped({(name if k == 0 else f'{k}-{name}'): data for k in range(width)})
    return data


def rate(data, size=None, ctx=None, depth=0):
    r = E.new_result('sample.zip', size or len(data))
    E.analyze_blob(r, 'sample.zip', data, ctx or E.new_ctx(), depth, size=size)
    E.finalize(r)
    return r


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


class Nested(unittest.TestCase):
    """CapCut's repair program was Critical (80) as a "ZIP BOMB": it brings a setup that brings Microsoft's vc_redist, and in
    that lie three more levels. Ellis stopped at four."""

    def test_six_levels_are_opened(self):
        r = rate(wrapped(zipped({'notes.txt': CLEAN}), 6))
        self.assertFalse(r['bomb'], why(r))
        self.assertLess(r['score'], 20, why(r))
        r = rate(wrapped(zipped({'run.vbs': SCRIPT}), 6))
        self.assertFalse(r['bomb'], why(r))
        self.assertIn('run.vbs', why(r))
        self.assertIn(r['level'], ('medium', 'high', 'critical'))

    def test_endless_ones_are_still_called_a_bomb(self):
        r = rate(wrapped(zipped({'notes.txt': CLEAN}), E.MAX_NEST + 2))
        self.assertTrue(r['bomb'])
        self.assertIn(r['level'], ('high', 'critical'))

    def test_a_wide_one_ends_at_the_time_limit(self):
        t = time.time()
        rate(wrapped(zipped({'notes.txt': CLEAN}), 6, width=12), ctx=E.new_ctx(seconds=2))       # 12 to the 6th: 3 million files
        self.assertLess(time.time() - t, 12)


class CutOff(unittest.TestCase):
    """Of a file in an archive Ellis reads the first 64 MB. The list of a zip stands at its end, so a zip with models for a
    3D printer (101 MB) was said to "hide 6 program/script files from its own list"."""

    def test_the_missing_list_is_not_held_against_it(self):
        z = zipped({'a.js': b'let a = 1;\r\n' * 40, 'b.bat': b'echo hello\r\n', 'c.txt': CLEAN})
        at = z.index(b'PK\1\2')
        r = rate(z[:at], size=100 << 20)
        self.assertNotIn('hides', why(r))
        self.assertNotIn('damaged', why(r))
        self.assertLess(r['score'], 20, why(r))
        self.assertTrue(r['incomplete'])
        self.assertIn('only the first', why(r))

    def test_what_was_read_is_checked(self):
        z = zipped({'run.vbs': SCRIPT, 'c.txt': CLEAN})
        r = rate(z[:z.index(b'PK\1\2')], size=100 << 20)
        self.assertIn('run.vbs', why(r))
        self.assertIn(r['level'], ('medium', 'high', 'critical'))

    def test_a_whole_file_without_a_list_is_still_odd(self):
        z = zipped({'b.bat': b'echo hello\r\n', 'c.txt': CLEAN})
        self.assertIn('hides', why(rate(z[:z.index(b'PK\1\2')])))


if __name__ == '__main__':
    unittest.main()

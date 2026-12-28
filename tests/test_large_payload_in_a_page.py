# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A web page that has the browser save a large file it carries (disk images of 5 to 10 MB are usual there), and a large notebook. The
file was only taken out of the page up to 1.5 MB. Files made here, in memory only."""
import base64
import json
import random
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate, zipped
from tests.test_build_files import HARM

SAVES = 'var a=document.create' + 'Element("a");a.href=URL.createObject' + 'URL(new Blob([Uint8Array.from(at' + 'ob(d),c=>c.charCodeAt(0))]));' \
        'a.down' + 'load="invoice.zip";a.click()'


def page(files):
    return ('<html><script>var d="' + base64.b64encode(zipped(files)).decode() + '";' + SAVES + '</script></html>').encode()


class LargePayload(unittest.TestCase):
    def test_a_file_of_three_megabytes(self):
        filler = random.Random(6).randbytes(3 * E.MB)
        r = rate('a.html', page({'run.ps1': HARM.encode(), 'x.bin': filler}))
        self.assertGreaterEqual(r['score'], 80)
        self.assertFalse(r['incomplete'], r['details'])
        self.assertIn('run.ps1', ' '.join(t for _, t, _ in r['reasons']))

    def test_what_stands_after_it_in_the_code_is_seen(self):
        import webcode
        long = 'A' * 1_200_000
        self.assertLess(len(webcode._LONG.sub(lambda m: m[0][:20], f'var d="{long}";{SAVES}')), 400)
        self.assertEqual(webcode._LONG.sub('', 'A' * 900_000), 'A' * 900_000)       # what can still be decoded as code stays

    def test_a_run_just_too_short_does_not_take_minutes(self):
        import time
        import webcode
        text = 'A' * 900_000 + ' ' + 'b c ' * 300_000
        t = time.process_time()
        self.assertEqual(webcode._LONG.sub('', text), text)
        self.assertLess(time.process_time() - t, 5)

    def test_blocks_of_a_program_are_found_from_their_first_letter_only(self):
        import re
        import time
        text = ('a' * 4095 + ' ') * 500
        t = time.process_time()
        self.assertEqual(E._BLOCK.sub('', text), text)
        self.assertLess(time.process_time() - t, 1)
        mixed = 'x' * 4095 + ' ' + 'y' * 4096 + '.' + 'z' * 9000 + '=' + 'a' * 4096     # the same blocks as when every letter is tried
        self.assertEqual([m.span() for m in E._BLOCK.finditer(mixed)], [m.span() for m in re.finditer('[a-z0-9+/]{4096,}', mixed)])


class LargeNotebook(unittest.TestCase):
    def book(self, words):
        cells = [{'cell_type': 'markdown', 'source': words}, {'cell_type': 'code', 'source': ['import os\n', 'os.sys' + 'tem(' + repr(HARM) + ')']}]
        return json.dumps({'cells': cells, 'nbformat': 4}).encode()

    def test_a_large_one_is_read(self):
        with mock.patch.object(E, 'MB', 4096):                          # (32 of them was the limit: 128 KB here)
            self.assertGreaterEqual(rate('a.ipynb', self.book('a few words ' * 20_000))['score'], 60)

    def test_one_past_the_limit_is_said(self):
        with mock.patch.object(E, 'BOOK_READ', 1000):
            r = rate('a.ipynb', self.book('a few words ' * 200))
        self.assertTrue(r['incomplete'])
        self.assertIn('this notebook is too large to be checked', [t for _, t, _ in r['reasons']])


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""A reader that stops at a fixed size says so, with no points. Filler and made-up addresses only; nothing is run."""
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

import engine as E
import extwatch as X
import syscheck as S

P = lambda s: s.replace('~~', '')
MB = 1 << 20


def rate(name, data):
    r = E.new_result('')
    r['name'] = name
    E.analyze_blob(r, name, data, E.new_ctx(), 0, path=None)
    return E.finalize(r)


def pad(n, head=b'', fill=b'; filler line for size\r\n'):
    return head + fill * (n // len(fill) + 1)


REG = b'Windows Registry Editor Version 5.00\r\n\r\n'


class Files(unittest.TestCase):
    CASES = (('a.rdp', 5, b''), ('a.wcx', 5, b''), ('a.m3u', 5, b''), ('a.reg', 5, REG), ('desktop.ini', 5, b''),
             ('a.wsb', 5, b''), ('x/.vscode/tasks.json', 3, b''))

    def test_large_ones_say_so_with_no_points(self):
        for name, n, head in self.CASES:
            with self.subTest(name):
                r = rate(name, pad(n * MB, head))
                self.assertTrue(r['incomplete'])
                self.assertEqual(r['verdict'], 'Could not fully scan')
                self.assertEqual((r['score'], [p for p, _, _ in r['reasons']]), (0, [0]))
                E.finalize(r)                   # a second time changes nothing
                self.assertEqual((r['score'], len(r['reasons']), r['only_cut']), (0, 1, True))

    def test_ordinary_ones_do_not(self):
        for name, _, head in self.CASES + (('a.ics', 0, b''),):
            with self.subTest(name):
                self.assertFalse(rate(name, pad(2000, head))['incomplete'])
        self.assertFalse(rate('a.ics', pad(5 * MB))['incomplete'])

    def test_in_an_archive_no_points_either(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('a.rdp', pad(5 * MB))
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, 'w') as z:
            z.writestr('inner.zip', inner.getvalue())
        for data in (inner.getvalue(), outer.getvalue()):
            r = rate('a.zip', data)
            self.assertTrue(r['incomplete'])
            self.assertEqual(r['score'], 0)

    def test_another_gap_beside_it_keeps_its_points(self):
        # a member with points for its gap is not made free by a noted one next to it, nor by one in itself
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('a.rdp', pad(5 * MB))
            z.writestr('b.zip', b'PK\x03\x04 not a readable archive')
        self.assertGreaterEqual(rate('a.zip', b.getvalue())['score'], 8)
        r = E.new_result('')
        E.cut_short(r, 'cut')
        E.incomplete(r, 'a real gap')
        E.finalize(r)
        self.assertEqual((r['score'], r['only_cut']), (8, False))


class Extensions(unittest.TestCase):
    def look(self, files, man):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, 'manifest.json'), 'w', encoding='utf-8') as f:
            json.dump(man, f)
        for name, data in files.items():
            with open(os.path.join(d, name), 'wb') as f:
                f.write(data)
        return X.code(d, man)

    def test_a_script_too_large_to_read_is_said(self):
        man = {'manifest_version': 3, 'background': {'service_worker': 'bg.js'}}
        self.assertEqual(self.look({'bg.js': pad(5 * MB, fill=b'// filler\n')}, man), [(0, X.CUT)])

    def test_more_scripts_than_are_read_is_said(self):
        files = {f's{i}.js': b'// filler\n' for i in range(70)}
        man = {'manifest_version': 3, 'content_scripts': [{'js': sorted(files)}]}
        self.assertEqual(self.look(files, man), [(0, X.CUT)])

    def test_a_small_or_missing_one_is_not(self):
        man = {'manifest_version': 3, 'background': {'service_worker': 'bg.js'}}
        self.assertEqual(self.look({'bg.js': b'// filler\n'}, man), [])
        self.assertEqual(self.look({}, man), [])

    def test_one_that_takes_too_long_is_read_again_once_a_day_only(self):
        # the watch asks each time a browser saves its settings: reading it again each time would keep the PC busy
        days, reads = [100.5], []

        def code(where, man, until):
            reads.append(where)
            return [(0, X.SLOW)]
        with mock.patch.object(X, 'mark', lambda where: 'same files'), mock.patch.object(S, 'extension_code', code), \
                mock.patch.object(S.time, 'time', lambda: days[0] * 86400):
            known = {}
            for day, times in ((100.5, 1), (100.6, 1), (101.2, 2), (101.9, 2)):
                days[0] = day
                found, look = S._looked_at('k', 'nowhere', {}, known, S.time.monotonic() + 60, [])
                known['k'] = {'mark': look, 'rules': X.rules(), 'code': found}
                self.assertEqual((found, len(reads)), ([(0, X.SLOW)], times), day)

    def test_the_page_says_partly_read(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'native', 'EllisNative', 'Views', 'ToolsView.cs'), encoding='utf-8') as f:
            page = f.read()
        self.assertIn('"Partly read"', page)
        for said in (X.CUT, X.SLOW):
            self.assertTrue(said.startswith('Ellis did not read all') and 'StartsWith("Ellis did not read all")' in page)


if __name__ == '__main__':
    unittest.main()

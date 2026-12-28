# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis remembers which files were clean, so that a file that has not changed is not read again (engine: "reusing clean results
of unchanged files"). There is room for so many. With more files than that, dropping the oldest always dropped just the ones the
next scan was about to ask for: a folder of 50,000 files was read whole every day."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import engine as E

ST = {'online': False, 'defender': False}


class ScanMemory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ellis-mem-')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for p in (mock.patch.object(E, 'CACHE_FILE', os.path.join(self.dir, 'scan-cache.json')),
                  mock.patch.dict(E._fc, {'data': {}, 'dirty': 0, 'gen': None})):
            p.start()
            self.addCleanup(p.stop)
        probe = self.file('probe.txt', 'x')
        if not E.file_usn(probe):
            self.skipTest('this drive has no change numbers, so nothing is reused on it')

    def file(self, name, text):
        p = os.path.join(self.dir, name)
        with open(p, 'w') as f:
            f.write(text)
        return p

    def scan(self, files):
        """How many of the files were read, and the results; saved every 20 files, as a large scan is every 2,000."""
        with mock.patch.object(E, 'analyze_file', side_effect=E.analyze_file) as read:
            out = [r for i in range(0, len(files), 20) for r in E.scan_files(files[i:i + 20], ST, total=len(files))]
        return read.call_count, out

    def test_more_files_than_there_is_room_for(self):
        files = [self.file(f'note{i}.py', f'x = {i}\n') for i in range(100)]
        with mock.patch.object(E, 'CACHE_MAX', 60):
            self.assertEqual(self.scan(files)[0], 100)
            for _ in range(3):
                n = self.scan(files)[0]
                self.assertLessEqual(n, 60, 'most of what there is room for is reused, each time')
                self.assertLessEqual(len(E._fcache()), 60)

    def test_what_no_longer_counts_goes_first(self):
        old = [self.file(f'old{i}.txt', str(i)) for i in range(30)]
        new = [self.file(f'new{i}.txt', str(i)) for i in range(30)]
        with mock.patch.object(E, 'CACHE_MAX', 40):
            self.scan(old)
            with mock.patch.object(E, 'RULES_REV', 'later'):
                self.scan(new)
                self.assertEqual(len(E._fcache()), 40)
                self.assertTrue(all(p.lower() in E._fcache() for p in new))
                self.assertEqual(self.scan(new)[0], 0)

    def test_without_a_scan_the_oldest_go(self):
        with mock.patch.object(E, 'CACHE_MAX', 3):
            for i in range(5):
                p = self.file(f'a{i}.txt', 'x')
                E.cache_put(p, os.stat(p), 'test', i)
            E.cache_save()
        self.assertEqual([os.path.basename(p) for p in E._fcache()], ['a2.txt', 'a3.txt', 'a4.txt'])

    def test_a_reused_result_says_the_same(self):
        files = [self.file('plain.py', 'print("hello")\n'), self.file('page.html', '<p>hello</p>'), self.file('empty.txt', '')]
        first = self.scan(files)[1]
        for again in range(2):
            n, second = self.scan(files)
            self.assertEqual(n, 0)
            for a, b in zip(first, second):
                b['details'].pop('Last full check')
                for k in ('path', 'name', 'size', 'kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'signer', 'reasons'):
                    self.assertEqual(a[k], b[k], (a['name'], k))
            E._fc['data'] = None                            # as after a restart: read from the file
        self.assertEqual(first[0]['verdict'], 'No threats found')
        self.assertEqual(len(first[0]['sha256']), 64)

    def test_an_entry_says_nothing_twice(self):
        p = self.file('plain.py', 'print("hello")\n')
        r = self.scan([p])[1][0]
        e = E._fcache()[p.lower()]
        self.assertEqual(e.count(r['sha256']), 1)
        self.assertLess(len(e), 330)

    def test_what_1_8_11_wrote_is_still_read(self):
        p = self.file('plain.py', 'print("hello")\n')
        r = self.scan([p])[1][0]
        e = json.loads(E._fcache()[p.lower()])
        e['v'] = {'kind': 'script', 'score': 0, 'level': 'low', 'verdict': 'No threats found', 'sha256': r['sha256'], 'sha1': r['sha1'],
                  'md5': r['md5'], 'reasons': [], 'details': {}, 'g': e['v']['g'], 't': e['v']['t']}
        text = json.dumps({'v': 1, 'f': {p.lower(): e}})
        E.seal.about_to_write(E.CACHE_FILE, text)
        with open(E.CACHE_FILE, 'w', encoding='utf-8') as f:
            f.write(text)
        E._fc['data'] = None
        n, again = self.scan([p])
        self.assertEqual((n, again[0]['verdict'], again[0]['sha256']), (0, 'No threats found', r['sha256']))


if __name__ == '__main__':
    unittest.main()

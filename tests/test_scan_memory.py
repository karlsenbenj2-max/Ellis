# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis remembers which files were clean, so that a file that has not changed is not read again (engine: "reusing clean results
of unchanged files"). There is room for so many. With more files than that, dropping the oldest always dropped just the ones the
next scan was about to ask for: a folder of 50,000 files was read whole every day."""
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import zipfile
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
                # (on a busy PC Windows itself sometimes gives a file that is this new another change number: it is read again)
                self.assertLess(self.scan(new)[0], 15)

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

    def unreadable(self):
        """A zip whose file is packed in a way that does not exist."""
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('notes.txt', 'hello, hello, hello')
        d = bytearray(b.getvalue())
        d[8:10] = b'\x61\0'
        at = d.index(b'PK\1\2') + 10
        d[at:at + 2] = b'\x61\0'
        p = os.path.join(self.dir, 'odd.zip')
        with open(p, 'wb') as f:
            f.write(d)
        return p

    def test_what_can_never_be_checked_completely(self):
        """It took minutes in every daily check. The second time it comes to the same, that is reused, and still says so."""
        p = [self.unreadable()]
        n, first = self.scan(p)
        self.assertEqual((n, first[0]['incomplete'], first[0]['level']), (1, True, 'low'))
        self.assertEqual(self.scan(p)[0], 1)                    # once is not enough: the PC may have been busy
        E._fc['data'] and E.cache_save()
        E._fc['data'] = None                                    # (after a restart)
        n, (again,) = self.scan(p)
        self.assertEqual(n, 0)
        self.assertTrue(again['incomplete'])
        self.assertIn('Last check', again['details'])
        self.assertNotIn('Last full check', again['details'])
        for k in ('verdict', 'score', 'level', 'sha256', 'reasons'):
            self.assertEqual(again[k], first[0][k], k)
        self.assertNotEqual(again['verdict'], 'No threats found')
        with mock.patch.object(E, 'RULES_REV', 'later'):        # new rules, a new week: checked again
            self.assertEqual(self.scan(p)[0], 1)

    def test_only_when_it_comes_to_the_same_twice(self):
        p, real, k = [self.unreadable()], E.analyze_zip, [0]

        def other_each_time(r, *a, **kw):
            k[0] += 1
            real(r, *a, **kw)
            E.incomplete(r, f'{k[0]} files were not opened (time/size limit)')
        with mock.patch.object(E, 'analyze_zip', other_each_time):
            for _ in range(4):
                self.assertEqual(self.scan(p)[0], 1)

    def test_not_after_stop(self):
        p, stop = self.unreadable(), threading.Event()
        real = E.analyze_file

        def stopped_in_the_middle(*a):
            stop.set()
            return real(*a)
        for _ in range(3):
            stop.clear()
            with mock.patch.object(E, 'analyze_file', side_effect=stopped_in_the_middle) as read:
                list(E.scan_files([p], ST, total=1, cancel=stop))
            self.assertEqual(read.call_count, 1)

    def copies(self, name, text, folders=3):
        out = []
        for i in range(folders):
            os.makedirs(os.path.join(self.dir, f'env{i}'), exist_ok=True)
            out.append(self.file(os.path.join(f'env{i}', name), text))
        return out

    def scan_copies(self, files):
        with mock.patch.object(E, 'analyze_blob', side_effect=E.analyze_blob) as took:
            out = list(E.scan_files(files, ST, total=len(files)))
        return took.call_count, out

    def test_exact_copies_are_taken_apart_once(self):
        files = self.copies('util.py', 'def add(a, b):\n    return a + b\n')
        n, out = self.scan_copies(files)
        self.assertEqual(n, 1)
        for r in out:
            self.assertEqual((r['kind'], r['verdict'], r['sha256'], r['score']), ('script', 'No threats found', out[0]['sha256'], 0))

    def test_not_one_with_another_name_or_content(self):
        files = self.copies('util.py', 'x = 1\n', 1) + self.copies('other.py', 'x = 1\n', 1) + [self.file('util.py', 'x = 2\n')]
        self.assertEqual(self.scan_copies(files)[0], 3)

    def test_not_other_kinds_of_files(self):
        self.assertEqual(self.scan_copies(self.copies('page.html', '<p>x</p>'))[0], 3)

    def test_a_copy_of_what_was_found_is_found_too(self):
        def rate(r, name, data, ctx, depth, **k):
            r['kind'] = 'script'
            E.add(r, 60, 'made up')
        files = self.copies('util.py', 'x = 1\n')
        with mock.patch.object(E, 'analyze_blob', rate):
            out = list(E.scan_files(files, ST, total=3))
        self.assertEqual([[x[1] for x in r['reasons']] for r in out], [['made up']] * 3)

    def test_one_that_could_not_be_finished_says_nothing_about_the_next(self):
        def rate(r, name, data, ctx, depth, **k):
            r['kind'], r['incomplete'] = 'script', True
        with mock.patch.object(E, 'analyze_blob', side_effect=rate) as took:
            list(E.scan_files(self.copies('util.py', 'x = 1\n'), ST, total=3))
        self.assertEqual(took.call_count, 3)

    def test_the_place_of_each_copy_is_looked_at(self):
        with mock.patch.object(E, 'location_checks', side_effect=E.location_checks) as place:
            self.scan_copies(self.copies('util.py', 'x = 1\n'))
        self.assertEqual(place.call_count, 3)

    def test_the_next_scan_starts_afresh(self):
        a, b = self.copies('util.py', 'x = 1\n', 2)
        self.assertEqual(self.scan_copies([a])[0] + self.scan_copies([b])[0], 2)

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

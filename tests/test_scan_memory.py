# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis remembers which files were clean, so that a file that has not changed is not read again (engine: "reusing clean results
of unchanged files"). Until 2027 there was room for 100,000 files, and every new week and every new threat list had all of them
read again."""
import datetime
import hashlib
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

import engine as E
import remembered

ST = {'online': False, 'defender': False}


class ScanMemory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ellis-mem-')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for p in (mock.patch.object(E, 'CACHE_FILE', os.path.join(self.dir, 'scan-memory.db')),
                  mock.patch.dict(E._fc, {'data': None})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: E.cache_rest(after=0))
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
        with mock.patch.object(remembered, 'MOST', 60):
            self.assertEqual(self.scan(files)[0], 100)
            E.cache_save()
            for _ in range(3):
                self.assertLessEqual(self.scan(files)[0], 60, 'most of what there is room for is reused, each time')
                E.cache_save()
                self.assertLessEqual(E._fcache().count(), 60)

    def days_later(self, n):
        day = datetime.date.today() + datetime.timedelta(days=n)
        fake = mock.Mock(wraps=datetime, date=mock.Mock(wraps=datetime.date, today=lambda: day))
        return mock.patch.object(E, 'datetime', fake)

    def test_not_all_files_again_in_a_new_week(self):
        files = [self.file(f'w{i}.py', f'x = {i}\n') for i in range(60)]
        self.scan(files)
        for day, least, most in ((7, 0, 0), (27, 0, 0), (42, 10, 50), (56, 60, 60)):
            with self.subTest(day=day), self.days_later(day), mock.patch.object(E, 'remember_clean'):
                n = self.scan(files)[0]
                self.assertTrue(least <= n <= most, n)

    def test_a_new_threat_list_counts_at_once(self):
        """The fingerprints of files found clean before are compared with the lists of today. None of them is read for that."""
        files = [self.file(f'l{i}.py', f'x = {i}\n') for i in range(5)]
        rs = self.scan(files)[1]
        with mock.patch.object(E, 'INTEL_HASHES', {rs[3]['sha256']}), mock.patch.dict(E._intel, {'meta': {'updated': 'later'}}):
            n, now = self.scan(files)
        self.assertEqual(n, 1)
        self.assertEqual([r['level'] for r in now], ['low', 'low', 'low', 'critical', 'low'])
        with mock.patch.dict(E.IOCS, {'sha1': {rs[0]['sha1']}, 'md5': {rs[1]['md5']}}):
            self.assertEqual([r['known_malware'] for r in self.scan(files)[1]], [True, True, False, False, False])

    def test_a_file_that_holds_others_is_read_again_for_a_new_list(self):
        p = os.path.join(self.dir, 'two.zip')
        with zipfile.ZipFile(p, 'w') as z:
            z.writestr('a.py', 'print(1)\n')
        self.scan([p])
        self.assertEqual(self.scan([p])[0], 0)
        sha = hashlib.sha256(b'print(1)\n').hexdigest()
        with mock.patch.object(E, 'INTEL_HASHES', {sha}), mock.patch.dict(E._intel, {'meta': {'updated': 'later'}}):
            n, (r,) = self.scan([p])
        self.assertEqual((n, r['level']), (1, 'critical'))

    def test_a_signature_that_was_withdrawn(self):
        """Looked at every week, though the file is not read: then it counts as it does today."""
        p = [self.file('tool.ps1', 'Get-Date\n')]
        say = [('Valid', 'Some Maker', 'Authenticode', None)]
        with mock.patch.object(E, 'check_signatures', lambda paths: {x: say[0] for x in paths}):
            self.assertTrue(self.scan(p)[1][0]['signed_valid'])
            self.assertEqual(self.scan(p)[0], 0)
            say[0] = ('NotTrusted', 'Some Maker', 'Authenticode', None)
            n, (r,) = self.scan(p)
        self.assertEqual((n, r['signed_valid'], r['sig_status']), (1, False, 'NotTrusted'))

    def test_a_warning_is_the_same_the_next_time(self):
        """A file with a warning that did not change gets the same one, with all its reasons, without being read: for a week."""
        p = [self.file('mine.py', 'x = "just a word of mine"\n')]
        with mock.patch.dict(E.IOCS, {'strings': {'just a word of mine'}}):
            first = self.scan(p)[1][0]
            E.cache_rest(after=0)
            n, (again,) = self.scan(p)
            self.assertIn(first['level'], ('high', 'critical'))
            self.assertEqual(n, 0)
            self.assertEqual({k: x for k, x in again.items() if k != '_again'}, first)
            self.assertEqual(E.report(again), E.report(first))
            with self.days_later(8):
                self.assertEqual(self.scan(p)[0], 1)
            self.assertEqual([self.scan(p)[0] for _ in range(2)], [1, 0])           # (the clock was set back: not believed)
            with open(p[0], 'a') as f:
                f.write('y = 2\n')
            self.assertEqual(self.scan(p)[0], 1)

    def test_a_drive_without_change_numbers(self):
        """Nothing there shows that a file was rewritten with its size and times kept, so its content has to be the same."""
        p = [self.file('a.py', 'x = 11111\n')]
        with mock.patch.object(E, 'file_usn', lambda path: 0):
            self.assertEqual(self.scan(p)[0], 1)
            E.cache_rest(after=0)
            n, (r,) = self.scan(p)
            self.assertEqual((n, r['level'], len(r['sha256'])), (0, 'low', 64))
            st = os.stat(p[0])
            with open(p[0], 'r+') as f:
                f.write('x = 22222\n')
            os.utime(p[0], ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(os.stat(p[0]).st_mtime_ns, st.st_mtime_ns)
            self.assertEqual(self.scan(p)[0], 1)
            with mock.patch.object(E, '_content', return_value=''):         # (too large, or it changed while it was read)
                self.assertEqual(self.scan(p)[0], 1)

    def test_known_malware_is_always_read_again(self):
        p = [self.file('a.py', 'x = 1\n')]
        sha = self.scan(p)[1][0]['sha256']
        with mock.patch.object(E, 'INTEL_HASHES', {sha}):
            for _ in range(3):
                n, (r,) = self.scan(p)
                self.assertEqual((n, r['known_malware']), (1, True))

    def test_an_allowed_warning_is_not_kept_as_allowed(self):
        p = [self.file('mine.py', 'x = "just a word of mine"\n')]
        with mock.patch.dict(E.IOCS, {'strings': {'just a word of mine'}}):
            self.scan(p)
            with mock.patch.object(E, 'allow_items', return_value=[{'kind': 'folder', 'path': self.dir}]):
                self.assertTrue(self.scan(p)[1][0]['allowed'])
            self.assertFalse(self.scan(p)[1][0].get('allowed'))

    def test_other_rules_or_words_read_every_file_again(self):
        files = [self.file(f'r{i}.py', f'x = {i}\n') for i in range(3)]
        self.scan(files)
        for p in (mock.patch.object(E, 'RULES_REV', 'later'), mock.patch.dict(E.IOCS, {'strings': {'something new'}})):
            with p, mock.patch.object(E, 'remember_clean'):
                self.assertEqual(self.scan(files)[0], 3)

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
            E.cache_rest(after=0)                           # as after a restart: read from the file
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
        p, real = [self.unreadable()], E.analyze_file

        def busy_pc(*a):
            time.sleep(0.2)
            return real(*a)
        with mock.patch.object(E, 'analyze_file', busy_pc):
            n, first = self.scan(p)
        self.assertEqual((n, first[0]['incomplete'], first[0]['level']), (1, True, 'low'))
        self.assertEqual(self.scan(p)[0], 1)                    # once is not enough: the PC may have been busy
        E.cache_rest(after=0)                                   # (after a restart)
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
            time.sleep(0.2)                                     # (the PC was busy)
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
        e = E._fcache().get(p)
        self.assertEqual(E._entry(e)['h'], [r['sha256'], r['sha1'], r['md5']])
        self.assertNotIn(r['sha256'], e)
        self.assertLess(len(e), 270)

    def test_the_file_of_earlier_versions_goes(self):
        old = self.file('scan-cache.json', '{"v":2,"f":{}}')
        self.file('scan-cache.json.seal', 'x')
        self.scan([self.file('plain.py', 'print("hello")\n')])
        self.assertFalse(os.path.exists(old) or os.path.exists(old + '.seal'))


if __name__ == '__main__':
    unittest.main()

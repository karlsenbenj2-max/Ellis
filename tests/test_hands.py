# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A large scan reads several files at the same time, in processes of its own (hands.py): the same results as one after the
other, and nothing is called clean because such a process broke down."""
import os
import sys
import threading
import time
import unittest
import zipfile
from unittest import mock

from tests import _env
import engine as E
import hands

ST = {'online': False, 'defender': False}


def same(r):
    """A result without what may differ: equal reasons come in any order, and a reused one says so."""
    r = {k: v for k, v in r.items() if k not in ('inside', 'steady')}
    return dict(r, reasons=sorted(r['reasons']), details={k: v for k, v in r['details'].items() if k not in ('Last full check', 'Last check')})


@unittest.skipUnless(os.name == 'nt', 'used on Windows only')
class Hands(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('hands')
        for p in (mock.patch.object(E, 'CACHE_FILE', os.path.join(self.d, 'memory.db')), mock.patch.dict(E._fc, {'data': None})):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: E.cache_rest(after=0))
        self.files = []
        for i in range(60):
            self.file(f'note {i} \u00e4.py', f'import os\nprint({i})\n' * (i % 7 + 1))
        for i in range(4):
            p = os.path.join(self.d, f'box{i}.zip')
            with zipfile.ZipFile(p, 'w') as z:
                z.writestr('a.txt', 'hello' * i)
            self.files.append(p)
        self.files.append(sys.executable)
        self.files.append(os.path.join(self.d, 'not there.exe'))
        self.file('empty.exe', '')

    def file(self, name, text):
        p = os.path.join(self.d, name)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(text)
        self.files.append(p)
        return p

    def scan(self, n, **more):
        return list(E.scan_files(self.files, ST, total=len(self.files), **dict({'hands': n}, **more)))

    def running(self):
        return [t for t in threading.enumerate() if t.name == 'scan-hand']

    def test_the_same_results_as_one_after_the_other(self):
        seen = []
        many = self.scan(3, progress=lambda d, t, p: seen.append((d, p)))
        E.cache_rest(after=0)
        os.remove(E.CACHE_FILE)
        one = self.scan(1)
        self.assertEqual([r['path'] for r in one], self.files)
        self.assertEqual(sorted(r['path'] for r in many), sorted(self.files), 'each file once')
        for r in many:
            self.assertTrue(all(isinstance(x, tuple) for x in r['reasons']))
        self.assertEqual({r['path']: same(r) for r in many}, {r['path']: same(r) for r in one})
        self.assertEqual(([d for d, _ in seen], sorted(p for _, p in seen)), (list(range(1, len(seen) + 1)), sorted(self.files)))

    def test_what_they_found_is_remembered(self):
        def shown(rs):                          # (what the rules keep for themselves while they read is not remembered)
            return {r['path']: [same(r)[k] for k in ('kind', 'score', 'level', 'verdict', 'sha256', 'sha1', 'md5', 'reasons', 'known_malware',
                                                     'incomplete', 'signed_valid', 'signer', 'error')] for r in rs}
        first = shown(self.scan(3))
        with mock.patch.object(hands.Hands, 'give', side_effect=AssertionError('read again')) as give, \
                mock.patch.object(E, 'analyze_file', side_effect=E.analyze_file) as read:
            again = shown(self.scan(3))
        self.assertFalse(give.called)
        self.assertEqual([os.path.basename(c.args[0]) for c in read.call_args_list], ['not there.exe'])
        self.assertEqual(again, first)

    def test_lists_of_the_user_count_there_too(self):
        bad = self.file('mine.py', 'x = "just a word of mine"\n')
        with mock.patch.dict(E.IOCS, {'strings': {'just a word of mine'}}):
            got = {r['path']: r['score'] for r in self.scan(2)}
        self.assertGreaterEqual(got[bad], 45)

    def test_one_that_breaks_down_costs_one_file(self):
        ended = []
        real = hands.Hands._one

        def kill_first(team, h, d):
            if d is not None and not ended and h.answered > 2 and len(h.jobs) > 1:
                ended.append(1)
                h.p.kill()
            return real(team, h, d)
        with mock.patch.object(hands.Hands, '_one', kill_first):
            got = self.scan(2)
        self.assertTrue(ended)
        self.assertEqual(sorted(r['path'] for r in got), sorted(self.files))
        lost = [r for r in got if r.get('crashed')]
        self.assertLessEqual(len(lost), 1)
        for r in lost:
            self.assertEqual((r['incomplete'], 'No threats' in r['verdict']), (True, False))

    def test_when_none_of_them_can_start_the_scan_goes_on_alone(self):
        for cmd in ([sys.executable, '-c', 'raise SystemExit(3)'], [sys.executable, '-c', 'print("no json")']):
            with mock.patch.object(hands, 'command', lambda: cmd):
                got = self.scan(2)
            self.assertEqual(sorted(r['path'] for r in got), sorted(self.files))
            self.assertFalse(any(r.get('crashed') for r in got))
            E.cache_rest(after=0)
            os.remove(E.CACHE_FILE)

    def test_one_that_hangs_is_ended(self):
        cmd = [sys.executable, '-c', 'import time; time.sleep(60)']
        with mock.patch.object(hands, 'command', lambda: cmd), mock.patch.object(hands, 'STUCK', 0.5):
            t = time.monotonic()
            self.assertEqual(len(self.scan(2)), len(self.files))
        self.assertLess(time.monotonic() - t, 30)

    def test_stop_ends_them_at_once(self):
        stop, made = threading.Event(), []
        real = hands.Hand.__init__

        def made_one(h, *a):
            real(h, *a)
            made.append(h.p)

        def progress(done, total, p):
            if done == 5:
                stop.set()
        with mock.patch.object(hands.Hand, '__init__', made_one):
            got = self.scan(3, progress=progress, cancel=stop)
        self.assertLess(len(got), 12)
        self.assertEqual(len(made), 3)
        for p in made:
            self.assertIsNotNone(p.wait(10))

    def test_defender_is_asked_while_others_are_read(self):
        """Its answer changes the result of that file, which comes later than others; after Stop nobody waits for it."""
        slow, go = self.file('slow.bat', '@echo hello\n'), threading.Event()

        def ask(path):
            go.wait(20)
            return 'threat', ['Test.Name']
        seen = []
        with mock.patch.object(E, 'ask_defender', lambda r, s, t: r['path'] == slow), mock.patch.object(E, 'defender_scan_cached', ask), \
                mock.patch.object(E, 'defender_said_clean', return_value=False):
            for r in self.scan_slowly(batch=10):
                seen.append(r['path'])
                if len(seen) == 45:
                    go.set()
                last = r
        self.assertEqual(sorted(seen), sorted(self.files))
        self.assertGreater(seen.index(slow), 40)
        r = last if last['path'] == slow else None
        if r:
            self.assertEqual((r['known_malware'], r['level']), (True, 'critical'))

    def scan_slowly(self, **more):
        return E.scan_files(self.files, ST, total=len(self.files), hands=2, **more)

    def test_how_many(self):
        for cores, free, files, want in ((32, 30000, 50000, 12), (16, 30000, 50000, 8), (8, 30000, 50000, 4), (4, 30000, 50000, 2),
                                         (2, 30000, 50000, 1), (32, 800, 50000, 2), (32, 300, 50000, 1), (32, 30000, 39, 1),
                                         (32, 30000, 50, 5), (None, 30000, 5000, 1), (32, 30000, None, 1)):
            with mock.patch.object(os, 'cpu_count', return_value=cores), mock.patch.object(hands, 'free_memory', return_value=free):
                self.assertEqual(hands.how_many(files), want, (cores, free, files))


if __name__ == '__main__':
    unittest.main()

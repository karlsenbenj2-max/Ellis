# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind with a store that is full, as a large photo folder makes it: a second attack after a restore, and files that
were moved or renamed. Everything here happens in temporary folders."""
import os
import random
import threading
import time
import unittest
from unittest import mock

from tests import _env
from tests.test_rewind_app import Base
import protect as P
import rewind as RW

KB = 1024
DAY = 86400


class Full(unittest.TestCase):
    def setUp(self):
        self.rnd = random.Random(10)
        self.docs = _env.work_dir('rewind-docs')
        self.now = 1_700_000_000.0
        self.vault = RW.Vault(_env.work_dir('rewind-store'), 100 * KB, clock=lambda: self.now)

    def path(self, name):
        return os.path.join(self.docs, *name.split('/'))

    def put(self, name, data=None, when=None):
        p = self.path(name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(self.rnd.randbytes(5 * KB) if data is None else data)
        os.utime(p, (when or self.now,) * 2)
        return p

    def read(self, name):
        with open(self.path(name), 'rb') as f:
            return f.read()

    def walk(self, days=0.0):
        self.now += days * DAY
        return self.vault.snapshot([self.docs])

    def versions(self, name):
        return self.vault.index.get(os.path.normcase(self.path(name)), {'versions': []})['versions']

    def photos(self):
        for i in range(40):
            self.put(f'z{i:02}.jpg', when=self.now - 100 - i)

    def letters(self):
        out = {f'f{i}.txt': (f'letter {i} ' + self.rnd.randbytes(4 * KB).hex())[:8 * KB].encode() for i in range(6)}
        for name, b in out.items():
            self.put(name, b)
        return out

    def attack(self, names):
        for name in names:
            self.put(name, self.rnd.randbytes(8 * KB), self.now - 1)
        self.vault.freeze('test')

    def put_back(self, names):
        res = self.vault.restore(self.vault.plan(self.now - 3600, self.now)['restore'])
        for name in names:
            os.utime(self.path(name), (self.now + 1,) * 2)          # the test's clock, not the PC's
        return len(res['ok']), len(res['failed'])


class SecondAttack(Full):
    def first(self):
        good = self.letters()
        self.photos()
        self.walk()
        self.now += DAY
        self.attack(good)
        self.assertEqual(self.put_back(good), (6, 0))
        self.assertEqual({n: self.read(n) for n in good}, good)
        self.assertGreater(self.vault.used(), self.vault.cap)       # the damaged contents were kept too
        return good

    def second(self, good):
        self.now += 60
        self.attack(good)
        self.assertEqual(self.put_back(good), (6, 0))
        self.assertEqual({n: self.read(n) == b for n, b in good.items()}, dict.fromkeys(good, True))

    def test_before_the_next_run(self):
        good = self.first()
        self.vault.thaw()
        self.now += 3600
        self.second(good)

    def test_after_the_next_runs(self):
        good = self.first()
        self.vault.thaw()
        self.assertEqual(self.walk(0.1), 6, 'put back: in the store already, so it takes no room')
        self.assertGreater(self.vault.full, 0, 'the photos still find no room')
        self.walk(2)
        self.second(good)

    def test_when_saving_starts_again_only_weeks_later(self):
        good = self.first()
        self.now += 20 * DAY
        self.vault.thaw()
        self.walk()
        self.assertLessEqual(self.vault.used(), self.vault.cap, 'the damaged contents make room after the hold')
        self.second(good)

    def test_the_good_version_stays_until_the_next_is_saved(self):
        good = self.first()
        self.now += 20 * DAY
        self.vault.thaw()
        self.vault._prune(10)
        for name, b in good.items():
            self.assertEqual([self.vault._get(v['sha']) for v in self.versions(name)], [b])

    def test_with_nothing_but_the_replaced_contents_no_version_is_claimed(self):
        self.put('a.txt', b'text ' * 90)
        self.walk()
        e, = self.vault.index.values()
        e['versions'][0]['replaced_by_restore'] = True
        self.now += DAY
        self.attack(['a.txt'])
        plan = self.vault.plan(self.now - 60, self.now)
        self.assertEqual((plan['restore'], plan['no_version']), ([], [self.path('a.txt')]))

    def test_replaced_contents_that_the_user_brings_back_count_again(self):
        old, mine = b'the first text ' * 90, b'my newer text ' * 90
        self.put('a.txt', old)
        self.walk()
        self.now += DAY
        self.put('a.txt', mine)
        self.vault.restore([self.vault.item(self.path('a.txt'), self.versions('a.txt')[0]['taken'])])
        self.assertEqual(self.read('a.txt'), old)
        self.now += 60
        self.put('a.txt', mine)                                     # from a copy of the user's own
        self.walk()
        self.now += DAY
        self.attack(['a.txt'])
        self.put_back(['a.txt'])
        self.assertEqual(self.read('a.txt'), mine)

    def test_a_full_store_does_not_read_every_file_again(self):
        self.first()
        self.vault.thaw()
        self.walk()
        with mock.patch.object(RW.ransom, 'read_head', side_effect=AssertionError('read')):
            self.assertEqual(self.walk(0.1), 0)
        self.assertGreater(self.vault.full, 0)


class Moved(Full):
    def filled(self):
        self.text = self.rnd.randbytes(5 * KB)
        self.put('Study/thesis.txt', self.text)
        self.walk()
        self.photos()
        self.walk()
        self.assertGreater(self.vault.full, 0)

    def rename(self):
        os.rename(self.path('Study'), self.path('Study 2026'))
        return 'Study 2026/thesis.txt'

    def test_a_renamed_folder_stays_protected(self):
        self.filled()
        used = self.vault.used()
        new = self.rename()
        self.assertEqual(self.walk(1), 1)
        self.assertEqual(self.vault.used(), used)
        edited = self.text + b'edited'
        self.now += DAY
        self.put(new, edited)
        self.walk()
        for _ in range(35):
            self.walk(1)
        self.assertEqual(self.versions('Study/thesis.txt'), [], 'the old name made room')
        self.assertEqual(self.vault._get(self.versions(new)[-1]['sha']), edited)

    def test_a_folder_renamed_before_this_version_of_ellis(self):
        """1.7.9 marked the old name as gone and did not save the new one."""
        self.filled()
        new = self.rename()
        self.vault.index[os.path.normcase(self.path('Study/thesis.txt'))]['gone'] = self.now
        self.vault._save()
        self.now += 40 * DAY
        self.put('Early/first.jpg')                                  # comes before it and needs room
        self.vault = RW.Vault(self.vault.root, 100 * KB, clock=lambda: self.now)
        self.vault.save_paths([self.path('Early/first.jpg')])
        self.walk()
        self.assertEqual(self.vault._get(self.versions(new)[-1]['sha']), self.text)
        self.vault._prune(10)
        self.assertEqual(self.versions('Study/thesis.txt'), [])
        self.assertEqual(self.vault._get(self.versions(new)[-1]['sha']), self.text)

    def test_another_file_of_the_same_size_and_time_is_not_taken_for_it(self):
        self.filled()
        used, st = self.vault.used(), os.stat(self.path('Study/thesis.txt'))
        p = self.put('other.txt')
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.walk(), 0)
        full = self.vault.full
        self.assertEqual((self.versions('other.txt'), self.vault.used()), ([], used))
        os.remove(p)
        self.walk()
        self.assertEqual(full, self.vault.full + 1, 'it was counted as not saved')


class SaveAgain(Base):
    def test_a_whole_run_follows_at_once(self):
        p = self.write('fresh.txt', b'new words ' * 30, age=600)
        P.rewind_snapshot(self.s)
        P.rewind_alarm(self.s, 'test')
        self.write('fresh.txt', b'other words ' * 30, age=300)
        P.rewind_snapshot(self.s)                                   # does nothing, and counts as tried
        P.rewind_resume(self.s)
        m = object.__new__(P.Monitor)
        m.settings, m.stop_ev = self.s, threading.Event()
        m.ransom = mock.Mock(settled=lambda quiet: [])              # taken off that list during the alarm
        P._rewind['thread'] = None
        m.poll_rewind()
        self.assertIsNotNone(P._rewind['thread'])
        P._rewind['thread'].join(10)
        self.assertEqual(len(P.rewind_vault(self.s).index[os.path.normcase(p)]['versions']), 2)
        self.assertGreater(P._rewind['last'], time.time() - 60)


if __name__ == '__main__':
    unittest.main()

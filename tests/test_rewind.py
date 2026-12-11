# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind's complete recovery path (G5), in a throwaway folder: record known originals, run the benign encryptor
simulator on test files the test made, find the affected files, restore them, and check every restored file against
its original SHA-256. Legitimate edits made after the incident are kept, files with no earlier version are listed,
and storage stays under the cap."""
import hashlib
import os
import time
import unittest

from tests import _env
from tests.test_ransom import make_files, simulate_encryptor
import rewind as RW


def digest(p):
    with open(p, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


class Clock:
    def __init__(self):
        self.t = time.time() - 3600

    def __call__(self):
        return self.t


class Recovery(unittest.TestCase):
    def setUp(self):
        self.work = _env.work_dir('rewind')
        self.docs = os.path.join(self.work, 'Documents')
        os.makedirs(self.docs)
        self.clock = Clock()
        self.vault = RW.Vault(os.path.join(self.work, 'vault'), 50 * 2 ** 20, clock=self.clock)

    def test_full_recovery_after_simulated_encryptor(self):
        files = make_files(self.docs, 20)
        originals = {p: digest(p) for p in files}
        self.assertEqual(self.vault.snapshot([self.docs]), 20)
        self.assertEqual(self.vault.snapshot([self.docs]), 0)            # nothing changed: nothing stored

        start = time.time() - 1          # file times come from a coarser clock than time.time()
        simulate_encryptor(files[:15])
        end = time.time() + 1
        keep = files[15]                                                  # you edit this one after the incident
        time.sleep(0.01)
        with open(keep, 'ab') as f:
            f.write(b'my own edit')
        os.utime(keep, (end + 60, end + 60))
        mine = digest(keep)

        plan = self.vault.plan(start, end)
        self.assertEqual(sorted(i['path'] for i in plan['restore']), sorted(files[:15]))
        self.assertIn(keep, plan['changed_since'])
        res = self.vault.restore(plan['restore'])
        self.assertEqual(res['failed'], [])
        for p in files[:15]:
            self.assertEqual(digest(p), originals[p], p)                  # 100% back, byte for byte
        self.assertEqual(digest(keep), mine)                              # your later edit kept
        for p in files[16:]:
            self.assertEqual(digest(p), originals[p])

    def test_renamed_files_come_back_under_their_names(self):
        files = make_files(self.docs, 6)
        originals = {p: digest(p) for p in files}
        self.vault.snapshot([self.docs])
        start = time.time() - 1
        locked = simulate_encryptor(files, rename_to='.locked')
        plan = self.vault.plan(start, time.time() + 1)
        self.assertTrue(all(i['missing'] for i in plan['restore']))
        self.vault.restore(plan['restore'])
        for p in files:
            self.assertEqual(digest(p), originals[p])
        self.assertTrue(all(os.path.exists(p) for p in locked))           # the damaged copies are left for you

    def test_no_earlier_version_is_reported(self):
        start = time.time() - 1
        self.clock.t = start + 5                                          # first seen during the incident
        p = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        simulate_encryptor([p])
        plan = self.vault.plan(start, time.time() + 1)
        self.assertEqual(plan['no_version'], [p])

    def test_restore_can_be_undone(self):
        p = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        start = time.time() - 1
        simulate_encryptor([p])
        damaged = digest(p)
        plan = self.vault.plan(start, time.time() + 1)
        self.vault.restore(plan['restore'])
        v = self.vault.index[os.path.normcase(p)]['versions'][-1]
        self.assertEqual(v['sha'], damaged)
        self.assertTrue(v.get('replaced_by_restore'))

    def test_damaged_saved_copy_is_refused(self):
        p = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        sha = self.vault.index[os.path.normcase(p)]['versions'][-1]['sha']
        with open(self.vault._obj(sha), 'wb') as f:
            import zlib
            f.write(zlib.compress(b'something else'))
        start = time.time() - 1
        simulate_encryptor([p])
        res = self.vault.restore(self.vault.plan(start, time.time() + 1)['restore'])
        self.assertEqual(len(res['failed']), 1)


class Storage(unittest.TestCase):
    def test_cap_keeps_newest_versions(self):
        work = _env.work_dir('rewind-cap')
        docs = os.path.join(work, 'Docs')
        os.makedirs(docs)
        clock = Clock()
        v = RW.Vault(os.path.join(work, 'vault'), 40 * 1024, clock=clock)
        p = os.path.join(docs, 'notes.txt')
        for i in range(8):
            with open(p, 'wb') as f:
                f.write(os.urandom(12 * 1024))                         # incompressible, 12 KB each
            os.utime(p, (1000 + i, 1000 + i))
            clock.t += 10
            v.snapshot([docs])
        self.assertLessEqual(v.used(), 40 * 1024)
        vs = v.index[os.path.normcase(p)]['versions']
        self.assertTrue(1 <= len(vs) <= 3)
        self.assertEqual(vs[-1]['mtime_ns'], 1007 * 10 ** 9)           # the newest survives

    def test_same_contents_stored_once(self):
        work = _env.work_dir('rewind-dedup')
        docs = os.path.join(work, 'Docs')
        os.makedirs(docs)
        for i in range(5):
            with open(os.path.join(docs, f'copy{i}.txt'), 'wb') as f:
                f.write(b'the same report\n' * 500)
        v = RW.Vault(os.path.join(work, 'vault'), 10 * 2 ** 20)
        v.snapshot([docs])
        objs = [f for d, ds, fs in os.walk(v.objects) for f in fs]
        self.assertEqual(len(objs), 1)


if __name__ == '__main__':
    unittest.main()

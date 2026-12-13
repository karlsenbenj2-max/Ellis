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
from unittest import mock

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

    def test_damage_that_keeps_size_and_time_is_still_found(self):
        # On 2026-12-13 test_restore_can_be_undone failed once on GitHub: the simulator's write landed in the same
        # tick of the file clock as the original, so size and time matched and the file was called unchanged.
        # Here the time is put back by hand to get the same state every run.
        p = make_files(self.docs, 1)[0]
        original = digest(p)
        self.vault.snapshot([self.docs])
        st = os.stat(p)
        start = time.time() - 1
        simulate_encryptor([p])
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))                 # the time is put back; the size never changed
        self.assertEqual((os.stat(p).st_mtime_ns, os.path.getsize(p)), (st.st_mtime_ns, st.st_size))
        plan = self.vault.plan(start, time.time() + 1)
        self.assertEqual([i['path'] for i in plan['restore']], [p])
        self.assertEqual(plan['unchanged'], [])
        self.assertEqual(self.vault.restore(plan['restore'])['failed'], [])
        self.assertEqual(digest(p), original)

    def test_a_file_that_really_is_unchanged_stays_unchanged(self):
        p = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        plan = self.vault.plan(time.time() - 1, time.time() + 1)
        self.assertEqual((plan['unchanged'], plan['restore']), ([p], []))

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
        v = RW.Vault(os.path.join(work, 'vault'), 40 * 1024, clock=clock, hold=0)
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


class Safety(unittest.TestCase):
    """What must hold before Rewind may be switched on: a program that rewrites every file cannot push the good
    versions out of the store, snapshots stop once an alarm is raised, and cloud-only files are never opened."""

    def setUp(self):
        self.work = _env.work_dir('rewind-safety')
        self.docs = os.path.join(self.work, 'Docs')
        os.makedirs(self.docs)
        self.clock = Clock()

    def write(self, name, data, when):
        p = os.path.join(self.docs, name)
        with open(p, 'wb') as f:
            f.write(data)
        os.utime(p, (when, when))
        return p

    def test_rewriting_a_file_again_and_again_does_not_push_out_the_good_version(self):
        v = RW.Vault(os.path.join(self.work, 'vault'), 40 * 1024, clock=self.clock)
        good = b'Minutes of the spring meeting.\n' * 300
        t0 = self.clock.t
        p = self.write('minutes.txt', good, t0 - 50)
        v.snapshot([self.docs])
        for i in range(12):                                             # what an encryptor does, over and over
            self.clock.t += 60
            self.write('minutes.txt', os.urandom(12 * 1024), self.clock.t)
            v.snapshot([self.docs])
        vs = v.index[os.path.normcase(p)]['versions']
        self.assertEqual(v._get(vs[0]['sha']), good)                   # still there, and still readable
        self.assertGreater(v.full, 0)                                   # and the store says it stopped keeping more
        plan = v.plan(t0 + 1, self.clock.t + 1)
        self.assertEqual([it['path'] for it in plan['restore']], [p])
        self.assertEqual(v.restore(plan['restore'])['ok'], [p])
        with open(p, 'rb') as f:
            self.assertEqual(f.read(), good)

    def test_a_replaced_version_may_go_once_the_hold_is_over(self):
        v = RW.Vault(os.path.join(self.work, 'vault'), 30 * 1024, clock=self.clock, hold=3600)
        p = self.write('notes.txt', os.urandom(12 * 1024), 1000)
        v.snapshot([self.docs])
        for i in range(4):
            self.write('notes.txt', os.urandom(12 * 1024), 2000 + i)
            self.clock.t += 7200                                        # two hours between your own edits
            v.snapshot([self.docs])
        vs = v.index[os.path.normcase(p)]['versions']
        self.assertLessEqual(v.used(), 30 * 1024 + 13 * 1024)
        self.assertEqual(vs[-1]['mtime_ns'], 2003 * 10 ** 9)            # the newest is always kept
        self.assertEqual(v.full, 0)

    def test_a_frozen_store_takes_no_snapshots(self):
        v = RW.Vault(os.path.join(self.work, 'vault'), 10 * 2 ** 20, clock=self.clock)
        p = self.write('letter.txt', b'Dear Ms Okafor,\n' * 50, 1000)
        self.assertEqual(v.snapshot([self.docs]), 1)
        v.freeze('test alarm')
        self.write('letter.txt', os.urandom(4096), 2000)
        self.assertEqual(v.snapshot([self.docs]), 0)
        self.assertEqual(len(v.index[os.path.normcase(p)]['versions']), 1)
        self.assertTrue(RW.Vault(v.root, v.cap).frozen())               # it lasts over a restart
        v.thaw()
        self.assertEqual(v.snapshot([self.docs]), 1)

    def test_files_that_are_not_on_this_pc_are_never_opened(self):
        v = RW.Vault(os.path.join(self.work, 'vault'), 10 * 2 ** 20, clock=self.clock)
        self.write('cloud.txt', b'kept online\n' * 50, 1000)
        opened = []
        real = RW.ransom.read_head
        with mock.patch.object(RW, 'NOT_ON_DISK', 0xffffffff), \
                mock.patch.object(RW.ransom, 'read_head', lambda *a: opened.append(a) or real(*a)):
            self.assertEqual(v.snapshot([self.docs]), 0)
        self.assertEqual(opened, [])
        self.assertEqual(v.index, {})

    def test_a_long_run_can_be_stopped_and_the_size_is_tracked(self):
        v = RW.Vault(os.path.join(self.work, 'vault'), 10 * 2 ** 20, clock=self.clock)
        for i in range(6):
            self.write(f'n{i}.txt', os.urandom(2048), 1000 + i)
        seen = []
        self.assertEqual(v.snapshot([self.docs], stop=lambda: len(seen) >= 3 or seen.append(1)), 3)
        self.assertEqual(v.snapshot([self.docs]), 3)
        on_disk = sum(os.path.getsize(os.path.join(d, f)) for d, ds, fs in os.walk(v.objects) for f in fs)
        self.assertEqual(v.used(), on_disk)
        self.assertEqual(RW.Vault(v.root, v.cap).used(), on_disk)


if __name__ == '__main__':
    unittest.main()

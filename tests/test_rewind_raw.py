# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind saves camera RAW photos only when the user turned that on, and they never take the room of documents. The "photos" are
chance bytes in a throwaway folder."""
import os
import time
import unittest
from unittest import mock

from tests import _env
import protect as P
import ransom
import rewind as RW

KB = 1024
DAY = 86400


class RawPhotos(unittest.TestCase):
    def setUp(self):
        self.docs = _env.work_dir('raw-photos')
        store = _env.work_dir('raw-store')
        self.addCleanup(_env.remove_tree, self.docs)
        self.addCleanup(_env.remove_tree, store)
        self.now = time.time()
        self.v = RW.Vault(store, 200 * KB, clock=lambda: self.now)
        self.v.raw = True

    def write(self, name, size, at=1000):
        p = os.path.join(self.docs, name)
        with open(p, 'wb') as f:
            f.write(os.urandom(size))
        os.utime(p, (at, at))
        return p

    def saved(self):
        return sorted(os.path.basename(e['path']) for e in self.v.index.values())

    def raw_room(self):
        return sum(os.path.getsize(self.v._obj(v['sha'])) for e in self.v.index.values()
                   if ransom.ext_of(e['path']) in ransom.CAMERA_RAW for v in e['versions'])

    def test_they_are_left_out_unless_wanted(self):
        self.write('a.dng', 5 * KB)
        self.write('b.txt', 5 * KB)
        self.v.raw = False
        self.assertEqual((self.v.snapshot([self.docs]), self.saved()), (1, ['b.txt']))
        self.v.raw = True
        self.assertEqual((self.v.snapshot([self.docs]), self.saved()), (1, ['a.dng', 'b.txt']))

    def test_every_kind_is_saved_and_comes_back_the_same(self):
        ps = [self.write('p.' + e, 3 * KB) for e in sorted(ransom.CAMERA_RAW)]
        was = [open(p, 'rb').read() for p in ps]
        self.assertEqual(self.v.snapshot([self.docs]), len(ps))
        for p in ps:
            os.remove(p)
        for p in ps:
            self.assertEqual(self.v.restore([self.v.item(p, self.v.index[os.path.normcase(p)]['versions'][-1]['taken'])])['failed'], [])
        self.assertEqual([open(p, 'rb').read() for p in ps], was)

    def test_many_photos_leave_half_of_the_store_to_documents(self):
        for i in range(30):
            self.write(f'a{i:02}.nef', 20 * KB)
        for i in range(3):
            self.write(f'z{i}.txt', 15 * KB)
        self.v.snapshot([self.docs])
        self.assertLessEqual(self.raw_room(), 100 * KB)
        self.assertEqual(sum(n.endswith('.nef') for n in self.saved()), 4)
        self.assertEqual([n for n in self.saved() if n.endswith('.txt')], ['z0.txt', 'z1.txt', 'z2.txt'])
        self.assertEqual(self.v.full, 26)
        self.assertEqual(self.v.snapshot([self.docs]), 0)                    # the same again: no more, and nothing is lost

    def test_the_share_holds_for_single_files_too(self):
        for i in range(8):
            self.v.save_paths([self.write(f'a{i}.cr2', 20 * KB)])
        self.assertLessEqual(self.raw_room(), 100 * KB)

    def test_old_versions_of_photos_make_room_and_never_those_of_documents(self):
        doc = self.write('a.txt', 10 * KB)
        photo = self.write('b.arw', 30 * KB)
        self.v.snapshot([self.docs])
        for n in (2000, 3000):
            self.write('a.txt', 10 * KB, n)
            self.write('b.arw', 30 * KB, n)
            self.now += 60
            self.v.snapshot([self.docs])
        self.assertEqual([len(self.v.index[os.path.normcase(p)]['versions']) for p in (doc, photo)], [3, 3])
        self.write('c.arw', 30 * KB)
        self.assertEqual(self.v.snapshot([self.docs]), 0)                    # replaced a minute ago: these may not go yet
        self.now += 8 * DAY
        self.assertEqual(self.v.snapshot([self.docs]), 1)
        self.assertEqual([len(self.v.index[os.path.normcase(p)]['versions']) for p in (doc, photo)], [3, 2])
        self.assertLessEqual(self.raw_room(), 100 * KB)

    def test_turning_it_off_keeps_what_was_saved(self):
        self.write('a.raf', 5 * KB)
        self.v.snapshot([self.docs])
        self.v.raw = False
        self.v.snapshot([self.docs])
        self.assertEqual(self.saved(), ['a.raf'])

    def test_the_setting(self):
        self.assertIs(P.DEFAULTS['rewind_raw'], False)
        with mock.patch.object(P, 'REWIND_DIR', self.v.root), mock.patch.dict(P._rewind, vault=None):
            for value, want in ((True, True), (False, False), ('yes', False), (None, False)):
                self.assertIs(P.rewind_vault({'rewind': True, 'rewind_raw': value}).raw, want)
            self.assertIs(P.rewind_vault({'rewind': True}).raw, False)


if __name__ == '__main__':
    unittest.main()

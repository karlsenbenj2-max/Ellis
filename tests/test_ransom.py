# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The ransomware watch. Every test works in a throwaway folder made for it, on files the test creates itself: the
"encryptor" is a harmless simulator that scrambles only those files with random bytes. Nothing else is touched and
nothing is run."""
import os
import random
import struct
import time
import unittest
import zipfile
from unittest import mock

from tests import _env
from tests import test_filecheck as TF
import ransom as R

DOCX_HEAD = b'PK\x03\x04' + b'\x14\x00' * 30
JPG_HEAD = b'\xff\xd8\xff\xe0' + b'\x00\x10JFIF' + bytes(range(256)) * 2
PNG_HEAD = b'\x89PNG\r\n\x1a\n' + b'\x00' * 200


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make_files(folder, n, exts=('docx', 'jpg', 'pdf', 'xlsx', 'txt')):
    """n ordinary personal files with correct contents for their type."""
    heads = {'docx': DOCX_HEAD, 'xlsx': DOCX_HEAD, 'jpg': JPG_HEAD, 'pdf': b'%PDF-1.7\n' + b'1 0 obj\n' * 300,
             'txt': b'Shopping list: bread, milk, eggs.\n' * 120, 'png': PNG_HEAD}
    out = []
    for i in range(n):
        e = exts[i % len(exts)]
        p = os.path.join(folder, f'file {i:03d}.{e}')
        with open(p, 'wb') as f:
            f.write(heads[e] + b'\x00' * 1000)
        out.append(p)
    return out


def simulate_encryptor(paths, seed=7, rename_to=None):
    """The benign simulator: overwrite each test file with random bytes (what encryption looks like), optionally
    renaming it with an added ending. Only the files it is given."""
    rnd = random.Random(seed)
    done = []
    for p in paths:
        size = os.path.getsize(p)
        with open(p, 'r+b') as f:
            f.write(rnd.randbytes(size))
        if rename_to:
            os.replace(p, p + rename_to)
            p += rename_to
        done.append(p)
    return done


class Detector(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('ransom')
        self.alarms, self.clock = [], Clock()
        self.det = R.Detector(lambda *a: self.alarms.append(a), clock=self.clock)

    def test_encrypted_documents_raise_the_alarm(self):
        files = make_files(self.dir, 12)
        for p in simulate_encryptor(files):
            self.det.written(p)
            self.clock.t += 0.1
        self.assertEqual(len(self.alarms), 1)
        title, reasons, examples = self.alarms[0]
        self.assertIn('ransomware', title)
        self.assertTrue(any('encrypted' in r or 'random' in r for r in reasons))

    def test_renamed_with_new_ending(self):
        files = make_files(self.dir, 10)
        for p in files:
            self.det.renamed(p, p + '.locked')
        self.assertEqual(len(self.alarms), 1)

    def test_ransom_notes_in_three_folders(self):
        for i in range(3):
            d = os.path.join(self.dir, f'sub{i}')
            os.makedirs(d, exist_ok=True)
            p = os.path.join(d, 'HOW_TO_DECRYPT.txt')
            with open(p, 'w') as f:
                f.write('All your files are encrypted. Pay in bitcoin to recover your files.')
            self.det.written(p)
        self.assertEqual(len(self.alarms), 1)
        self.assertIn('ransom notes', self.alarms[0][0])

    def test_new_odd_files_one_at_a_time_are_not_reported(self):
        # Files that were not there yesterday (a game's own data, odd downloads) count only when many come at once.
        for p in simulate_encryptor(make_files(self.dir, 12)):
            self.det.written(p)
            self.clock.t += R.WINDOW / 4                 # 4 in any window: under the trigger
        self.assertEqual(self.alarms, [])

    def test_cooldown(self):
        for p in simulate_encryptor(make_files(self.dir, 30)):
            self.det.written(p)
        self.assertEqual(len(self.alarms), 1)


class OrdinaryWork(unittest.TestCase):
    """G1 bulk operations: none of these may raise the alarm."""

    def setUp(self):
        self.dir = _env.work_dir('ransom-ok')
        self.alarms = []
        self.det = R.Detector(lambda *a: self.alarms.append(a))

    def test_saving_documents(self):
        for p in make_files(self.dir, 50):
            self.det.written(p)
        self.assertEqual(self.alarms, [])

    def test_unzipping_photos_and_a_real_zip(self):
        z = os.path.join(self.dir, 'photos.zip')
        with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED) as zf:
            for i in range(40):
                zf.writestr(f'p{i}.png', PNG_HEAD + random.Random(i).randbytes(3000))   # compressed-looking body
        out = os.path.join(self.dir, 'out')
        with zipfile.ZipFile(z) as zf:
            zf.extractall(out)
        for n in os.listdir(out):
            self.det.written(os.path.join(out, n))
        self.det.written(z)
        self.assertEqual(self.alarms, [])

    def test_renaming_photos(self):
        for p in make_files(self.dir, 40, exts=('jpg',)):
            new = os.path.join(self.dir, 'Holiday ' + os.path.basename(p))
            os.replace(p, new)
            self.det.renamed(p, new)
        self.assertEqual(self.alarms, [])

    def test_readme_files_without_ransom_words(self):
        for i in range(5):
            d = os.path.join(self.dir, f'proj{i}')
            os.makedirs(d, exist_ok=True)
            p = os.path.join(d, 'README.txt')
            with open(p, 'w') as f:
                f.write('How to build this project: run make.')
            self.det.written(p)
        self.assertEqual(self.alarms, [])

def old_files(yes=True):
    """Says of every file that it had been there for a day or more (or not), as the detector asks Windows."""
    return mock.patch.object(R.Detector, '_old', staticmethod(lambda path: yes))


def make_whole(folder, n, kinds=('docx', 'jpg', 'pdf', 'png', 'txt')):
    """n files that are whole from start to end (see test_filecheck)."""
    out = []
    for i in range(n):
        k = kinds[i % len(kinds)]
        p = os.path.join(folder, f'whole {i:03d}.{k}')
        with open(p, 'wb') as f:
            f.write(TF.MAKE[k](random.Random(i)))
        out.append(p)
    return out


def rewrite(p, change, seed=1):
    with open(p, 'rb') as f:
        b = f.read()
    with open(p, 'wb') as f:
        f.write(change(b, random.Random(seed)))


def scramble(b, rnd):
    return rnd.randbytes(len(b))


class SlowOrPartial(unittest.TestCase):
    """Ransomware that takes its time, or leaves a part of each file alone."""

    def setUp(self):
        self.dir = _env.work_dir('ransom-slow')
        self.alarms, self.clock = [], Clock()
        self.det = R.Detector(lambda *a: self.alarms.append(a), clock=self.clock)

    def wait(self, seconds):
        self.clock.t += seconds
        self.det.look_inside()

    def test_one_file_an_hour(self):
        with old_files():
            for i, p in enumerate(simulate_encryptor(make_files(self.dir, 10))):
                self.assertEqual(self.alarms, [], f'alarm after {i} files')
                self.det.written(p)
                self.wait(3600)
        self.assertEqual(len(self.alarms), 1)
        self.assertIn('10 of your files', self.alarms[0][0])
        self.assertIn('over 9 hours', self.alarms[0][0])
        self.assertTrue(any('about 9 hours ago' in r and 'Rewind' in r for r in self.alarms[0][1]), self.alarms[0][1])
        self.assertEqual(len(self.alarms[0][2]), 10)

    def test_a_few_odd_files_a_day_are_not_reported(self):
        with old_files():
            for p in simulate_encryptor(make_files(self.dir, 30)):
                self.det.written(p)
                self.wait(3 * 3600)                             # 8 a day
        self.assertEqual(self.alarms, [])

    def test_the_same_file_counts_once(self):
        with old_files():
            p = simulate_encryptor(make_files(self.dir, 1))[0]
            for _ in range(40):
                self.det.written(p)
                self.wait(60)
        self.assertEqual(self.alarms, [])

    def test_only_a_part_of_each_file(self):
        for change in (TF.after_start, TF.every_other):
            with self.subTest(change=change.__name__), old_files():
                self.setUp()
                for p in make_whole(self.dir, 12):
                    rewrite(p, change)
                    self.det.written(p)
                self.assertEqual(self.alarms, [])               # their starts are whole
                self.wait(2)
                self.assertEqual(len(self.alarms), 1)
                self.assertTrue(any('still starts like one' in r for r in self.alarms[0][1]), self.alarms[0][1])

    def test_a_part_of_each_file_slowly(self):
        with old_files():
            for p in make_whole(self.dir, 10):
                rewrite(p, TF.after_start)
                self.det.written(p)
                self.wait(600)
        self.assertEqual(len(self.alarms), 1)

    def test_a_file_is_checked_further_in_once_it_is_left_alone(self):
        with old_files(), mock.patch.object(self.det, '_inside', return_value='') as look:
            p = make_whole(self.dir, 1)[0]
            for _ in range(5):
                self.det.written(p)
                self.wait(R.SETTLED / 2)
            look.assert_not_called()
            self.wait(R.SETTLED)
            look.assert_called_once()
            self.wait(R.SETTLED)
            look.assert_called_once()                           # not again until it changes

    def test_an_encrypted_copy_takes_the_place_of_each_file(self):
        for first in ('copy', 'delete'):
            with self.subTest(first=first), old_files(False):   # the copies are new files
                self.setUp()
                for p in make_whole(self.dir, 10):
                    with open(p, 'rb') as f:
                        b = f.read()
                    if first == 'delete':
                        os.remove(p)
                        self.det.removed(p)
                    with open(p + '.locked', 'wb') as f:
                        f.write(scramble(b, random.Random(1)))
                    self.det.written(p + '.locked')
                    if first == 'copy':
                        self.assertNotIn(p + '.locked', [x[1] for x in self.det.hits])      # only a copy so far
                        os.remove(p)
                        self.det.removed(p)
                    self.wait(300)
                self.assertEqual(len(self.alarms), 1)

    def test_an_encrypted_copy_that_still_starts_whole(self):
        with old_files(False):
            for p in make_whole(self.dir, 10):
                with open(p, 'rb') as f:
                    b = f.read()
                with open(p + '.locked', 'wb') as f:
                    f.write(TF.after_start(b, random.Random(1)))
                self.det.written(p + '.locked')
                os.remove(p)
                self.det.removed(p)
                self.wait(2)
                self.wait(300)
        self.assertEqual(len(self.alarms), 1)

    def test_a_copy_with_a_name_that_says_nothing(self):
        with old_files(False):
            for i, p in enumerate(make_whole(self.dir, 10, kinds=('docx', 'jpg', 'pdf'))):
                new = os.path.join(self.dir, f'{i * 7919:08x}')
                with open(new, 'wb') as f:
                    f.write(random.Random(i).randbytes(20000))
                self.det.written(new)
                os.remove(p)
                self.det.removed(p)
                self.wait(2)
                self.wait(300)
        self.assertEqual(len(self.alarms), 1)

    def test_renamed_to_bak_and_then_damaged(self):
        with old_files():
            for p in make_whole(self.dir, 10):
                os.replace(p, p + '.bak')
                self.det.renamed(p, p + '.bak')
                rewrite(p + '.bak', scramble)
                self.det.written(p + '.bak')
        self.assertEqual(len(self.alarms), 1)

    def test_cloud_only_files_are_not_read(self):
        p = make_whole(self.dir, 1)[0]
        st = mock.Mock(st_file_attributes=0x400000, st_birthtime=0)
        with mock.patch.object(R.os, 'stat', return_value=st), mock.patch.object(R, 'open_shared') as opened, \
                mock.patch.object(self.det, 'read') as read:
            self.assertEqual(self.det._inside(p), '')
        opened.assert_not_called()
        read.assert_not_called()

    def test_reading_does_not_get_in_the_way(self):
        p = make_whole(self.dir, 1)[0]
        with R.open_shared(p) as f:
            f.read(10)
            os.replace(p, p + '.new')
            os.remove(p + '.new')
        self.assertIsNone(R.open_shared(p))

    def test_the_lists_stay_small(self):
        with mock.patch.object(R, 'LATER_MAX', 50):
            for i in range(300):
                self.det.removed(os.path.join(self.dir, f'a{i}.jpg'))
                self.det.written(os.path.join(self.dir, f'b{i}.jpg'))
                self.det.written(os.path.join(self.dir, f'c{i}'))
                self.det.written(os.path.join(self.dir, f'd{i}.jpg.zzz'))
        for box in (self.det.gone, self.det.later, self.det.fresh, self.det.copies):
            self.assertLessEqual(len(box), 51)


class OrdinaryWorkOverTime(unittest.TestCase):
    """What people and their programs do to files that have been there for long. None of it may raise the alarm."""

    def setUp(self):
        self.dir = _env.work_dir('ransom-ok2')
        self.alarms, self.clock = [], Clock()
        self.det = R.Detector(lambda *a: self.alarms.append(a), clock=self.clock)
        p = old_files()
        p.start()
        self.addCleanup(p.stop)

    def done(self, seconds=5):
        for _ in range(3):
            self.clock.t += seconds
            self.det.look_inside(30)
        self.assertEqual(self.alarms, [])
        self.assertEqual(self.det.damaged, {})

    def test_saving_old_files_again(self):
        for p in make_whole(self.dir, 60):
            self.det.written(p)
        self.done()

    def test_files_cut_short_by_a_full_disk(self):
        for p in make_whole(self.dir, 40):
            rewrite(p, lambda b, rnd: b[:len(b) // 2])
            self.det.written(p)
        self.done()

    def test_packing_and_encrypting_files_oneself(self):
        for i, p in enumerate(make_whole(self.dir, 60)):
            new = p + ('.gpg', '.7z', '.gz', '.age')[i % 4]
            with open(new, 'wb') as f:
                f.write((b"7z\xbc\xaf'\x1c" if new.endswith('.7z') else b'') + random.Random(i).randbytes(20000))
            self.det.written(new)
            os.remove(p)
            self.det.removed(p)
        self.done()

    def test_keeping_an_earlier_version(self):
        for p in make_whole(self.dir, 60):
            os.replace(p, p + '.bak')
            self.det.renamed(p, p + '.bak')
            self.det.written(p + '.bak')
        self.done()

    def test_deleting_pictures_while_a_program_writes_packed_files(self):
        for i, p in enumerate(make_whole(self.dir, 60, kinds=('jpg', 'png'))):
            os.remove(p)
            self.det.removed(p)
            new = os.path.join(self.dir, f'cache_{i}')
            with open(new, 'wb') as f:
                f.write((b'\x1f\x8b', b'\x28\xb5\x2f\xfd', b'SQLite format 3\0')[i % 3] + random.Random(i).randbytes(9000))
            self.det.written(new)
        self.done()

    def test_a_game_that_keeps_scrambled_saves_as_json(self):
        for i in range(40):
            p = os.path.join(self.dir, f'save{i}.json')
            with open(p, 'wb') as f:
                f.write(random.Random(i).randbytes(9000))
            self.det.written(p)
            self.clock.t += 60
            self.det.look_inside()
        self.assertEqual(self.alarms, [])

    def test_a_program_replaces_its_own_text_files(self):
        for i, p in enumerate(make_whole(self.dir, 40, kinds=('txt',))):
            os.remove(p)
            self.det.removed(p)
            new = os.path.join(self.dir, f'store{i}.dat')
            with open(new, 'wb') as f:
                f.write(random.Random(i).randbytes(9000))
            self.det.written(new)
        self.done()


class Helpers(unittest.TestCase):
    def test_added_ending(self):
        self.assertTrue(R.added_ending('a.docx', 'a.docx.wncry'))
        self.assertTrue(R.added_ending('a.jpg', 'a.jpg.[id-1234].[contact].crypt'))
        self.assertFalse(R.added_ending('a.docx', 'b.docx'))
        self.assertFalse(R.added_ending('a.tmp', 'a.tmp.bak'))              # not a personal file type
        self.assertFalse(R.added_ending('a.docx', 'a.docx'))

    def test_original_of(self):
        for name, want in (('a.jpg.locked', 'a.jpg'), ('a.b.docx.[id-1].[x@y].crypt', 'a.b.docx'), ('a.jpg', ''), ('a.locked', ''),
                           ('a.jpg.gpg', ''), ('a.docx.pdf', ''), ('notes', '')):
            self.assertEqual(R.original_of(os.path.join('d', name)), os.path.join('d', want) if want else '', name)

    def test_parse_notify(self):
        import protect as P

        def rec(action, name, last=False):
            n = name.encode('utf-16-le')
            size = (12 + len(n) + 3) & ~3
            return struct.pack('<III', 0 if last else size, action, len(n)) + n + b'\x00' * (size - 12 - len(n))
        raw = rec(4, 'a.docx') + rec(5, 'a.docx.locked') + rec(3, 'sub\\b.jpg', last=True)
        self.assertEqual(P.parse_notify(raw, 'C:\\root'),
                         [(4, 'C:\\root\\a.docx'), (5, 'C:\\root\\a.docx.locked'), (3, 'C:\\root\\sub\\b.jpg')])


@unittest.skipUnless(os.name == 'nt', 'uses the Windows folder-change events')
class EndToEnd(unittest.TestCase):
    """G4: the simulated encryptor is flagged within 3 seconds, through the real Windows folder events."""

    def test_real_watch_flags_the_simulator(self):
        import protect as P
        d = _env.work_dir('ransom-e2e')
        files = make_files(d, 15)
        alarms = []
        rw = P.RansomWatch(alarms)
        try:
            rw.sync([d])
            for w in rw.watchers.values():
                w.ready.wait(5)
            time.sleep(0.2)
            start = time.monotonic()
            simulate_encryptor(files, rename_to='.locked')
            while not alarms and time.monotonic() - start < 3:
                time.sleep(0.05)
        finally:
            rw.stop()
        self.assertTrue(alarms, 'the simulated encryptor was not flagged within 3 seconds')

    def watched(self, act):
        import protect as P
        d = _env.work_dir('ransom-e2e')
        files = make_whole(d, 15)
        m = P.Monitor({}, lambda ev: said.append(ev))
        said = []
        with old_files(), mock.patch.object(R, 'personal_folders', return_value=[d]):
            try:
                m.poll_ransom()
                for w in m.ransom.watchers.values():
                    w.ready.wait(5)
                time.sleep(0.2)
                act(files)
                end = time.monotonic() + 6
                while not said and time.monotonic() < end:
                    time.sleep(0.2)
                    m.poll_ransom()                             # as the monitor does every 2 s
            finally:
                m.ransom.stop()
        return said

    def test_partial_damage_through_the_monitor(self):
        said = self.watched(lambda files: [rewrite(p, TF.after_start) for p in files])
        self.assertTrue(said and 'POSSIBLE RANSOMWARE' in str(said[0]), said)

    def test_encrypted_copies_through_the_monitor(self):
        def act(files):
            for p in files:
                with open(p + '.locked', 'wb') as f:
                    f.write(random.Random(1).randbytes(20000))
                os.remove(p)
        said = self.watched(act)
        self.assertTrue(said and 'POSSIBLE RANSOMWARE' in str(said[0]), said)

    def test_how_old_a_file_is(self):
        import ctypes
        from ctypes import wintypes
        p = make_files(_env.work_dir('ransom-age'), 1)[0]
        self.assertFalse(R.Detector._old(p))
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        h = wintypes.HANDLE(k.CreateFileW(p, 0x100, 7, None, 3, 0, None))
        t = int((time.time() - 3 * 86400 + 11644473600) * 1e7)
        self.assertTrue(k.SetFileTime(h, ctypes.byref(wintypes.FILETIME(t & 0xFFFFFFFF, t >> 32)), None, None))
        k.CloseHandle(h)
        self.assertTrue(R.Detector._old(p))
        simulate_encryptor([p])
        self.assertTrue(R.Detector._old(p), 'overwriting a file does not make it new')
        self.assertFalse(R.Detector._old(p + '.missing'))


if __name__ == '__main__':
    unittest.main()

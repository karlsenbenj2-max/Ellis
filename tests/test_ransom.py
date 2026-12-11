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

from tests import _env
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

    def test_slow_trickle_is_not_a_burst(self):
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


class Helpers(unittest.TestCase):
    def test_added_ending(self):
        self.assertTrue(R.added_ending('a.docx', 'a.docx.wncry'))
        self.assertTrue(R.added_ending('a.jpg', 'a.jpg.[id-1234].[contact].crypt'))
        self.assertFalse(R.added_ending('a.docx', 'b.docx'))
        self.assertFalse(R.added_ending('a.tmp', 'a.tmp.bak'))              # not a personal file type
        self.assertFalse(R.added_ending('a.docx', 'a.docx'))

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


if __name__ == '__main__':
    unittest.main()

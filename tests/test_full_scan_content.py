# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A Full scan goes by what a file starts with, not only by its name, and does not pass over folders that any program
can make. Harmless fixtures only: a file that starts with the two letters "MZ" is not a working program."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests import _env
import engine as E


class FullScanByContent(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='ellis-tests-')
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def put(self, rel, data):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(data)
        return p

    def names(self, mode):
        return sorted(os.path.relpath(p, self.d).replace('\\', '/') for p in E.iter_files(self.d, 99, mode))

    def test_program_named_as_a_picture_is_listed(self):
        self.put('photo.jpg', b'MZ' + b'\0' * 200)
        self.put('real.jpg', b'\xff\xd8\xff\xe0' + b'\0' * 200)
        self.put('notes.dat', b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F' + b'\0' * 100)
        self.assertEqual(self.names(True), [])                       # by name alone: none of them
        self.assertEqual(self.names(E.BY_CONTENT), ['notes.dat', 'photo.jpg'])

    def test_tiny_and_unreadable_files_are_passed_over(self):
        self.put('a.bin', b'MZ')
        self.assertEqual(self.names(E.BY_CONTENT), [])
        self.assertFalse(E.starts_like_program(os.path.join(self.d, 'missing.bin')))

    def test_full_scan_goes_into_folders_a_program_can_make(self):
        for folder in ('node_modules', '.git', '__pycache__'):
            self.put(folder + '/run.exe', b'MZ' + b'\0' * 200)
        self.assertEqual(self.names(True), [])                       # quick scans still skip them
        self.assertEqual(self.names(E.BY_CONTENT), ['.git/run.exe', '__pycache__/run.exe', 'node_modules/run.exe'])

    def test_windows_own_folders_are_still_skipped(self):
        self.put('WinSxS/x.exe', b'MZ' + b'\0' * 200)
        with mock.patch.dict(os.environ, {'SystemRoot': self.d}):       # only where Windows keeps it (test_review_engine)
            self.assertEqual(self.names(E.BY_CONTENT), [])

    def test_a_disguised_program_is_rated_as_a_program(self):
        p = self.put('photo.jpg', b'MZ' + b'\0' * 400)
        r = list(E.scan_files([p], {'defender': False, 'online': False}, total=1))[0]
        self.assertEqual(r['kind'], 'pe')
        self.assertGreaterEqual(r['score'], 20, r['reasons'])

    def test_full_scan_asks_for_content(self):
        import inspect, app
        self.assertIn('E.BY_CONTENT', inspect.getsource(app.Core))


if __name__ == '__main__':
    unittest.main()

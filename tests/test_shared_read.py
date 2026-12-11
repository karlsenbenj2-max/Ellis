# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis does not get in a program's way while it reads a file. Python's open() on Windows lets other programs read
and write the file but not rename, move or delete it, so a browser finishing a download or an installer replacing a
file could fail with "file in use" during a scan. The engine now opens files with delete sharing as well."""
import hashlib
import mmap
import os
import re
import unittest

from tests import _env
import engine as E

WINDOWS = os.name == 'nt'


class SharedRead(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('shared')
        self.path = os.path.join(self.dir, 'report.txt')
        self.moved = os.path.join(self.dir, 'report-moved.txt')
        self.data = b'Quarterly report. ' * 500
        with open(self.path, 'wb') as f:
            f.write(self.data)

    @unittest.skipUnless(WINDOWS, 'the sharing rules are a Windows matter')
    def test_plain_open_is_what_blocked_a_rename(self):
        with open(self.path, 'rb'):
            with self.assertRaises(PermissionError):
                os.rename(self.path, self.moved)

    def test_file_can_be_renamed_while_ellis_reads_it(self):
        with E.open_shared(self.path) as f:
            self.assertEqual(f.read(10), self.data[:10])
            os.rename(self.path, self.moved)
            self.assertEqual(f.read(), self.data[10:])           # and Ellis still reads the same file to the end
        self.assertTrue(os.path.exists(self.moved))

    def test_file_can_be_renamed_while_it_is_mapped(self):
        with E.open_shared(self.path) as f:
            m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                os.rename(self.path, self.moved)
                self.assertEqual(hashlib.sha256(m).hexdigest(), hashlib.sha256(self.data).hexdigest())
            finally:
                m.close()

    @unittest.skipUnless(WINDOWS, 'the sharing rules are a Windows matter')
    def test_file_can_be_deleted_while_ellis_reads_it(self):
        with E.open_shared(self.path) as f:
            os.remove(self.path)                                 # goes when Ellis closes it
            self.assertEqual(f.read(), self.data)
        self.assertFalse(os.path.exists(self.path))

    def test_errors_are_the_ones_the_scan_expects(self):
        with self.assertRaises(FileNotFoundError):
            E.open_shared(os.path.join(self.dir, 'gone.txt'))
        with self.assertRaises(OSError):
            E.open_shared(self.dir)                              # a folder

    def test_scan_reads_the_same_bytes_as_before(self):
        r = E.analyze_file(self.path)
        self.assertEqual(r['sha256'], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(r['size'], len(self.data))
        self.assertFalse(r['error'])

    def test_engine_opens_scanned_files_only_this_way(self):
        with open(os.path.join(_env.ROOT, 'engine.py'), encoding='utf-8') as f:
            src = f.read()
        body = src[:src.index('def open_shared(path):')] + src[src.index('_usn_api = []'):]
        self.assertEqual(re.findall(r"(?<![\w.])open\(path, 'rb'\)", body), [])     # only open_shared itself may
        self.assertGreaterEqual(body.count('open_shared(path)'), 5)


if __name__ == '__main__':
    unittest.main()

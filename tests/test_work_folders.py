# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The copy of an archive that Windows' tar.exe has to read lies in a folder of its own in Ellis's data folder. When Ellis is
ended or the PC goes off in the middle of a scan, nobody deletes it. The next start does (engine.clear_work_folders), and
leaves alone what is in use."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import engine as E

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAKE = ('import sys, engine as E\nd = E.work_folder()\nopen(d + "/packed.bin", "wb").write(b"x" * 1000)\n'
        'print(d, flush=True)\nsys.stdin.read()\n')


class WorkFolders(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='ellis-work-')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        p = mock.patch.object(E, 'APP_DIR', self.dir)
        p.start()
        self.addCleanup(p.stop)

    def make(self, name, age=0):
        d = os.path.join(self.dir, name)
        os.mkdir(d)
        with open(os.path.join(d, 'packed.bin'), 'wb') as f:
            f.write(b'x')
        os.utime(d, (time.time() - age,) * 2)
        return d

    def other(self):
        p = subprocess.Popen([sys.executable, '-c', MAKE], cwd=HERE, env=dict(os.environ, ELLIS_DATA_DIR=self.dir),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p, p.stdout.readline().strip()

    def test_one_that_was_cut_off_is_deleted_and_one_at_work_is_not(self):
        p, d = self.other()
        self.assertTrue(os.path.isfile(os.path.join(d, 'packed.bin')))
        self.assertEqual(E.clear_work_folders(), 0)
        self.assertTrue(os.path.isfile(os.path.join(d, 'packed.bin')))
        p.kill()
        p.wait()
        self.assertEqual(E.clear_work_folders(), 1)
        self.assertFalse(os.path.exists(d))

    def test_its_own_stay(self):
        d = E.work_folder()
        self.assertEqual(E.clear_work_folders(), 0)
        self.assertTrue(os.path.isdir(d))

    @unittest.skipUnless(os.name == 'nt', 'the time a process started is asked on Windows only')
    def test_the_number_of_the_process_may_have_a_new_owner(self):
        p, _ = self.other()
        old = self.make(f'unpack-{p.pid}-abcd1234', age=3600)       # made an hour before the process that has the number now
        self.assertEqual(E.clear_work_folders(), 1)
        self.assertFalse(os.path.exists(old))

    def test_those_of_earlier_versions_go_after_a_day(self):
        old, new = self.make('unpack-abcd_123', age=90000), self.make('unpack-abcd_124', age=3600)
        self.assertEqual(E.clear_work_folders(), 1)
        self.assertEqual((os.path.exists(old), os.path.exists(new)), (False, True))

    def test_nothing_else_is_touched(self):
        for n in ('unpack-', 'unpack-my own folder', 'unpacked', 'quarantine', 'unpack-1-a-b', 'unpack-abcd123'):
            self.make(n, age=900000)
        with open(os.path.join(self.dir, 'unpack-abcd1234'), 'wb'):
            pass                                                    # a file, not a folder
        os.utime(os.path.join(self.dir, 'unpack-abcd1234'), (1, 1))
        before = sorted(os.listdir(self.dir))
        self.assertEqual(E.clear_work_folders(), 0)
        self.assertEqual(sorted(os.listdir(self.dir)), before)

    def test_no_data_folder_is_no_error(self):
        with mock.patch.object(E, 'APP_DIR', os.path.join(self.dir, 'none')):
            self.assertEqual(E.clear_work_folders(), 0)

    @unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
    def test_the_app_does_it_when_it_starts(self):
        import app as A
        c = A.Core.__new__(A.Core)
        c.auto_stop = mock.MagicMock()
        c.auto_stop.wait.return_value = True
        old = self.make('unpack-abcd_123', age=90000)
        c._watchdog()
        self.assertFalse(os.path.exists(old))


if __name__ == '__main__':
    unittest.main()

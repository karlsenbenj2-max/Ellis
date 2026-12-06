# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""An upgrade either completes or leaves the installed version exactly as it was. Temporary folders only; Setup itself
is never run."""
import importlib.util
import os
import sys
import unittest
from unittest import mock

from tests import _env

INST = os.path.join(_env.ROOT, 'installer')
if INST not in sys.path:
    sys.path.insert(0, INST)
import pcommon as C  # noqa: E402

_spec = importlib.util.spec_from_file_location('ellis_setup', os.path.join(INST, 'setup.py'))
SETUP = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SETUP)


def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            with open(p, 'rb') as fh:
                out[os.path.relpath(p, root)] = fh.read()
    return out


def make(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(data)


OLD = {'Ellis.exe': b'old exe', 'uninstall.exe': b'old un', os.path.join('_internal', 'a.dll'): b'old a',
       os.path.join('licenses', 'x.txt'): b'old lic',
       'installed-files.txt': '# Ellis 1.0.0/Ellis.exe/uninstall.exe/_internal|a.dll/licenses|x.txt/..|outside.txt/'
       .replace('/', chr(10)).replace('|', chr(92)).encode()}
NEW = {'Ellis.exe': b'new exe', 'uninstall.exe': b'new un', os.path.join('_internal', 'b.dll'): b'new b'}


class Swap(unittest.TestCase):
    def setUp(self):
        self.top = _env.work_dir('install')
        self.folder = os.path.join(self.top, 'Ellis')
        self.staging = os.path.join(self.folder, C.STAGING)
        make(self.folder, OLD)
        make(self.staging, NEW)
        make(self.top, {'outside.txt': b'not ours'})
        make(self.folder, {'my notes.txt': b'kept'})                  # not in the file list: never touched
        p = mock.patch.object(C, 'log')
        p.start()
        self.addCleanup(p.stop)

    def test_upgrade_replaces_the_old_version(self):
        SETUP.swap_in(self.folder, self.staging)
        os.rmdir(self.staging)
        self.assertEqual(tree(self.folder), dict(NEW, **{'my notes.txt': b'kept'}))
        self.assertEqual(tree(self.top)['outside.txt'], b'not ours')

    def fail_on(self, match):
        real = os.replace

        def replace(src, dst):
            if match(src, dst):
                raise PermissionError(13, 'in use', src)
            return real(src, dst)
        return mock.patch.object(SETUP.os, 'replace', side_effect=replace), mock.patch.object(SETUP.time, 'sleep')

    def check_unchanged(self, match):
        before = tree(self.folder)
        a, b = self.fail_on(match)
        with a, b, self.assertRaises(PermissionError):
            SETUP.swap_in(self.folder, self.staging)
        self.assertEqual(tree(self.folder), before)                  # old version whole, new one still in staging
        self.assertFalse(os.path.exists(os.path.join(self.folder, C.OLD_FILES)))

    def test_old_file_in_use_changes_nothing(self):
        self.check_unchanged(lambda s, d: os.path.basename(s) == '_internal' and C.OLD_FILES in d)

    def test_old_exe_in_use_changes_nothing(self):
        self.check_unchanged(lambda s, d: os.path.basename(s) == 'Ellis.exe' and C.OLD_FILES in d)

    def test_failure_while_placing_new_files_rolls_back(self):
        self.check_unchanged(lambda s, d: C.STAGING in s and os.path.basename(s) == 'uninstall.exe')

    def test_half_removed_install_can_be_repaired(self):
        os.remove(os.path.join(self.folder, 'Ellis.exe'))            # what the old Setup could leave behind
        self.assertIsNone(C.install_dir_problem(self.folder))
        SETUP.swap_in(self.folder, self.staging)
        self.assertEqual(tree(self.folder)['Ellis.exe'], b'new exe')

    def test_folder_of_other_files_is_still_refused(self):
        other = os.path.join(self.top, 'Other')
        make(other, {'thesis.docx': b'x'})
        self.assertIsNotNone(C.install_dir_problem(other))


if __name__ == '__main__':
    unittest.main()

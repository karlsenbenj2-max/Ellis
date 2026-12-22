# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Uninstalling Ellis lets every file that Gatekeeper stopped run again: nothing may stay locked with no way back.
Temporary folders only; the uninstaller itself is never run."""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from tests import _env

INST = os.path.join(_env.ROOT, 'installer')
if INST not in sys.path:
    sys.path.insert(0, INST)
import pcommon as C  # noqa: E402
import gatelock  # noqa: E402

_spec = importlib.util.spec_from_file_location('ellis_uninstall', os.path.join(INST, 'uninstall.py'))
UN = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(UN)


class ReleaseOnUninstall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ellis-gku-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.object(C, 'data_dir', lambda: self.tmp)
        p.start()
        self.addCleanup(p.stop)

    def make(self, name, lock=True):
        p = os.path.join(self.tmp, name)
        with open(p, 'wb') as f:
            f.write(b'MZ' + b'\0' * 64)
        if lock:
            self.assertEqual(gatelock.add(p), (True, ''))
        return p

    def write(self, locks):
        with open(os.path.join(self.tmp, 'gatekeeper.json'), 'w', encoding='utf-8') as f:
            json.dump({'locks': locks, 'held': []}, f)

    def test_listed_files_are_released(self):
        a, b, c = self.make('a.exe'), self.make('b.exe'), self.make('c.exe', lock=False)
        self.write({'1': {'path': a}, '2': {'path': b}, '3': {'path': c},
                    '4': {'path': os.path.join(self.tmp, 'gone.exe')}, '5': 'nonsense'})
        self.assertEqual(UN.release_gatekeeper(), (2, []))
        self.assertFalse(gatelock.has(a) or gatelock.has(b))

    def test_a_file_not_on_the_list_is_left_alone(self):
        other = self.make('other.exe')                  # the same entry, but not written down by Gatekeeper
        self.write({})
        self.assertEqual(UN.release_gatekeeper(), (0, []))
        self.assertTrue(gatelock.has(other))
        gatelock.remove(other)

    def test_no_list_is_fine_and_a_damaged_one_is_said(self):
        self.assertEqual(UN.release_gatekeeper(), (0, []))
        with open(os.path.join(self.tmp, 'gatekeeper.json'), 'w') as f:
            f.write('{not json')
        freed, left = UN.release_gatekeeper()
        self.assertEqual((freed, len(left)), (0, 1))
        self.assertIn('could not be read', left[0])


if __name__ == '__main__':
    unittest.main()

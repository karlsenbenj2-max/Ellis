# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Faults found in the third review of 1.7.7 around uninstalling, updating and quarantine. Scratch folders only; the files
that are blocked and freed here are small text files."""
import ctypes
import importlib.util
import json
import os
import unittest
from unittest import mock

from tests import _env

import app as A
import gatelock as GL
import protect as P
import updater as U


def host():
    spec = importlib.util.spec_from_file_location('ellis_uninstall_host', os.path.join(_env.ROOT, 'native', 'engine', 'uninstall_host.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.time = mock.Mock()                            # no waiting
    return m


class Release(unittest.TestCase):
    """What the uninstaller hears about the files Gatekeeper stopped from starting."""

    def setUp(self):
        self.d = _env.work_dir('release')
        self.list = os.path.join(self.d, 'gatekeeper.json')
        self.file = os.path.join(self.d, 'stopped.txt')
        with open(self.file, 'w') as f:
            f.write('harmless')
        self.assertTrue(GL.add(self.file)[0])
        self.addCleanup(GL.remove, self.file)
        self.h = host()

    def write(self, text, name=None):
        with open(name or self.list, 'w', encoding='utf-8') as f:
            f.write(text)

    def state(self):
        return json.dumps({'locks': {'k': {'path': self.file}}, 'held': [], 'allowed': {}}, indent=1)

    def test_a_whole_list(self):
        self.write(self.state())
        self.assertEqual(self.h.release_gatekeeper(self.d), {'freed': 1, 'stuck': [], 'unread': ''})
        self.assertFalse(GL.has(self.file))

    def test_a_damaged_list_still_frees_what_it_names(self):
        self.write(self.state()[:-8])
        r = self.h.release_gatekeeper(self.d)
        self.assertEqual((r['freed'], r['stuck']), (1, []))
        self.assertIn('damaged', r['unread'])
        self.assertFalse(GL.has(self.file))

    def test_a_list_that_was_put_aside(self):
        self.write(self.state(), self.list + '.changed-20261201-101010')
        self.assertEqual(self.h.release_gatekeeper(self.d), {'freed': 1, 'stuck': [], 'unread': ''})
        self.assertFalse(GL.has(self.file))

    def test_a_list_another_program_holds_open_is_not_an_empty_one(self):
        self.write(self.state())
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateFileW.restype = ctypes.c_void_p
        h = k32.CreateFileW(self.list, 0x80000000, 0, None, 3, 0, None)       # nobody else may read it
        try:
            r = self.h.release_gatekeeper(self.d)
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
        self.assertEqual((r['freed'], r['stuck']), (0, []))
        self.assertTrue(r['unread'])
        self.assertTrue(GL.has(self.file))

    def test_only_files_on_a_drive_are_taken_from_a_damaged_list(self):
        got = self.h.saved_paths('{"path": "C:\\\\a\\\\b.exe", "path": "\\\\\\\\pc\\\\x\\\\c.exe", "path": 5, "path": "x')
        self.assertEqual(got, {'C:\\a\\b.exe'})


class Update(unittest.TestCase):
    def setUp(self):
        for t, n, k in ((P, 'log_event', {}), (P, 'toast', {}), (A, 'FROZEN', {'new': True}),
                        (A.Core, 'UPDATE_DIR', {'new': _env.work_dir('upd')})):
            m = mock.patch.object(t, n, **k)
            setattr(self, n, m.start())
            self.addCleanup(m.stop)
        self.c = A.Core(smoke=True)
        self.c._save_state = lambda: None
        self.c.said = []
        self.c.notice = lambda level, text, **k: self.c.said.append((level, text))
        self.c.emit = lambda *a, **k: None
        self.c.update_info = {'ok': True, 'newer': True, 'latest': '99.0.0', 'sha256': 'x', 'can_install': True}

    def test_an_automatic_update_waits_for_a_scan_that_began_meanwhile(self):
        waited = []

        def download(*a, **k):
            self.c.scan_busy = True
            return 'setup.exe'

        def wait(s):
            waited.append(s)
            if len(waited) == 3:
                self.c.scan_busy = False
            return False
        with mock.patch.object(U, 'download', download), mock.patch.object(U, 'launch') as go, \
                mock.patch.object(self.c.auto_stop, 'wait', wait):
            go.side_effect = lambda *a: self.assertFalse(self.c.scan_busy)
            self.assertTrue(self.c.update_install(silent=True)['ok'])
        self.assertEqual((len(waited), go.call_count), (3, 1))

    def test_it_does_not_start_when_ellis_is_closing(self):
        def download(*a, **k):
            self.c.scan_busy = True
            return 'setup.exe'
        with mock.patch.object(U, 'download', download), mock.patch.object(U, 'launch') as go, \
                mock.patch.object(self.c.auto_stop, 'wait', return_value=True):
            self.assertFalse(self.c.update_install(silent=True)['ok'])
        go.assert_not_called()

    def test_an_automatic_update_that_failed_is_told_at_the_next_start(self):
        with mock.patch.object(U, 'download', return_value='setup.exe'), mock.patch.object(U, 'launch'):
            self.c.update_install(silent=True)
        self.assertEqual(self.c.state.get('update_started'), '99.0.0')
        self.c.tell_update_result()
        self.assertEqual(len(self.c.said), 1)
        self.assertIn('99.0.0 could not be installed', self.c.said[0][1])
        self.toast.assert_called_once()
        self.c.tell_update_result()                                 # once
        self.assertEqual(len(self.c.said), 1)

    def test_one_that_worked_is_not(self):
        self.c.state['update_started'] = A.VERSION
        self.c.tell_update_result()
        self.assertEqual(self.c.said, [])
        self.assertNotIn('update_started', self.c.state)

    def test_an_update_the_user_started_is_theirs_to_cancel(self):
        with mock.patch.object(U, 'download', return_value='setup.exe'), mock.patch.object(U, 'launch'):
            self.c.update_install()
        self.assertNotIn('update_started', self.c.state)


class Quarantine(unittest.TestCase):
    def test_files_past_the_limit_are_reported(self):
        c = A.Core(smoke=True)
        r = c.quarantine([f'x{i}' for i in range(1200)])
        self.assertEqual((len(r), len({x['id'] for x in r}), any(x['ok'] for x in r)), (1200, 1200, False))
        self.assertEqual(sum('at once' in x['info'] for x in r), 200)

    def test_a_folder_that_cannot_be_read_is_not_an_empty_quarantine(self):
        with mock.patch.object(P.os, 'listdir', side_effect=PermissionError(13, 'Access is denied')):
            with self.assertRaises(OSError):
                P.quarantine_list()
        with mock.patch.object(P.os, 'listdir', side_effect=FileNotFoundError(2, 'x')):
            self.assertEqual(P.quarantine_list(), [])


if __name__ == '__main__':
    unittest.main()

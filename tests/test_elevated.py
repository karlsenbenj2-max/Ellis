# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts Ellis runs as administrator must not write to, or delete from, anywhere an ordinary program controls.
Nothing here is run as administrator: scripts are inspected as text, and the one script that runs is a harmless
exit-code echo run as the ordinary user."""
import json
import os
import re
import unittest
from unittest import mock

from tests import _env
import elevate as V
import engine as E
import hardening as H
import tools as T
from tests.test_quarantine import get, put

WRITES = re.compile(r'\b(Set-Content|Add-Content|Out-File|Export-\w+|Copy-Item|Move-Item|New-Item\s+-ItemType\s+File)\b|[^-=]>\s*\$|>>', re.I)




def tools_obj(app_dir):
    cls = next(v for v in vars(T).values() if isinstance(v, type) and hasattr(v, '_restore_worker'))
    t = object.__new__(cls)
    import threading
    t.lock, t.app_dir, t.events = threading.RLock(), app_dir, []
    t.emit = lambda typ, **f: t.events.append((typ, f))
    return t


class Scripts(unittest.TestCase):
    def test_tool_scripts_touch_no_files(self):
        for name, s in (('restore', T.RESTORE_PS), ('offline', T.OFFLINE_PS)):
            self.assertIsNone(WRITES.search(s), name)
            self.assertNotIn('__RESULT__', s)
            self.assertNotIn('Remove-Item', s)
            self.assertNotIn('AppData', s)
        self.assertFalse(hasattr(T, 'admin_script'))

    def legacy(self):
        d = _env.work_dir('hard')
        with open(os.path.join(d, H.LEGACY_NAME), 'w', encoding='utf-8') as f:
            json.dump({'AsrIds': [], 'AsrActions': [], 'reg': [], 'DisableRealtimeMonitoring': True,
                       'EnableControlledFolderAccess': 0, 'PUAProtection': 0}, f)
        return d

    def test_hardening_scripts_never_touch_the_user_folder(self):
        d = self.legacy()
        self.assertIsNotNone(H.legacy_backup(d))
        # the old file backup is writable by any program, so it must not reach a script or count as a backup
        self.assertEqual(H.build_undo_script(d), H.build_undo_script(_env.work_dir('empty')))
        self.assertEqual(H._legacy_lines(d), ([], []))
        with mock.patch('winreg.OpenKey', side_effect=OSError):
            self.assertFalse(H.harden_backup_exists(d))
        scripts = [H.build_undo_script(d)]
        try:
            scripts.append(H.build_harden_script({hid: True for hid in H.HARDEN_ITEMS}, d))
        except TypeError:
            pass
        for s in scripts:
            self.assertNotIn(d, s)
            self.assertNotIn(os.path.basename(d), s)
            self.assertNotIn(H.LEGACY_NAME, s)
            for line in s.splitlines():
                if re.search(r'\bRemove-Item\b', line):
                    self.assertRegex(line, r"HKLM:|\$K\b", line)       # registry keys under HKLM only

    def test_legacy_backup_is_retired_by_ellis_not_deleted(self):
        d = self.legacy()
        before = get(os.path.join(d, H.LEGACY_NAME))
        self.assertTrue(H.retire_legacy_backup(d))
        self.assertFalse(os.path.exists(os.path.join(d, H.LEGACY_NAME)))
        self.assertEqual(get(os.path.join(d, H.LEGACY_DONE)), before)
        self.assertIsNone(H.legacy_backup(d))
        self.assertFalse(H.retire_legacy_backup(d))


class ExitCodes(unittest.TestCase):
    def test_exit_code_comes_back(self):
        self.assertEqual(V.run_as_admin('Stop-G 10', wait=60, verb='open'), ('done', 10))
        self.assertEqual(V.run_as_admin("$x = 1\nStop-G 0", wait=60, verb='open'), ('done', 0))
        self.assertEqual(V.run_as_admin("throw 'broken'", wait=60, verb='open'), ('done', 1))

    def run_worker(self, worker, ret):
        t = tools_obj(_env.work_dir('tools'))
        with mock.patch.object(T.V, 'run_as_admin', return_value=ret) as run:
            getattr(t, worker)()
        self.assertEqual(os.listdir(t.app_dir), [])                 # nothing is written for the script
        return t.events[-1][1], run

    def test_restore_point_results(self):
        for ret, state, ok in ((('done', 0), 'created', True), (('done', 10), 'limited', False),
                               (('done', 11), 'failed', False), (('done', 12), 'failed', False),
                               (('done', 1), 'failed', False), (('done', 3221225786), 'failed', False),
                               (('cancelled', None), 'cancelled', False), (('timeout', None), 'failed', False),
                               (('error', 'x'), 'failed', False), (('started', None), 'failed', False)):
            ev, run = self.run_worker('_restore_worker', ret)
            self.assertEqual((ev['state'], ev['ok']), (state, ok), ret)
            self.assertTrue(ev['message'] or ok, ret)
            self.assertIs(run.call_args[0][0], T.RESTORE_PS)

    def test_offline_scan_results(self):
        ev, run = self.run_worker('_offline_worker', ('done', 0))
        self.assertTrue(ev['ok'])
        for ret in (('done', 1), ('done', 5), ('timeout', None), ('started', None)):
            ev, run = self.run_worker('_offline_worker', ret)
            self.assertFalse(ev['ok'], ret)

    def test_old_result_files_are_cleared_as_the_user(self):
        t = tools_obj(_env.work_dir('tools'))
        d = os.path.join(t.app_dir, 'tools')
        os.makedirs(d)
        for n in ('restore-point.ps1', 'offline-scan-result.json', 'keep.txt'):
            open(os.path.join(d, n), 'w').close()
        t.drop_old_files()
        self.assertEqual(os.listdir(d), ['keep.txt'])


class CacheAndLists(unittest.TestCase):
    def test_swapped_file_with_same_size_and_time_is_checked_again(self):
        d = _env.work_dir('cache')
        a, b = os.path.join(d, 'a.bin'), os.path.join(d, 'b.bin')
        put(a, b'A' * 100)
        put(b, b'B' * 100)
        sa = os.stat(a)
        os.utime(b, ns=(sa.st_atime_ns, sa.st_mtime_ns))
        E.cache_put(a, sa, 'test', 'clean')
        self.assertEqual(E.cache_get(a, os.stat(a), 'test'), 'clean')
        os.remove(a)
        os.rename(b, a)                                              # a different file, same path, size and time
        sb = os.stat(a)
        self.assertEqual((sb.st_size, sb.st_mtime_ns), (sa.st_size, sa.st_mtime_ns))
        self.assertIsNone(E.cache_get(a, sb, 'test'))

    def test_oversized_zipped_list_is_refused(self):
        import io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('full.csv', b'0' * (3 * E.MB))
        with mock.patch.object(E, 'MB', 1024):                       # limit becomes 200 KB for the test
            with self.assertRaises(ValueError):
                E._intel_rows(buf.getvalue(), 'sha256')
        h = 'ab' * 32
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('full.csv', ('# c\n"x","' + h + '"\n').encode())
        self.assertIn(h, E._intel_rows(buf.getvalue(), 'sha256'))


if __name__ == '__main__':
    unittest.main()

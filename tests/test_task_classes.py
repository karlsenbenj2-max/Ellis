# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Drivers and scheduled tasks that start a part of a program (a COM class): Ellis finds the file behind them, stays quiet
about those of Windows and keeps warning about the rest. The registry and Windows' list of tasks are replaced here."""
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import syscheck as S

ONE, TWO = '{AF28889E-B0FD-494C-9FB0-D3B058A96B34}', '{F576B2F9-7850-4226-ADB0-E5993FED4F02}'
WINDOWS = 'MicrosoftWindows.Client.CBS_1000.26100.505.0_x64__cw5n1h2txyewy'
SYS32 = os.path.join(S.WINDIR, 'System32')
SIGNED = os.path.join(SYS32, 'shell32.dll')


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='classes-')
        self.addCleanup(shutil.rmtree, self.d, True)
        self.said, self.keys, self.values, self.results = [], {}, {}, {}
        for target, name, new in ((P, 'log_event', lambda *a: None), (P, 'history_add', lambda *a, **k: None),
                                  (P, 'toast', lambda *a, **k: None),
                                  (S, 'reg_subkeys', lambda hive, sub, flag=0: self.keys.get((hive, sub), [])),
                                  (S, 'reg_get', lambda hive, sub, name, default=None, flag=0: self.values.get((hive, sub), default)),
                                  (E, 'scan_files', self.scan)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def scan(self, paths, *a, **k):
        out = []
        for p in paths:
            r = E.file_result(p, 1)
            r.update({'level': 'low', 'signed_valid': True, 'verdict': 'fine'}, **self.results.get(p.lower(), {}))
            out.append(r)
        return out

    def cls(self, clsid, path, hive=None, how='InprocServer32'):
        hive = hive or S.HKLM
        self.keys.setdefault((hive, S._CLSID), []).append(clsid)
        self.values[hive, f'{S._CLSID}\\{clsid}\\{how}'] = path

    def packaged(self, clsid, *owners, hive=None):
        hive = hive or S.HKLM
        self.keys.setdefault((hive, S._PACKAGED), []).append(clsid)
        self.keys[hive, f'{S._PACKAGED}\\{clsid}'] = list(owners)

    def level(self, where, cmd):
        self.said.clear()
        P.Monitor(dict(P.DEFAULTS, notify=False), self.said.append).judge_entry('added', where, 'x', cmd)
        self.assertEqual(len(self.said), 1)
        return self.said[0]['level']

    def task(self, *classes, first=''):
        return self.level('Scheduled task', '; '.join([first] * bool(first) + [f'COM handler {c}' for c in classes]))


class Tasks(Base):
    def test_a_part_of_windows_is_no_warning(self):
        self.packaged(ONE, WINDOWS, WINDOWS.replace('505', '506'))
        self.assertEqual(self.task(ONE), 'info')

    def test_another_makers_package_is(self):
        for owners in ([], ['Some.App_1.0.0.0_x64__8wekyb3d8bbwe'], [WINDOWS, 'Some.App_1.0.0.0_x64__abcdefghjkmnp'],
                       ['cw5n1h2txyewy.App_1.0.0.0_x64__abcdefghjkmnp']):
            with self.subTest(owners=owners):
                self.keys.clear()
                self.packaged(ONE, *owners)
                self.assertEqual(self.task(ONE), 'medium')

    def test_the_users_own_registration_comes_first(self):
        self.packaged(ONE, WINDOWS)
        self.packaged(ONE, WINDOWS, hive=S.HKCU)
        self.assertEqual(self.task(ONE), 'medium')
        self.keys.clear()
        self.packaged(ONE, WINDOWS)
        self.cls(ONE.lower(), SIGNED, hive=S.HKCU)
        self.assertEqual(self.task(ONE), 'medium')

    def test_a_signed_library_of_windows_is_no_warning(self):
        for path in (SIGNED, r'%SystemRoot%\system32\shell32.dll', 'shell32.dll'):
            with self.subTest(path=path):
                self.cls(ONE, path)
                self.assertEqual(self.task(ONE), 'info')

    def test_what_runs_something_else_still_warns(self):
        for how, value in (('InprocServer32', 'mscoree.dll'), ('InprocServer32', os.path.join(SYS32, 'scrobj.dll')),
                           ('LocalServer32', os.path.join(SYS32, 'rundll32.exe') + ' x.dll,y'),
                           ('InprocServer32', os.path.join(self.d, 'part.dll')), ('InprocServer32', r'\\server\share\part.dll')):
            with self.subTest(value=value):
                self.values.clear()
                self.cls(ONE, value, how=how)
                self.assertEqual(self.task(ONE), 'medium')

    def test_a_bad_library_is_told_with_its_own_level(self):
        bad = os.path.join(self.d, 'bad.dll')
        open(bad, 'wb').close()
        self.results[bad.lower()] = {'level': 'critical', 'signed_valid': False, 'verdict': 'bad'}
        self.cls(ONE, bad, hive=S.HKCU)
        self.assertEqual(self.task(ONE), 'critical')
        self.assertEqual(self.said[0]['path'], bad)

    def test_one_part_of_windows_does_not_hide_the_rest(self):
        self.packaged(ONE, WINDOWS)
        self.assertEqual(self.task(ONE, TWO), 'medium')
        mine = os.path.join(self.d, 'mine.exe')
        open(mine, 'wb').close()
        self.results[mine.lower()] = {'signed_valid': False}
        self.assertEqual(self.task(ONE, first=mine), 'medium')
        self.assertEqual(self.said[0]['path'], mine)

    def test_a_missing_class_warns(self):
        self.assertEqual(self.task(ONE), 'medium')

    def tasks(self, actions):
        text = f'<Tasks>\n<!-- \\T -->\n<Task><Settings></Settings><Actions>{actions}</Actions></Task></Tasks>'
        with mock.patch.object(subprocess, 'run', return_value=types.SimpleNamespace(stdout=text.encode())):
            return S.scheduled_tasks()['\\T'][0]

    def test_every_action_is_listed(self):
        com = '<ComHandler><ClassId>%s</ClassId></ComHandler>'
        run = r'<Exec><Command>C:\a b\x.exe</Command><Arguments>/y</Arguments></Exec>'
        self.assertEqual(self.tasks(com % ONE), f'COM handler {ONE}')
        self.assertEqual(self.tasks(com % ONE + com % TWO), f'COM handler {ONE}; COM handler {TWO}')
        self.assertEqual(self.tasks(run + com % ONE), rf'C:\a b\x.exe /y; COM handler {ONE}')

    def test_a_program_called_com_cannot_pass_for_a_class(self):
        self.packaged(ONE, WINDOWS)
        cmd = self.tasks(f'<Exec><Command>COM</Command><Arguments>handler {ONE}</Arguments></Exec>')
        self.assertEqual(S.task_classes(cmd), '')
        self.assertEqual(self.level('Scheduled task', cmd), 'medium')


class Drivers(Base):
    def test_the_ways_windows_writes_a_driver(self):
        for cmd, want in ((r'\??\C:\Program Files (x86)\Common Files\Game Guard\guard.sys', r'C:\Program Files (x86)\Common Files\Game Guard\guard.sys'),
                          (r'\\?\C:\Program Files\x\a b.sys', r'C:\Program Files\x\a b.sys'),
                          (r'"\??\C:\Program Files\x\a b.sys"', r'C:\Program Files\x\a b.sys'),
                          (r'\SystemRoot\System32\drivers\null.sys', os.path.join(SYS32, r'drivers\null.sys')),
                          (r'System32\drivers\null.sys', os.path.join(SYS32, r'drivers\null.sys')),
                          (r'%SystemRoot%\System32\drivers\null.sys', os.path.join(SYS32, r'drivers\null.sys'))):
            with self.subTest(cmd=cmd):
                self.assertEqual([f.lower() for f in S.startup_files(cmd, 'Driver')], [want.lower()])
        for cmd in ('', r'\\server\share\x.sys', r'\??\UNC\server\share\x.sys'):
            self.assertEqual(S.startup_files(cmd, 'Driver'), [], cmd)

    def driver(self, path, **result):
        self.results[path.lower()] = result
        with mock.patch.object(P.os.path, 'isfile', return_value=True):
            return self.level('Driver', '\\??\\' + path)

    def test_a_signed_driver_is_noted_without_a_warning(self):
        self.assertEqual(self.driver(r'C:\Program Files\Game Guard\guard.sys'), 'info')
        self.assertEqual(self.said[0]['path'], r'C:\Program Files\Game Guard\guard.sys')

    def test_the_rest_warns(self):
        self.assertEqual(self.driver(r'C:\Program Files\Game Guard\guard.sys', signed_valid=False), 'medium')
        self.assertEqual(self.driver(r'C:\Program Files\Tool\RTCore64.sys'), 'medium')
        self.assertEqual(self.driver(r'C:\Program Files\Tool\harmless.sys', original_name='RTCore64.sys'), 'medium')
        self.assertEqual(self.driver(r'C:\Program Files\Game Guard\guard.sys', level='critical'), 'critical')
        self.assertEqual(self.driver(os.path.join(self.d, 'x.sys')), 'high')
        self.assertEqual(self.driver(os.path.join(self.d, 'cpuz162.sys')), 'medium')

    def test_a_driver_that_is_not_there_warns(self):
        self.assertEqual(self.level('Driver', r'\??\C:\Program Files\Not Here\x.sys'), 'medium')
        self.assertIn('not found', self.said[0]['detail'])

    def test_the_first_name_of_a_driver_is_kept_with_its_result(self):
        p = os.path.join(self.d, 'a.sys')
        with open(p, 'wb') as f:
            f.write(b'MZ')
        r = E.file_result(p, 2)
        r.update(kind='pe', original_name='RTCore64.sys', signed_valid=True, level='low', verdict='fine')
        E.remember_clean(r, os.stat(p), 'g')
        self.assertEqual(E.clean_result_cached(p, 'g')[0]['original_name'], 'RTCore64.sys')


if __name__ == '__main__':
    unittest.main()

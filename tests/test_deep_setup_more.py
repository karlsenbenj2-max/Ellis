# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Setup and the uninstaller, native and web: what they say afterwards is what happened, and nothing is left behind or
left switched off. Scratch folders only: the registry, the shortcuts and the hardening are stand-ins, no Setup, uninstaller
or Ellis is started, and the "programs" are small text files."""
import glob
import json
import os
import shutil
import subprocess
import sys
import unittest
import zipfile
from unittest import mock

from tests import _env
from tests.test_native_window import UNIT, dotnet

INST = os.path.join(_env.ROOT, 'installer')
if INST not in sys.path:
    sys.path.insert(0, INST)
import pcommon as C  # noqa: E402
import setup as SETUP  # noqa: E402
import uninstall as UN  # noqa: E402


def put(text, *parts):
    p = os.path.join(*parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(text)
    return p


def install(folder, version='1.0.0'):
    put('stand-in, not a program', folder, 'Ellis.exe')
    put(f'# Ellis {version} - files written by Setup.\nEllis.exe\n', folder, C.MANIFEST)
    return folder


def junction(link, to):
    import _winapi
    _winapi.CreateJunction(to, link)


class Scratch(unittest.TestCase):
    """The Windows parts Setup writes to, as plain values in this test."""

    def setUp(self):
        self.d = os.path.realpath(_env.work_dir('setup'))
        self.data = os.path.join(self.d, 'local', 'Ellis')
        self.apps, self.run, self.lnk, self.launched, self.running = {}, None, {}, [], []
        self.lnk_ok, self.stop_ok = True, True
        f = self.fake = {
            'data_dir': lambda: self.data, 'local_appdata': lambda: os.path.join(self.d, 'local'),
            'default_install_dir': lambda: os.path.join(self.d, 'Programs', 'Ellis'),
            'start_menu_lnk': lambda: os.path.join(self.d, 'Start', 'Ellis.lnk'),
            'desktop_lnk': lambda: os.path.join(self.d, 'Desktop', 'Ellis.lnk'),
            'install_dir_problem': lambda path: None, 'lock_down': lambda folder: True, 'old_install_folder': lambda: None,
            'read_uninstall_entry': lambda: dict(self.apps) or None,
            'write_uninstall_entry': lambda folder, kb: self.apps.update(InstallLocation=folder, DisplayVersion=C.VERSION),
            'delete_uninstall_entry': self.apps.clear, 'get_run_value': lambda name='Ellis': self.run,
            'set_run': lambda folder: setattr(self, 'run', f'"{os.path.join(folder, C.EXE_NAME)}" --tray'),
            'remove_run_if_ours': self.no_run, 'remove_explorer_menu_if_ours': lambda folder: 0,
            'remove_notification_sender': lambda: True, 'create_shortcuts': self.make_lnk,
            'remove_shortcuts_if_ours': self.no_lnk, 'log': lambda *a: None,
            'find_running': lambda folder, exe=C.EXE_NAME: [1] if C.norm(folder) in self.running else [],
            'terminate_running': self.stop, 'launch_detached': lambda args, cwd=None: self.launched.append(args[0]),
        }
        for name, fn in f.items():
            p = mock.patch.object(C, name, fn)
            p.start()
            self.addCleanup(p.stop)
        for name, fn in (('tripwire_files', lambda: []), ('hardening_info', lambda: None)):
            p = mock.patch.object(UN, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def no_run(self, folder):
        if self.run and C.norm(folder) in self.run.lower():
            self.run = None

    def make_lnk(self, folder, paths):
        for p in paths if self.lnk_ok else ():
            put(folder, p)
        return self.lnk_ok or not paths

    def no_lnk(self, folder, paths):
        for p in paths:
            if os.path.isfile(p):
                with open(p, encoding='utf-8') as f:
                    ours = f.read() == folder
                if ours:
                    os.remove(p)
        return []

    def stop(self, folder, exe=C.EXE_NAME, wait_ms=0):
        if self.stop_ok and C.norm(folder) in self.running:
            self.running.remove(C.norm(folder))
        return C.norm(folder) not in self.running

    def installer(self):
        z = os.path.join(self.d, 'payload.zip')
        with zipfile.ZipFile(z, 'w') as f:
            f.writestr('Ellis.exe', 'new stand-in')
            f.writestr('uninstall.exe', 'new stand-in')
        return SETUP.Installer(z)


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class Move(Scratch):
    """There is one Apps entry: an install into another folder used to leave the first copy with no way to remove it, and
    still starting with Windows."""

    def setUp(self):
        super().setUp()
        self.a, self.b = os.path.join(self.d, 'A', 'Ellis'), os.path.join(self.d, 'B', 'Ellis')
        self.assertTrue(self.installer().run(self.a, desktop=True, autostart=True))
        put('mine', self.a, 'my notes.txt')
        put('{}', self.data, 'settings.json')

    def test_the_earlier_copy_goes(self):
        self.running.append(C.norm(self.a))
        i = self.installer()
        self.assertTrue(i.run(self.b, autostart=False))
        self.assertEqual(os.listdir(self.a), ['my notes.txt'])
        self.assertEqual((self.apps['InstallLocation'], self.run, self.running), (self.b, None, []))
        self.assertTrue(os.path.isfile(os.path.join(self.b, 'Ellis.exe')))
        self.assertTrue(os.path.isfile(C.start_menu_lnk()))
        self.assertFalse(os.path.exists(C.desktop_lnk()))           # it led to the copy that is gone
        self.assertTrue(os.path.isfile(os.path.join(self.data, 'settings.json')))
        self.assertEqual(i.snapshot()['notes'], [])

    def test_one_that_cannot_be_closed_is_told_and_does_not_fail_the_install(self):
        self.running.append(C.norm(self.a))
        self.stop_ok = False
        i = self.installer()
        self.assertTrue(i.run(self.b))
        s = i.snapshot()
        self.assertEqual({t['key']: t['state'] for t in s['tasks']}['other'], 'bad')
        self.assertIn(self.a, s['notes'][0])
        self.assertIsNone(self.run)                                 # or it would start again with Windows
        self.assertFalse(os.path.exists(C.desktop_lnk()))

    def test_the_folder_page_says_it(self):
        self.running.append(C.norm(self.a))
        r = SETUP.Api(self.installer()).check(self.b)
        self.assertEqual((r['mode'], r['other'], r['other_version'], r['running']), ('install', self.a, C.VERSION, 1))

    def test_the_same_folder_by_another_name_is_not_a_second_copy(self):
        link = os.path.join(self.d, 'L')
        junction(link, os.path.join(self.d, 'A'))
        self.addCleanup(os.rmdir, link)
        self.assertTrue(self.installer().run(os.path.join(link, 'Ellis')))
        self.assertTrue(os.path.isfile(os.path.join(self.a, 'Ellis.exe')))

    def test_a_test_install_leaves_the_other_alone(self):
        self.assertTrue(self.installer().run(self.b, register=False))
        self.assertTrue(os.path.isfile(os.path.join(self.a, 'Ellis.exe')))
        self.assertEqual(self.apps['InstallLocation'], self.a)


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class WebSetup(Scratch):
    def test_an_older_setup_does_not_call_itself_an_upgrade(self):
        api = SETUP.Api(self.installer())
        for have, mode in (('99.0.0', 'downgrade'), ('1.0.10', 'upgrade'), (C.VERSION, 'repair')):
            f = install(os.path.join(self.d, have, 'Ellis'), have)
            self.assertEqual(api.check(f)['mode'], mode, have)

    def test_a_removed_start_menu_shortcut_is_not_offered_again(self):
        api = SETUP.Api(self.installer())
        self.assertTrue(api.info()['start_menu'])
        self.assertTrue(self.installer().run(C.default_install_dir()))
        self.assertTrue(api.info()['start_menu'])
        os.remove(C.start_menu_lnk())
        self.assertFalse(api.info()['start_menu'])

    def test_a_shortcut_that_failed_is_told(self):
        self.lnk_ok = False
        i = self.installer()
        self.assertTrue(i.run(C.default_install_dir()))
        self.assertIn('Ellis.exe', i.snapshot()['notes'][0])

    def test_after_a_failed_update_ellis_runs_again(self):
        f = install(C.default_install_dir())
        self.running.append(C.norm(f))
        i = self.installer()
        api = SETUP.Api(i)
        api._folder = f
        self.assertTrue(api.close_running(f)['ok'])
        with mock.patch.object(SETUP, 'swap_in', side_effect=PermissionError('held')):
            self.assertFalse(i.run(f))
        said = api.after_failure()
        self.assertIn('started it again', said)
        self.assertNotIn('not installed', said)
        api.start_again()
        self.assertEqual(self.launched, [os.path.join(f, 'Ellis.exe')])

    def test_one_that_could_not_be_closed_is_not_said_to_be_started_again(self):
        f = install(C.default_install_dir())
        self.running.append(C.norm(f))
        self.stop_ok = False
        i = self.installer()
        api = SETUP.Api(i)
        api._folder = f
        self.assertFalse(i.run(f))
        said = api.after_failure()
        self.assertIn('It is running.', said)
        self.assertNotIn('started it again', said)
        self.assertEqual(self.launched, [])

    def test_a_failed_first_install_starts_nothing(self):
        i = self.installer()
        api = SETUP.Api(i)
        api._folder = os.path.join(self.d, 'new')
        with mock.patch.object(SETUP, 'swap_in', side_effect=PermissionError('held')):
            self.assertFalse(i.run(api._folder))
        self.assertIn('Ellis was not installed.', api.after_failure())
        self.assertEqual(self.launched, [])


@unittest.skipUnless(os.name == 'nt', 'Windows only')
class WebUninstall(Scratch):
    def setUp(self):
        super().setUp()
        self.f = install(os.path.join(self.d, 'P', 'Ellis'))
        self.settings = put('{}', self.data, 'settings.json')
        p = mock.patch.object(UN.time, 'sleep', lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def remove(self, **kw):
        u = UN.Uninstaller(self.f)
        self.assertTrue(u.run(**{'delete_data': True, **kw}), u.p['error'])
        s = u.snapshot()
        return {t['key']: t['state'] for t in s['tasks']}, ' | '.join(f'{k}: {v}' for k, v in s['summary'])

    def test_everything_deleted(self):
        os.makedirs(os.path.join(self.data, 'Quarantine'))              # empty, as after the last file was restored
        tasks, said = self.remove()
        self.assertFalse(os.path.exists(self.data))
        self.assertEqual(tasks['data'], 'ok')
        self.assertIn('Your data: Deleted.', said)
        self.assertNotIn('except', said)

    def test_quarantined_files_that_were_not_ticked_stay(self):
        q = put('x', self.data, 'Quarantine', 'q1', 'payload.bin')
        _, said = self.remove()
        self.assertTrue(os.path.isfile(q))
        self.assertIn(f'except what is left in {self.data}: Quarantine.', said)
        self.assertIn('Kept, 1 file(s)', said)

    def test_a_file_in_use_is_named(self):
        with open(self.settings):
            tasks, said = self.remove()
        self.assertTrue(os.path.isfile(self.settings))
        self.assertEqual(tasks['data'], 'bad')
        self.assertIn('Not deleted: settings.json', said)

    def test_a_data_folder_that_is_a_link_is_not_called_deleted(self):
        real = os.path.join(self.d, 'elsewhere')
        shutil.move(self.data, real)
        junction(self.data, real)
        self.addCleanup(os.rmdir, self.data)
        tasks, said = self.remove()
        self.assertTrue(os.path.isfile(os.path.join(real, 'settings.json')))
        self.assertEqual(tasks['data'], 'bad')
        self.assertIn('is a link', said)
        self.assertNotIn('Your data: Deleted', said)

    def test_a_link_in_the_data_folder_goes_and_its_files_stay(self):
        real = os.path.dirname(put('x', self.d, 'elsewhere', 'payload.bin'))
        junction(os.path.join(self.data, 'Quarantine'), real)
        tasks, said = self.remove(delete_quarantine=True)
        self.assertEqual(os.listdir(real), ['payload.bin'])
        self.assertEqual(tasks['data'], 'bad')
        self.assertIn('Quarantine was a link', said)

    def test_the_list_of_blocked_files_stays_while_one_is_blocked(self):
        for text, stuck in (('{not json', None), (json.dumps({'locks': {}}), (0, ['D:\\x.exe']))):
            install(self.f)
            put(text, self.data, 'gatekeeper.json')
            put('{}', self.data, 'settings.json')
            with mock.patch.object(UN, 'release_gatekeeper', (lambda: stuck) if stuck else UN.release_gatekeeper):
                tasks, said = self.remove()
            self.assertEqual(os.listdir(self.data), ['gatekeeper.json'])
            self.assertEqual(tasks['trip'], 'bad')
            self.assertIn('install Ellis again and unblock them', said)

    def test_the_hardening_text_names_no_script_that_is_not_there(self):
        info = {'backup': True, 'script': True, 'folder': os.path.join(self.data, 'hardening')}
        for undo, rc, want in ((False, None, 'Still in place'), (True, 1223, 'permission was not given'),
                               (True, 3, 'did not finish (code 3)'), (True, 0, 'Undone. Restart')):
            install(self.f)
            with mock.patch.object(UN, 'hardening_info', lambda: dict(info)), mock.patch.object(UN, 'undo_hardening', lambda folder: rc):
                _, said = self.remove(delete_data=False, undo_hard=undo)
            self.assertIn(want, said)
            self.assertNotIn('undo script', said)
            self.assertEqual('install Ellis again' in said, rc != 0)
            self.assertEqual('permission' in said, rc == 1223)


class Pages(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'needs node')
    def test_every_script_of_the_windows_can_be_read(self):
        files = glob.glob(os.path.join(INST, 'wizard', '*.js')) + glob.glob(os.path.join(_env.ROOT, 'ui', '*.js'))
        self.assertGreater(len(files), 3)
        for f in files:
            r = subprocess.run([shutil.which('node'), '--check', f], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr[:500])

    def test_a_kind_of_install_has_its_words_everywhere(self):
        with open(os.path.join(INST, 'wizard', 'setup.js'), encoding='utf-8') as f:
            js = f.read()
        self.assertEqual(js.count("upgrade: '"), js.count('downgrade: '))

    def test_an_update_keeps_the_choice_about_the_start_menu(self):
        with open(os.path.join(_env.ROOT, 'native', 'EllisNative', 'Setup', 'SetupMain.cs'), encoding='utf-8') as f:
            main = f.read()
        kept = main[main.index('// keep what the install already has'):main.index('bool ok = inst.Run(')]
        self.assertIn('startMenu &= File.Exists(Inst.StartMenuLnk())', kept)


@unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
class NativeSetup(unittest.TestCase):
    def test_setup_and_the_uninstaller(self):
        d = os.path.realpath(_env.work_dir('native-setup'))         # %TEMP% can be a short 8.3 name; Setup writes full names
        env = dict(os.environ, ELLIS_DATA_DIR=os.path.join(d, 'data'), DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        os.makedirs(env['ELLIS_DATA_DIR'])
        b = subprocess.run([dotnet(), 'build', os.path.join(UNIT, 'UnitTests.csproj'), '-c', 'Debug', '--nologo', '-v', 'q'],
                           capture_output=True, text=True, env=env, timeout=600)
        self.assertEqual(b.returncode, 0, b.stdout[-4000:] + b.stderr[-2000:])
        dll = os.path.join(UNIT, 'bin', 'Debug', 'net10.0-windows', 'UnitTests.dll')
        p = subprocess.run([dotnet(), dll, sys.executable, os.path.join(UNIT, 'fake_engine.py'), d, 'setup'],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', env=env, timeout=300)
        bad = [x for x in p.stdout.splitlines() if x.startswith('FAIL')]
        self.assertEqual(bad, [], p.stdout + p.stderr[-3000:])
        self.assertIn('ALL PASSED', p.stdout, p.stdout + p.stderr[-3000:])


if __name__ == '__main__':
    unittest.main()

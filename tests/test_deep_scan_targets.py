# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a scan covers, and "Scan with Ellis" from File Explorer (found in the deep review of 1.7.9, 2026-12-24): folders
a scan never opened without saying so, drives and files from Explorer that were dropped, Stop that did nothing while
files were listed, and programs started from Ellis that kept its low priority. The files are harmless ones made here."""
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from tests import _env
import app as A
import engine as E
import syscheck as S
from tests.test_review_results import Base, put


def text_of(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def wait_for(what, limit=20):
    end = time.monotonic() + limit
    while not what() and time.monotonic() < end:
        time.sleep(0.02)
    return what()


class MovedFolders(Base):
    def test_a_moved_folder_is_in_the_quick_scan(self):
        home, other = _env.work_dir('home'), _env.work_dir('other')
        want = [put(other, n, n + '.bat') for n in ('Downloads', 'Desktop', 'Documents')]
        want.append(put(home, 'Downloads', 'old.bat'))
        want.append(put(other, 'Desktop', 'a', 'b', 'c', 'd', 'e', 'deep.bat'))
        note = put(other, 'Documents', 'note.txt')
        self.patch(E, 'HOME', home)
        self.patch(E, 'personal_dirs', lambda *names: [p for n in names for r in (home, other)
                                                       if os.path.isdir(p := os.path.join(r, n))])
        targets = [t for t in A.quick_targets({}) if t[0].startswith((home, other))]
        got = list(A.gather(targets))
        self.assertEqual(sorted(got), sorted(want))             # each once
        self.assertNotIn(note, got)                             # Documents: only the file types that can carry an attack

    def test_folders_in_the_usual_place(self):
        home = _env.work_dir('home')
        for n in ('Downloads', 'Desktop'):
            os.makedirs(os.path.join(home, n))
        self.patch(E, 'HOME', home)
        got = [t for t in A.quick_targets({}) if t[0].startswith(home)]
        down, desk = os.path.join(home, 'Downloads'), os.path.join(home, 'Desktop')
        self.assertEqual(got, [(down, 3, False), (desk, 2, False), (down, A.DEEP, True), (desk, A.DEEP, True)])

    def test_full_scan_says_which_drives(self):
        for parts in (('ui', 'app.js'), ('ui', 'index.html'), ('README.md',), ('native', 'EllisNative', 'Core', 'Actions.cs'),
                      ('native', 'EllisNative', 'Views', 'ScanView.cs'), ('native', 'EllisNative', 'Views', 'SettingsRoutines.cs')):
            t = text_of(*parts)
            self.assertNotRegex(t, r'(?i)\bevery drive\b', parts)
            self.assertIn('very internal and USB drive', t, parts)
        with mock.patch.object(A.ctypes, 'windll') as w:
            w.kernel32.GetLogicalDrives.return_value = 0b111100
            w.kernel32.GetDriveTypeW.side_effect = [3, 5, 4, 2]          # fixed, disc or mounted image, network, USB
            self.assertEqual(A.drives(), ['C:\\', 'F:\\'])


class StopWhileListing(Base):
    def setUp(self):
        self.d = _env.work_dir('photos')
        for i in range(400):
            with open(os.path.join(self.d, f'{i}.jpg'), 'wb') as f:
                f.write(b'\xff\xd8\xff' + bytes(100))

    def test_stop(self):
        opened, cancel = [], threading.Event()

        def look(p):
            opened.append(p)
            if len(opened) == 100:
                cancel.set()
            return False
        self.patch(E, 'starts_like_program', look)
        self.patch(E, 'stream_hides_program', lambda p: False)
        self.assertEqual(list(A.gather([(self.d, 99, E.BY_CONTENT), (self.d, 99, E.BY_CONTENT)], cancel)), [])
        self.assertLess(len(opened), 140)

    def test_pause_and_the_folder_on_the_screen(self):
        c = self.core()
        seen = []
        c._scan_gate = lambda cancel: seen.append(1)
        self.patch(A, 'drives', lambda: [self.d])
        with mock.patch.dict(c.settings, defender=False, online=False):
            c.start_scan('full')
            self.assertTrue(wait_for(lambda: any(t == 'scan_done' for t, _ in c.events)))
        self.assertTrue(seen)                                   # the gate is where a paused scan waits
        self.assertIn('Listing files: ' + self.d, [e['path'] for t, e in c.events if t == 'scan_progress'])

    def test_a_listing_without_a_tick_is_as_before(self):
        self.assertEqual(len(list(E.iter_files(self.d))), 400)
        self.assertEqual(list(E.iter_files(self.d, tick=lambda folder: True)), [])


class StartUpEntries(Base):
    def paths(self, where, cmd):
        self.patch(S, 'autostart_entries', lambda include_tasks=True: {'x': (where, 'x', cmd)})
        return A.startup_target_paths()

    def test_every_program_of_an_entry(self):
        d = _env.work_dir('start')
        a, b = put(d, 'a.exe', data=b'x'), put(d, 'b.exe', data=b'x')
        spaced = put(d, 'c, d; e.exe', data=b'x')
        for where, cmd, want in (
                ('Scheduled task', f'{a} -x; "{b}" /q', [a, b]), ('Scheduled task (hidden)', f'"{a}"; {b}', [a, b]),
                ('Scheduled task', f'"{spaced}" -x', [spaced]), ('Scheduled task', f'{a} -m "one; two"', [a]),
                ('Winlogon', f'{a},{b},', [a, b]), ('Winlogon (user)', f'"{a}", "{b}" -x', [a, b]),
                ('AppInit_DLLs (loads into every program)', f'{a} {b}', [a, b]),
                ('Windows Load/Run (user)', f'{a},"{b}"', [a, b]),
                ('HKCU Run', f'"{a}" "{b}"', [a, b]), ('HKCU Run', f'"{spaced}"', [spaced])):
            self.assertEqual(self.paths(where, cmd), want, (where, cmd))


    def test_long_entries_take_no_time(self):
        for unit in ('a', ' ', ',', '"', '; ', '" ', 'a,', '(', '\n', '\\'):
            for where in ('Scheduled task', 'Winlogon', 'AppInit_DLLs'):
                t0 = time.perf_counter()
                S.targets_of(where, unit * 200_000)
                self.assertLess(time.perf_counter() - t0, 3, (where, unit))


class FromExplorer(Base):
    def setUp(self):
        self.d = _env.work_dir('explorer')
        self.patch(A, 'REQ_DIR', os.path.join(self.d, 'requests'))

    def start(self):
        c = self.core()
        c.settings.update(defender=False, online=False, auto_quarantine=False)
        c.rules_agreed = lambda: True
        self.addCleanup(lambda: wait_for(lambda: not c.scan_busy))
        return c

    def ask(self, c, *paths, delay=0):
        A.queue_scan_request(list(paths))
        c.take_requests(delay)

    def of(self, c, kind):
        return [e for t, e in c.events if t == kind]

    def test_a_drive(self):
        """Explorer's "D:\\" reaches the program as D: and a quotation mark."""
        arg = subprocess.list2cmdline([sys.executable]) + ' -c "import sys; print(ascii(sys.argv[1]))" "C:\\"'
        got = subprocess.run(arg, capture_output=True, text=True, timeout=60).stdout.strip()
        self.assertEqual(got, repr('C:"'))
        for given, want in (('C:"', 'C:\\'), ('C:\\Windows"', 'C:\\Windows'), ('C:\\Windows', 'C:\\Windows')):
            A.queue_scan_request([given])
            self.assertEqual([os.path.normpath(p) for p in A.take_scan_requests()], [want])
        app = text_of('native', 'EllisNative', 'App.xaml.cs')
        self.assertRegex(app, r'Select\(WholePath\)')
        self.assertNotRegex(app, r'Select\(p => System\.IO\.Path\.GetFullPath\(p\)\)')

    def test_what_is_not_there_is_said(self):
        c = self.start()
        self.ask(c, os.path.join(self.d, 'gone.exe'))
        self.assertFalse(c.scan_busy)
        self.assertIn('gone.exe was not scanned', self.of(c, 'notice')[0]['text'])
        c.take_requests(0)                                      # another item's call took the request: nothing to say
        self.assertEqual(len(self.of(c, 'notice')), 1)

    def test_items_that_come_later_are_scanned_too(self):
        c = self.start()
        c.MORE_WAIT = 3                                         # also enough on a busy PC
        files = [put(self.d, f'f{i}.bat') for i in range(6)]
        real, hold = E.scan_files, threading.Event()

        def slow(*a, **k):
            hold.wait(20)
            yield from real(*a, **k)
        self.patch(E, 'scan_files', slow)
        self.ask(c, *files[:3])
        self.assertTrue(c.scan_busy)
        self.ask(c, files[3])
        self.ask(c, files[4], files[0])
        hold.set()
        time.sleep(0.4)
        A.queue_scan_request([files[5]])                        # this one comes when all others are done
        c.take_requests(0.2)
        self.assertTrue(wait_for(lambda: self.of(c, 'scan_done')))
        wait_for(lambda: not c.scan_busy)
        done = self.of(c, 'scan_done')
        self.assertEqual([(e['files'], e['scanned'], e['failed']) for e in done], [(6, 6, False)])
        self.assertEqual(len(self.of(c, 'scan_start')), 1)      # one scan: a second one would clear the first one's results
        self.assertEqual(self.of(c, 'notice'), [])
        self.assertEqual(c.state['last_scan']['label'], '7 items from File Explorer')
        self.assertIsNone(c.scan_more)

    def test_an_item_for_a_scan_that_runs_for_long_is_announced(self):
        c = self.start()
        c.scan_busy, c.scan_more, c.scan_cancel = True, [], threading.Event()
        for ago, said in ((3, 0), (600, 1)):                    # the same selection; a new choice, much later
            c.scan_more_at = time.monotonic() - ago
            self.ask(c, put(self.d, f'f{ago}.bat'))
            self.assertEqual((len(self.of(c, 'notice')), len(self.of(c, 'goto'))), (said, said))
        self.assertIn('f600.bat was added to the scan that is running', self.of(c, 'notice')[0]['text'])
        self.assertEqual(len(c.scan_more), 2)
        c.scan_busy = False

    def test_a_result_just_being_written_is_waited_for(self):
        c = self.start()
        f = put(self.d, 'f.bat')
        c.scan_busy, c.scan_more = True, False

        def end():
            time.sleep(0.3)
            with c.lock:
                c.scan_busy, c.scan_more = False, None
        threading.Thread(target=end, daemon=True).start()
        self.ask(c, f)
        self.assertTrue(wait_for(lambda: self.of(c, 'scan_done')))
        self.assertEqual(self.of(c, 'notice'), [])

    def test_another_scan_is_running(self):
        c = self.start()
        c.scan_busy, c.scan_cancel = True, threading.Event()
        files = [put(self.d, f'f{i}.bat') for i in range(7)]
        self.ask(c, *files)
        text = self.of(c, 'notice')[0]['text']
        self.assertIn('f0.bat, f1.bat, f2.bat, f3.bat, f4.bat and 2 more were not scanned', text)
        self.assertIn('already running', text)
        c.scan_more = []                                        # a scan from Explorer that was stopped takes nothing in
        c.scan_cancel.set()
        self.ask(c, files[0])
        self.assertIn('f0.bat was not scanned', self.of(c, 'notice')[1]['text'])
        c.scan_busy = False

    def test_stop_ends_the_wait_for_more(self):
        c = self.start()
        c.MORE_WAIT = 60
        self.ask(c, put(self.d, 'f.bat'))
        self.assertTrue(wait_for(lambda: self.of(c, 'scan_result') or self.of(c, 'scan_progress')))
        c.stop_scan()
        self.assertTrue(wait_for(lambda: self.of(c, 'scan_done'), 5))

    def test_one_window_for_several_starts(self):
        """The behaviour itself is tested in native/tests/unit (HandOver)."""
        app = text_of('native', 'EllisNative', 'App.xaml.cs')
        self.assertLess(app.index('!TakeWindow(WindowName + suffix)'), app.index('new MainWindow('))
        self.assertLess(app.index('Setup.SetupMain.IsUninstall(args)'), app.index('!TakeWindow(WindowName + suffix)'))
        # A window without an engine must not keep a new Ellis from starting. (While the engine is being started again it is not without one.)
        window = text_of('native', 'EllisNative', 'MainWindow.cs')
        ended = window[window.index('Task EngineEnded('):window.index('void GiveUp(')]
        self.assertIn('if (_quitting) { App.FreeWindow(); return; }', ended)
        self.assertEqual(ended.count('GiveUp(code); return;'), 2)           # no more tries, and a start that fails
        self.assertIn('App.FreeWindow();', window[window.index('void GiveUp('):][:400])


PROBE = '''import ctypes
k = ctypes.windll.kernel32
k.GetCurrentProcess.restype = ctypes.c_void_p
h = ctypes.c_void_p(k.GetCurrentProcess())
a, b = ctypes.c_size_t(), ctypes.c_size_t()
k.GetProcessAffinityMask(h, ctypes.byref(a), ctypes.byref(b))
print(k.GetPriorityClass(h), a.value == b.value)
'''
STARTER = '''import json, subprocess, sys
from unittest import mock
from tests import _env
import app as A
import updater
PROBE = sys.argv[1]
got = {}
def probe(*a, **k):
    return subprocess.run([sys.executable, '-I', '-c', PROBE], capture_output=True, text=True, timeout=60).stdout.strip()
def start(*a, **k):
    got[name] = real(*a, **k)
real = probe
c = A.Core(smoke=True)
c._save_state = lambda: None
c.update_info = {'newer': True, 'latest': '9.9.9', 'sha256': 'ab' * 32, 'page': updater.RELEASE_PAGE + '/x'}
api = A.Api(c)
A.be_gentle()
got['own'] = probe()
with mock.patch.object(A.os, 'startfile', start), mock.patch.object(updater, 'launch', start), \\
        mock.patch.object(updater, 'download', return_value='x'), mock.patch.object(A, 'FROZEN', True), \\
        mock.patch.object(A.P, 'log_event'):
    for name, fn in (('data folder', lambda: c.open_folder('data')), ('look-up', lambda: c.lookup_hash('a' * 64)),
                     ('report', lambda: c.report_wrong('a' * 64, 'high', [])), ('release page', c.open_release_page),
                     ('settings', lambda: api.open_settings('ms-settings:windowsdefender')), ('update', c.update_install)):
        r = fn()
        if not r.get('ok'):
            got[name] = r
got['own afterwards'] = probe()
print(json.dumps(got))
'''


class Speed(unittest.TestCase):
    def test_programs_started_from_ellis_run_at_full_speed(self):
        p = subprocess.run([sys.executable, '-c', STARTER, PROBE], cwd=_env.ROOT, capture_output=True, text=True, timeout=80)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        got = json.loads(p.stdout.strip().splitlines()[-1])
        slow = f'{0x4000} {(os.cpu_count() or 4) <= 4}'
        self.assertEqual([got.pop('own'), got.pop('own afterwards')], [slow, slow])
        self.assertEqual(got, dict.fromkeys(('data folder', 'look-up', 'report', 'release page', 'settings', 'update'), '32 True'))

    def test_every_start_goes_that_way(self):
        lines = text_of('app.py').split('\n')
        for i, x in enumerate(lines):
            if re.match(r'\s+(os\.startfile|subprocess\.Popen|U\.launch)\(', x):
                self.assertIn('with at_full_speed():', lines[i - 1], x)
        self.assertRegex(text_of('native', 'EllisNative', 'Setup', 'SetupMain.cs'), r'FullSpeed\(\);\s+var \(f, o\)')


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The engine's start with Windows: a settings or agreement file that another program has open must not leave the PC
without protection, a start without a window must not hold back warnings, and Setup's "Start with Windows" box counts."""
import collections
import contextlib
import importlib.util
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

from tests import _env

if os.name != 'nt':
    raise unittest.SkipTest('the app itself is Windows-only')

import agreement
import app as A
import engine as E
import protect as P
import seal
from tests.test_review_files import Held
from tests.test_status import mon

HERE = os.path.dirname(os.path.abspath(__file__))
NATIVE = os.path.join(os.path.dirname(HERE), 'native')
RUN = '"C:\\Programs\\Ellis\\Ellis.exe" --tray'


def load_host():
    """native/engine/engine_host.py as a module. Loading it takes over standard output and stands in for pywebview."""
    had, out = 'webview' in sys.modules, sys.stdout
    spec = importlib.util.spec_from_file_location('ellis_engine_host_test', os.path.join(NATIVE, 'engine', 'engine_host.py'))
    host = importlib.util.module_from_spec(spec)
    names = (A.MUTEX_NAME, A.SHOW_EVENT_NAME)
    try:
        with open(os.devnull, 'w') as sink, mock.patch.dict(os.environ, {'ELLIS_UI_EXE': ''}):
            sys.stdout = sink
            spec.loader.exec_module(host)
            host._stdout.close()
    finally:
        sys.stdout = out
        A.MUTEX_NAME, A.SHOW_EVENT_NAME = names
        if not had:
            sys.modules.pop('webview', None)
    return host


H = load_host()


class Monitor:
    def __init__(self):
        self.stop_ev = threading.Event()

    def is_alive(self):
        return True

    def status(self):
        return mon()

    def close(self):
        self.stop_ev.set()


class Base(unittest.TestCase):
    """The real Core methods and the real settings file, with nothing behind them that watches or changes this PC."""

    def setUp(self):
        self.record = agreement.record_path(E.APP_DIR)
        self.off = os.path.join(E.APP_DIR, 'start-with-windows.off')
        self.toasts, self.run_entry = [], None
        os.makedirs(E.APP_DIR, exist_ok=True)
        self.clean()
        self.addCleanup(self.clean)

        def set_run(on, command):
            self.run_entry = command if on else None
        for target, name, new in (
                (P, 'log_event', lambda *a: None), (P, 'history_add', lambda *a, **k: None),
                (P, 'toast', lambda *a, **k: self.toasts.append(a[0])),
                (P, 'start_with_windows_value', lambda: self.run_entry), (P, 'set_start_with_windows', set_run),
                (P, 'explorer_menu_command', lambda: None), (P, 'set_explorer_menu', lambda *a: None),
                (P.GK, 'release_leftovers', lambda: None), (A, 'log_crash', lambda *a: None),
                (A, 'listen_for_second_instance', lambda core: None), (A, 'launcher_command', lambda: RUN),
                (A, 'scan_command', lambda: '"x"'), (A, 'FROZEN', False), (H, 'send', lambda obj: True)):
            m = mock.patch.object(target, name, new)
            m.start()
            self.addCleanup(m.stop)

    def clean(self):
        P._unread['settings'] = False
        seal.take_events()
        for p in (P.SETTINGS_FILE, self.record, self.off):
            if os.path.exists(p):
                os.chmod(p, 0o600)
                os.remove(p)

    def save(self, **settings):
        P.save_settings(dict(P.DEFAULTS, first_run=False, **settings))

    def saved(self, key):
        with open(P.SETTINGS_FILE, encoding='utf-8') as f:
            return json.load(f)[key]

    def core(self, **settings):
        c = object.__new__(A.Core)
        c.lock, c.q_lock, c.q, c.prog_slots = threading.RLock(), threading.Lock(), collections.deque(maxlen=100), {}
        c.settings = P.load_settings()
        c.settings.update(settings)
        c.smoke = c.quitting = c.gave_up = c.scan_busy = False
        c.window = c.tray = c.monitor = c.prot_last = None
        c.tray_mode, c.restarts, c.started_ts, c.auto_stop = True, [], time.time() - 1000, threading.Event()
        c.defender = {'mode': 'active', 'av_name': '', 'answered': True}
        c.started, c.window_visible = [], lambda: False

        def start_monitor():
            c.started.append('monitor')
            c.monitor = Monitor()
        c.start_monitor = start_monitor
        c.start_auto = lambda: c.started.append('auto')
        c.start_watchdog = lambda: c.started.append('watchdog')
        c.refresh_defender = lambda: None
        c.start_scan_targets = lambda *a: {'ok': True, 'started': a[2]}
        return c

    def build(self, tray_mode=True, agreed=True, ui_exe=''):
        if agreed and not os.path.exists(self.record):
            agreement.record(E.APP_DIR, 'test')
        c = self.core()
        c.req_waiting = 0
        with mock.patch.object(A, 'Core', lambda **k: c), mock.patch.object(H, 'UI_EXE', ui_exe):
            core, api, win = H.build_core(tray_mode)
        win.events.loaded.set()
        return core, win

    def soon(self, let_go):
        t = threading.Timer(0.4, let_go)
        t.start()
        self.addCleanup(t.join)

    @staticmethod
    def notices(c):
        return [e['text'] for e in c.q if e['type'] == 'notice']


class StartsAllTheSame(Base):
    """app.py guards this save; the native engine did not, and ended with exit code 2."""

    def test_settings_open_in_another_program(self):
        self.save(start_with_windows=True, realtime=True)
        self.run_entry = RUN
        with mock.patch.object(seal, 'read_own', lambda path, wait=0, real=seal.read_own: real(path, 0.05)), \
                Held(P.SETTINGS_FILE):
            core, _ = self.build()
        self.assertEqual(core.started, ['monitor', 'auto', 'watchdog'])
        self.assertTrue(any('standard settings' in x for x in self.notices(core)), 'and the user hears why')
        self.assertTrue(self.saved('realtime'), 'the file itself is as it was')

    def test_a_full_disk_on_the_first_start(self):
        self.run_entry = RUN
        with mock.patch.object(P, 'save_settings', side_effect=OSError(28, 'No space left on device')):
            core, _ = self.build()
        self.assertEqual(core.started, ['monitor', 'auto', 'watchdog'])
        self.assertTrue(core.settings['start_with_windows'])

    def test_the_older_window_has_the_same_guard(self):
        for name in ('app.py', os.path.join('native', 'engine', 'engine_host.py')):
            with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
                block = f.read().split("core.settings['start_with_windows'] = True", 1)[1][:200]
            self.assertRegex(block, r'(?s)try:\s+core\._save_settings\(\)\s+except OSError:', name)


class HiddenWindow(Base):
    def test_the_engine_knows_that_a_tray_start_shows_no_window(self):
        self.assertFalse(self.build(tray_mode=True)[0].window_visible())
        self.assertTrue(self.build(tray_mode=False)[0].window_visible())

    def test_the_window_still_reports_what_changes(self):
        core, win = self.build(tray_mode=True)
        win.visible = True                              # what host_visible does
        self.assertTrue(core.window_visible())

    def drop(self, core):
        core.publish_protection()
        core.defender = dict(core.defender, mode='off')
        with mock.patch.object(core, 'update_tray', lambda: None):
            return core.publish_protection()['state']

    def test_a_drop_in_protection_is_told(self):
        core, _ = self.build(tray_mode=True)
        self.assertEqual(self.drop(core), 'partial')
        self.assertEqual(self.toasts, ['Ellis: real-time protection needs attention'])

    def test_waking_up_is_not_a_drop(self):
        core, _ = self.build(tray_mode=True)
        core.publish_protection()
        now, beat, looks = [time.time()], [0], []
        core.monitor.status = lambda: dict(mon(), beat_age=beat[0])

        def wait(seconds):
            looks.append(seconds)
            if len(looks) == 1:                         # asleep for an hour, and the monitor has not gone round yet
                now[0], beat[0] = now[0] + 3600, 3600
            elif len(looks) == 2:
                now[0], beat[0] = now[0] + seconds, 1
            elif len(looks) == 3:                       # awake, and really stuck
                now[0], beat[0] = now[0] + seconds, 3600
            return len(looks) == 4
        core.auto_stop.wait = wait
        told = []
        with mock.patch.object(A.time, 'time', lambda: now[0]), mock.patch.object(core, 'update_tray', lambda: None), \
                mock.patch.object(core, 'watch_once', lambda: (core.publish_protection(), told.append(len(self.toasts)))):
            core._watchdog()
        self.assertEqual(told, [0, 1])

    def test_not_while_the_window_shows_it(self):
        core, _ = self.build(tray_mode=False)
        core.start_monitor()
        self.assertEqual(self.drop(core), 'partial')
        self.assertEqual(self.toasts, [])

    def test_a_changed_file_is_told_at_sign_in(self):
        seal.note(P.SETTINGS_FILE, 'settings')
        with mock.patch.object(P, 'load_settings', lambda: dict(P.DEFAULTS)):
            self.build(tray_mode=True)
        self.assertEqual(self.toasts, ['Ellis: a file of its own was changed'])


class ProtectionDoesNotWaitForTheFile(Base):
    """Remembering a choice may fail; what it switches on or off must happen, and the user must hear about the rest."""

    def setUp(self):
        super().setUp()
        self.save(realtime=False)

    def refuse(self):
        return mock.patch.object(P, 'save_settings', side_effect=PermissionError(13, 'Access is denied'))

    def test_first_set_up(self):
        c = self.core(first_run=True)
        with self.refuse():
            r = A.Api(c).finish_onboarding({'realtime': True, 'start_with_windows': True})
        self.assertTrue(r['ok'])
        self.assertIn('could not save', r['warning'])
        self.assertEqual(c.started, ['monitor'])
        self.assertEqual(self.run_entry, RUN)

    def test_first_set_up_keeps_the_other_warning(self):
        c = self.core(first_run=True)
        with self.refuse(), mock.patch.object(P, 'set_start_with_windows', side_effect=OSError('no')):
            w = A.Api(c).finish_onboarding({'realtime': True, 'start_with_windows': True})['warning']
        self.assertIn('start-up setting', w)
        self.assertIn('could not save', w)

    def test_first_set_up_without_trouble_warns_of_nothing(self):
        self.assertEqual(A.Api(self.core(first_run=True)).finish_onboarding({'realtime': True}), {'ok': True})
        self.assertTrue(self.saved('realtime'))

    def test_the_switch(self):
        c = self.core()
        c.rules_agreed = lambda: True
        with self.refuse():
            self.assertEqual(A.Api(c).set_realtime(True), {'ok': True, 'on': True})
            self.assertEqual(c.started, ['monitor'])
            self.assertIn('Real-time protection is on. Ellis could not save this', self.notices(c)[-1])
            self.assertEqual(A.Api(c).set_realtime(False), {'ok': True, 'on': False})
        self.assertIsNone(c.monitor)
        self.assertIn('Real-time protection is off. Ellis could not save this', self.notices(c)[-1])

    def test_other_settings_still_say_that_they_were_not_saved(self):
        c = self.core()
        with self.refuse():
            self.assertFalse(A.Api(c).set_setting('notify', False)['ok'])

    def test_a_scan_starts(self):
        c = self.core()
        with self.refuse() as save:
            self.assertTrue(A.Api(c).start_scan('threat', False)['ok'])
            save.assert_not_called()                    # both windows always send the setting; it has not changed
            c.scan_busy = False
            self.assertTrue(A.Api(c).start_scan('quick', True)['ok'])
            save.assert_called_once()
        self.assertTrue(c.settings['show_clean'])
        self.assertIn('could not save', self.notices(c)[-1])

    def test_a_scan_starts_with_a_settings_file_that_cannot_be_written(self):
        c = self.core()
        os.chmod(P.SETTINGS_FILE, 0o400)
        t = time.monotonic()
        self.assertTrue(A.Api(c).start_scan('full', True)['ok'])
        self.assertLess(time.monotonic() - t, 1.5, 'a read-only file does not become writable by waiting')
        self.assertFalse(self.saved('show_clean'))

    def test_a_program_that_lets_go_in_time(self):
        c = self.core()
        f = open(P.SETTINGS_FILE, encoding='utf-8')     # an ordinary reader: enough to refuse the swap
        self.soon(f.close)
        c.settings['notify'] = False
        c._save_settings()
        self.assertFalse(self.saved('notify'))


class AgreementHeldOpen(Base):
    def test_a_program_that_lets_go_in_time(self):
        agreement.record(E.APP_DIR, 'test')
        held = Held(self.record)
        self.soon(held.__exit__)
        self.assertTrue(agreement.accepted(E.APP_DIR))

    def test_no_record_is_known_at_once(self):
        t = time.monotonic()
        self.assertFalse(agreement.accepted(E.APP_DIR))
        self.assertLess(time.monotonic() - t, 0.5)

    def test_one_that_cannot_be_read_is_not_agreed(self):
        agreement.record(E.APP_DIR, 'test')
        with Held(self.record):
            self.assertFalse(agreement.accepted(E.APP_DIR, 0.2))

    @contextlib.contextmanager
    def threads_run_at_once(self):
        class Now:
            def __init__(self, target, **k):
                self.start = target
        with mock.patch.object(A.threading, 'Thread', Now):
            yield

    def test_protection_starts_once_it_can_be_read(self):
        agreement.record(E.APP_DIR, 'test')
        with mock.patch.object(A.Core, 'rules_agreed', staticmethod(lambda: False)):
            core, _ = self.build()
        self.assertEqual(core.started, ['watchdog'])
        looks = iter((False, False, True))
        core.auto_stop.wait = lambda t: next(looks)
        with self.threads_run_at_once(), mock.patch.object(core, 'watch_once', create=True), \
                mock.patch.object(core, 'refresh_defender'):
            core._watchdog()
        self.assertEqual(core.started, ['watchdog', 'monitor', 'auto'], 'and only once')

    def test_nothing_starts_while_it_is_not_agreed(self):
        core, _ = self.build(agreed=False)
        looks = iter((False, True))
        core.auto_stop.wait = lambda t: next(looks)
        core._watchdog()
        self.assertEqual(core.started, ['watchdog'])
        agreement.record(E.APP_DIR, 'test')
        with self.threads_run_at_once():
            core.rules_now_agreed()                     # the user agreed in the window
            core.rules_now_agreed()
        self.assertEqual(core.started, ['watchdog', 'monitor', 'auto'])


class StartWithWindowsInSetup(Base):
    UI = 'C:\\Programs\\Ellis\\Ellis.exe'

    def note(self):
        with open(self.off, 'w', encoding='utf-8') as f:
            f.write('x')

    def test_unticked_in_setup_stays_off(self):
        self.save(start_with_windows=True)
        self.note()
        core, _ = self.build(tray_mode=False, ui_exe=self.UI)
        self.assertIsNone(self.run_entry)
        self.assertFalse(core.settings['start_with_windows'])
        self.assertFalse(self.saved('start_with_windows'))
        self.assertFalse(os.path.exists(self.off), 'said once')
        self.assertIn('turned off in Setup', ' '.join(self.notices(core)), 'another program could leave the file too')

    def test_an_entry_that_a_cleaner_removed_is_put_back(self):
        self.save(start_with_windows=True)
        core, _ = self.build(tray_mode=False, ui_exe=self.UI)
        self.assertEqual(self.run_entry, RUN)
        self.assertNotIn('in Setup', ' '.join(self.notices(core)))

    def test_ticked_again_since_then(self):
        self.save(start_with_windows=True)
        self.note()
        self.run_entry = RUN
        core, _ = self.build(tray_mode=False, ui_exe=self.UI)
        self.assertEqual(self.run_entry, RUN)
        self.assertTrue(core.settings['start_with_windows'])
        self.assertFalse(os.path.exists(self.off))

    def test_kept_for_the_next_start_when_the_settings_cannot_be_changed(self):
        self.save(start_with_windows=True)
        self.note()
        with mock.patch.object(P, 'save_settings', side_effect=OSError(28, 'No space left on device')):
            self.build(tray_mode=False, ui_exe=self.UI)
        self.assertIsNone(self.run_entry)
        self.assertTrue(os.path.exists(self.off))
        with mock.patch.object(seal, 'read_own', lambda path, wait=0, real=seal.read_own: real(path, 0.05)), \
                Held(P.SETTINGS_FILE):
            self.build(tray_mode=False, ui_exe=self.UI)
        self.assertIsNone(self.run_entry)
        self.assertTrue(os.path.exists(self.off))
        self.build(tray_mode=False, ui_exe=self.UI)
        self.assertFalse(self.saved('start_with_windows'))
        self.assertFalse(os.path.exists(self.off))

    def test_both_windows_and_setup_use_the_same_note(self):
        def read(*parts):
            with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
                return f.read()
        self.assertEqual(A.START_OFF, self.off)
        self.assertIn('"start-with-windows.off"', read('native', 'EllisNative', 'Setup', 'Inst.cs'))
        # only a box that was ticked and is not any more is a choice; a silent update passes nothing
        self.assertIn('startOff: _info.Autostart && !auto', read('native', 'EllisNative', 'Setup', 'Wizard.cs'))
        self.assertNotIn('startOff', read('native', 'EllisNative', 'Setup', 'SetupMain.cs'))
        # installed to another folder: an entry for the earlier one would count as newer than the note
        self.assertIn('RemoveRunIfOurs(folder, any: startOff)', read('native', 'EllisNative', 'Setup', 'Installer.cs'))
        run = read('app.py').split('def start_background():', 1)[1]
        self.assertLess(run.index('setup_start_choice(core)'), run.index('P.start_with_windows_value()'))


if __name__ == '__main__':
    unittest.main()

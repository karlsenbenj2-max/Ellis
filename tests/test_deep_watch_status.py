# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The ransomware tripwire, sleep, the mass-change alarm, the USB check and the word "Protected": each must say what is
really the case. Personal folders, drives, processes and Windows' answers are all replaced here."""
import json
import os
import threading
import time
import types
import unittest
from unittest import mock

from tests import _env
import app as A
import protect as P
import syscheck as S
import tools as T


def write(path, data=b'text'):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    return path


class Base(unittest.TestCase):
    def patch(self, target, name, *a, **k):
        p = mock.patch.object(target, name, *a, **k)
        self.addCleanup(p.stop)
        return p.start()

    def setUp(self):
        self.said, self.logged = [], []
        self.patch(P, 'log_event', lambda level, text: self.logged.append(text))
        self.patch(P, 'history_add')
        self.patch(P, 'toast')

    def monitor(self, **settings):
        return P.Monitor(dict(P.DEFAULTS, notify=False, **settings), self.said.append)

    def titles(self, level=None):
        return [e['title'] for e in self.said if level in (None, e['level'])]


def core(monitor=None, **settings):
    c = object.__new__(A.Core)
    c.lock = threading.RLock()
    c.settings = dict(P.DEFAULTS, first_run=False, **settings)
    c._save_settings, c.notice, c.emit, c.update_tray = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
    c.monitor, c.window, c.smoke = monitor, None, False
    return c


# ----------------------------------------------------------------------------- tripwire
class Tripwire(Base):
    def setUp(self):
        super().setUp()
        d = _env.work_dir('trip')
        self.good, self.other, self.bad = (os.path.join(d, x) for x in ('Documents', 'Pictures', 'Refused'))
        for x in (self.good, self.other, self.bad):
            write(os.path.join(x, 'mine.txt'))
        self.dirs = [self.bad, self.good]
        self.patch(P, 'tripwire_dirs', lambda: list(self.dirs))
        self.patch(P.S, 'list_processes', return_value={})
        self.refuse = {self.bad}
        real = open

        def guarded(p, mode='r', *a, **k):
            if 'w' in mode and os.path.dirname(str(p)) in self.refuse:
                raise PermissionError(13, 'Access is denied', str(p))
            return real(p, mode, *a, **k)
        self.patch(P, 'open', guarded, create=True)

    def switch_on(self, m):
        c = core(m)
        c.realtime_on = lambda: True
        with mock.patch.object(threading, 'excepthook', lambda a: None):
            self.assertTrue(c.set_setting('tripwire', True)['ok'])
            for t in threading.enumerate():
                if t.name == 'tripwire':
                    t.join(10)
        m.settings['tripwire'] = True
        return c

    def check(self, m, times=4):
        for _ in range(times):
            m.run_check('tripwire')
        return m.status()['checks']['tripwire']

    def test_a_folder_that_refuses_its_bait_is_said_and_the_others_are_watched(self):
        m = self.monitor()
        c = self.switch_on(m)
        self.assertEqual([os.path.dirname(p) for p in m.trip], [self.good])
        r = self.check(m)
        self.assertFalse(r['ok'])
        self.assertIn('Refused', r['error'])
        self.assertIn(self.bad, c.notice.call_args[0][1])
        # and the bait that is there still works
        with open(next(iter(m.trip)), 'ab') as f:
            f.write(b'changed')
        m.run_check('tripwire')
        self.assertEqual(len(self.titles('critical')), 1)

    def test_no_bait_at_all_is_not_a_working_tripwire(self):
        self.dirs = [self.bad]
        m = self.monitor()
        self.switch_on(m)
        self.assertFalse(self.check(m)['ok'])

    def test_switching_it_on_with_nothing_wrong_is_fine(self):
        self.refuse = set()
        m = self.monitor()
        c = self.switch_on(m)
        self.assertEqual(len(m.trip), 2)
        self.assertTrue(self.check(m)['ok'])
        c.notice.assert_not_called()
        self.assertFalse(self.said)

    def test_a_refused_folder_is_tried_again_later(self):
        m = self.monitor()
        self.switch_on(m)
        self.assertFalse(self.check(m)['ok'])
        os.remove(next(iter(m.trip)))                        # a bait that is deleted meanwhile is an alarm, not made again
        self.refuse = set()
        m.trip_tried -= m.TRIP_RETRY + 1
        self.assertTrue(self.check(m)['ok'])
        self.assertEqual({os.path.dirname(p) for p in m.trip}, {self.good, self.bad})
        self.assertFalse(os.path.exists(os.path.join(self.good, P.TRIP_NAME)))
        self.assertEqual(len(self.titles('critical')), 1)

    def test_a_half_written_bait_is_taken_away(self):
        self.dirs = [self.good]
        real = open

        class Full:
            def __init__(self, p):
                self.f = real(p, 'wb')

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.f.close()

            def write(self, data):
                raise OSError(28, 'No space left on device')
        with mock.patch.object(P, 'open', lambda p, *a, **k: Full(p), create=True):
            made, failed = P.tripwire_setup()
        self.assertEqual((made, failed), ([], [self.good]))
        self.assertEqual(os.listdir(self.good), ['mine.txt'])

    def test_a_changed_or_deleted_bait_is_one_critical_alarm(self):
        self.dirs = [self.good, self.other]
        m = self.monitor()
        self.switch_on(m)
        self.assertTrue(self.check(m)['ok'])
        self.assertFalse(self.said)
        one, two = m.trip
        with open(one, 'ab') as f:                          # hidden files cannot be opened with 'wb'
            f.write(b'changed')
        os.remove(two)
        self.check(m)
        self.assertEqual({e['path'] for e in self.said if e['level'] == 'critical'}, {one, two})
        self.assertEqual(len(self.said), 2)

    def test_removing_the_baits_leaves_every_other_file(self):
        self.dirs = [self.good, self.other]
        write(os.path.join(self.good, P.OLD_TRIP_NAMES[0]))
        write(os.path.join(self.good, 'Ellis tripwire notes.docx'))
        P.tripwire_setup()
        self.assertIn(P.TRIP_NAME, os.listdir(self.other))
        P.tripwire_remove()
        self.assertEqual(sorted(os.listdir(self.good)), ['Ellis tripwire notes.docx', 'mine.txt'])
        self.assertEqual(os.listdir(self.other), ['mine.txt'])


# ----------------------------------------------------------------------------- sleep
class Sleep(Base):
    def setUp(self):
        super().setUp()
        self.t = 1000.0
        self.patch(P, 'time', types.SimpleNamespace(time=lambda: 1.7e9 + self.t, monotonic=lambda: self.t,
                                                    sleep=lambda s: None, strftime=time.strftime))
        self.m = self.monitor()
        self.patch(self.m, 'is_alive', return_value=True)

    def state(self):
        return P.protection_summary(True, self.m.status(), 'active')

    def test_waking_up_is_not_a_monitor_that_stopped_responding(self):
        self.assertEqual(self.state()['state'], 'protected')
        self.t += 8 * 3600
        self.assertEqual(self.state(), {'state': 'protected', 'problems': []})
        self.assertEqual(self.state()['state'], 'protected')

    def test_a_loop_that_hangs_is_still_reported(self):
        for wake in (False, True):
            if wake:
                self.t += 8 * 3600
            states = []
            for _ in range(12):                             # the watchdog asks every 20 seconds
                self.t += 20
                states.append(self.state()['state'])
            self.assertEqual(states[5], 'protected' if wake else states[5])
            self.assertEqual(states[-1], 'partial')


# ----------------------------------------------------------------------------- watched folders
class Folders(Base):
    def setUp(self):
        super().setUp()
        d = _env.work_dir('watch')
        self.a, self.b = os.path.join(d, 'Downloads'), os.path.join(d, 'Documents')
        os.makedirs(self.a), os.makedirs(self.b)
        self.roots = [(self.a, 2)]
        self.patch(P, 'watch_folders', lambda chosen=None: [r for r in self.roots if os.path.isdir(r[0])])
        self.m = self.monitor()
        self.patch(self.m, 'sync_watchers')
        self.m.chains = mock.Mock()
        self.poll(1)

    def poll(self, times=3):
        for _ in range(times):
            self.m.last_listing = 0
            self.m.poll_files()

    def fill(self, d, n, name='file{}.txt', data=b'x'):
        return [write(os.path.join(d, name.format(i)), data) for i in range(n)]

    def alarms(self):
        return [t for t in self.titles('high') if 'files changed' in t]

    def waiting(self):
        return {os.path.basename(p): why for p, why in self.m.scan_q}

    def test_old_files_of_a_folder_that_is_now_watched_are_not_changes(self):
        self.fill(self.b, 200)
        write(os.path.join(self.b, 'tool.exe'))
        self.roots.append((self.b, 1))
        self.poll()
        self.assertEqual(self.alarms(), [])
        self.assertEqual(len(self.m.scan_q), 201)                   # but they are checked, once
        self.assertEqual(set(self.waiting().values()), {'Newly watched folder'})
        self.m.chains.downloaded.assert_not_called()
        write(os.path.join(self.b, 'later.exe'))
        self.poll()
        self.assertEqual(self.waiting()['later.exe'], 'New file')
        self.assertEqual(self.m.chains.downloaded.call_count, 1)

    def test_a_folder_that_was_away_for_a_moment(self):
        self.roots.append((self.b, 1))
        self.poll(1)
        self.fill(self.b, 100)
        self.poll()
        gone = self.roots.pop()
        self.poll(1)
        self.roots.append(gone)
        self.poll()
        self.assertEqual(self.alarms(), [])

    def test_a_start_up_folder_that_appears_is_checked_as_one(self):
        s = os.path.join(self.b, 'Startup')
        write(os.path.join(s, 'run.exe'))
        self.roots.append((s, 1))
        self.poll()
        self.assertEqual(self.waiting(), {'run.exe': 'Start-up folder'})
        self.assertEqual(self.m.chains.downloaded.call_count, 1)

    def test_unpacking_counts_each_file_once(self):
        self.fill(self.a, 100)
        self.poll()
        self.assertEqual(self.alarms(), [])
        self.fill(self.a, 60, 'more{}.txt')
        self.poll()
        self.assertEqual(self.alarms(), ['160 files changed in 20 seconds in your watched folders'])

    def test_files_waiting_for_a_full_queue_are_not_counted_again(self):
        self.m.SCAN_QUEUE_MAX = 5
        self.fill(self.a, 60)
        self.poll(8)
        self.assertEqual(self.alarms(), [])

    def test_changed_files_still_alarm_from_76_on(self):
        self.fill(self.a, 76)
        self.m.recent_changes = []
        self.poll()
        self.m.recent_changes = []
        self.fill(self.a, 76, data=b'scrambled')
        self.poll(1)
        self.assertEqual(self.alarms(), ['76 files changed in 20 seconds in your watched folders'])

    def test_renamed_files_still_alarm_from_76_on(self):
        files = self.fill(self.a, 76)
        self.poll()
        self.m.recent_changes = []
        for p in files:
            os.rename(p, p + '.locked')
        self.poll(1)
        self.assertEqual(self.alarms(), ['76 files changed in 20 seconds in your watched folders'])

    def test_clearing_out_a_folder_is_no_alarm(self):
        files = self.fill(self.a, 100)
        self.poll()
        self.m.recent_changes = []
        for p in files:
            os.remove(p)
        self.poll()
        self.assertEqual(self.alarms(), [])

    def test_only_a_small_office_lock_file_is_passed_over(self):
        write(os.path.join(self.a, '~$small.docx'), b'x' * 165)
        write(os.path.join(self.a, '~$invoice.docm'), b'x' * 5000)
        self.poll()
        self.assertEqual(set(self.waiting()), {'~$invoice.docm'})


# ----------------------------------------------------------------------------- USB sticks and cards
def result(path, level='low', **kw):
    return {'path': path, 'name': os.path.basename(path), 'level': level, 'verdict': 'x', 'score': 0, 'reasons': [], **kw}


class Usb(Base):
    def setUp(self):
        super().setUp()
        self.d = _env.work_dir('usb')
        self.patch(P.time, 'sleep')
        self.patch(P.E, 'report', lambda r: '')

    def hide(self, name):
        p = os.path.join(self.d, name)
        os.makedirs(p, exist_ok=True)
        P.ctypes.windll.kernel32.SetFileAttributesW(p, 0x2)
        return p

    def check(self, answer):
        with mock.patch.object(P.E, 'scan_files', lambda files, *a, **k: [answer(f) for f in files]):
            self.monitor().check_drive(self.d)
        return self.said[-1]

    def test_files_that_could_not_be_read_are_not_called_harmless(self):
        for n in ('a.txt', 'locked.txt', 'secret.zip', 'mine.zip'):
            write(os.path.join(self.d, n))
        kw = {'locked.txt': {'error': 'in use'}, 'secret.zip': {'incomplete': True}, 'mine.zip': {'incomplete': True, 'allowed': True}}
        e = self.check(lambda f: result(f, **kw.get(os.path.basename(f), {})))
        self.assertEqual(e['level'], 'info')
        self.assertIn('checked 2 files', e['title'])
        self.assertIn('2 files could not be fully checked', e['title'])
        self.assertNotRegex(e['title'], 'nothing risky$')
        for n in ('locked.txt', 'secret.zip'):
            self.assertIn(n, e['detail'])
        self.assertNotIn('mine.zip', e['detail'])

    def test_a_drive_that_was_read_in_full(self):
        write(os.path.join(self.d, 'a.txt'))
        e = self.check(result)
        self.assertRegex(e['title'], 'checked 1 file at the top of it, nothing risky$')
        self.assertNotIn('Could not', e['detail'])

    def test_a_risky_file_is_reported_and_counted(self):
        write(os.path.join(self.d, 'a.txt'))
        write(os.path.join(self.d, 'b.exe'))
        e = self.check(lambda f: result(f, 'high' if f.endswith('exe') else 'low'))
        self.assertIn('1 thing to look at', e['title'])
        self.assertEqual(len(self.titles('high')), 1)

    def test_many_ordinary_files_do_not_push_out_what_can_run(self):
        for i in range(310):
            write(os.path.join(self.d, f'img{i:03}.jpg'))
        write(os.path.join(self.d, 'zsetup.exe'))
        for i in range(8):
            write(os.path.join(self.hide(f'folder{i}'), f'payload{i}.dat'))
        write(os.path.join(self.hide('folder7'), 'run.exe'))
        seen = []
        e = self.check(lambda f: (seen.append(os.path.basename(f)), result(f))[1])
        self.assertEqual(len(seen), 300)
        self.assertLessEqual({'zsetup.exe', 'run.exe'} | {f'payload{i}.dat' for i in range(8)}, set(seen))
        self.assertIn('20 more files not checked', e['title'])

    def drives(self, *looks):
        """The drives checked when `looks` are what Windows says, one after the other: {drive: serial number or None}."""
        m, checked, look = self.monitor(), [], [None]
        m.check_drive = checked.append
        with mock.patch.object(P, 'removable_drives', lambda: sorted(look[0])), \
                mock.patch.object(P, 'drive_serial', lambda d: look[0][d], create=True):
            for look[0] in looks:
                m.poll_drives()
                for t in threading.enumerate():
                    if t.name in ('usb-look', 'usb-check'):
                        t.join(10)
        return checked

    def test_a_card_put_into_a_reader_is_checked(self):
        none, card, other = {'E:\\': None}, {'E:\\': 11}, {'E:\\': 22}
        self.assertEqual(self.drives(none, none, card, card, none, card, other), ['E:\\'] * 3)

    def test_what_was_there_at_the_start_is_not_checked_again(self):
        self.assertEqual(self.drives({'E:\\': 11}, {'E:\\': 11}, {'E:\\': 11, 'F:\\': 5}), ['F:\\'])

    def test_a_floppy_drive_is_not_touched_at_every_look(self):
        with mock.patch.object(P, 'removable_drives', return_value=['A:\\']), \
                mock.patch.object(P, 'drive_serial', side_effect=AssertionError('read')):
            self.assertEqual(P.removable_media(), {'A:\\': 0})

    def test_a_reader_that_hangs_does_not_hold_up_the_rest_and_is_said(self):
        m, go = self.monitor(), threading.Event()
        with mock.patch.object(P, 'removable_media', lambda: (go.wait(20), {})[1]):
            t = time.monotonic()
            m.poll_drives()
            m.poll_drives()
            self.assertLess(time.monotonic() - t, 10)
            m.drive_look_at -= 61
            with self.assertRaises(P.PartlyWorking):
                m.poll_drives()
            go.set()
            m.drive_look.join(10)
        m.drives_seen = {}
        with mock.patch.object(P, 'removable_media', return_value={}):
            m.poll_drives()


# ----------------------------------------------------------------------------- repeats
class Repeats(Base):
    def test_a_second_start_up_entry_with_another_command_is_shown(self):
        m = self.monitor()
        with mock.patch.object(P.S, 'lolbin_cmd', return_value=True), mock.patch.object(P.S, 'target_of', return_value=''):
            for name, cmd in (('Updater1', 'tool one'), ('Updater2', 'tool two'), ('Updater3', 'tool two')):
                m.judge_entry('added', 'Run key (you)', name, cmd)
        self.assertEqual([e['detail'] for e in self.said], ['Command: tool one', 'Command: tool two'])

    def test_a_second_run_box_command_is_shown(self):
        m = self.monitor()
        with mock.patch.object(P.S, 'runbox_risk', return_value=('high', 'test')):
            for cmd in ('first\\1', 'second\\1', 'second\\1'):
                m.judge_run_box(cmd)
        self.assertEqual([e['detail'].split('\n')[0] for e in self.said], ['first', 'second'])


# ----------------------------------------------------------------------------- libraries beside a started program
class Beside(Base):
    def start(self, m, path):
        m.judge_started({'pid': 99, 'ppid': 1, 'name': os.path.basename(path)}, {})

    def run_queue(self, m):
        """What the scan thread would scan, in order."""
        seen = []

        def one(path, why):
            seen.append(os.path.basename(path))
            if not m.scan_q:
                m.stop_ev.set()
        m.scan_one = one
        t = threading.Thread(target=m._scan_loop)
        with mock.patch.object(P, 'background_thread'):
            t.start()
            t.join(3)
            m.stop()
            t.join(5)
        m.stop_ev.clear()
        return seen

    def setUp(self):
        super().setUp()
        self.d = _env.work_dir('beside')
        self.exe = write(os.path.join(self.d, 'viewer.exe'), b'MZ')
        self.patch(P.E, 'user_writable', return_value=True)
        self.patch(P.S, 'proc_path_cmd', return_value=(self.exe, ''))

    def test_a_new_library_beside_a_started_program_is_checked_once(self):
        write(os.path.join(self.d, 'helper.dll'))
        write(os.path.join(self.d, 'readme.txt'))
        m = self.monitor()
        self.start(m, self.exe)
        self.assertEqual(self.run_queue(m), ['viewer.exe', 'helper.dll'])
        self.start(m, self.exe)
        self.assertFalse(m.scan_q)

    def test_a_library_put_beside_a_program_that_ran_before(self):
        write(os.path.join(self.d, 'helper.dll'))
        m = self.monitor()
        self.start(m, self.exe)
        self.run_queue(m)
        write(os.path.join(self.d, 'later.dll'))
        os.utime(self.d, (1, 1))                            # a folder's time can be too coarse to differ within one test
        self.start(m, self.exe)
        self.assertEqual(self.run_queue(m), ['later.dll'])

    def test_a_new_file_that_waits_as_a_library_still_alarms_as_a_new_file(self):
        dll = write(os.path.join(self.d, 'helper.dll'))
        m = self.monitor()
        m.scan_beside(self.d)
        self.assertEqual(list(m.scan_q), [(dll, m.BESIDE)])
        self.assertTrue(m.queue_scan(dll.upper(), 'New file'))
        self.assertEqual(list(m.scan_q), [(dll, 'New file')])
        m.scan_beside(self.d)
        self.assertEqual(list(m.scan_q), [(dll, 'New file')])

    def test_a_folder_that_is_gone_again_is_no_error(self):
        m = self.monitor()
        m.scan_beside(os.path.join(self.d, 'gone'))
        self.assertFalse(m.scan_q or self.logged)

    def test_also_when_gatekeeper_took_the_program(self):
        write(os.path.join(self.d, 'helper.dll'))
        m = self.monitor()
        self.assertTrue(m.gate_claim(self.exe))
        self.start(m, self.exe)
        self.assertEqual(self.run_queue(m), ['helper.dll'])

    def test_only_a_critical_library_is_an_alarm(self):
        # Game mod loaders and unsigned libraries of ordinary programs rate Medium or High.
        for level, shown in (('medium', 'info'), ('high', 'info'), ('critical', 'critical')):
            m = self.monitor(auto_quarantine=False)
            with mock.patch.object(P.E, 'scan_files', return_value=[result(self.exe, level)]), \
                    mock.patch.object(P.E, 'report', return_value='why'):
                m.scan_one(os.path.join(self.d, level + '.dll'), m.BESIDE)
            self.assertEqual((self.said[-1]['level'], self.said[-1]['detail']), (shown, 'why'))

    def test_old_libraries_only_with_a_windows_name_and_never_too_many(self):
        for i in range(70):
            write(os.path.join(self.d, f'part{i}.dll'))
        write(os.path.join(self.d, 'Version.dll'))
        m = self.monitor()
        m.scan_beside(self.d)
        self.assertEqual(len(m.scan_q), m.BESIDE_MAX)
        self.assertEqual(os.path.basename(m.scan_q[0][0]), 'Version.dll')
        self.assertTrue(any('21 more libraries' in x for x in self.logged), self.logged)
        self.assertNotIn('dlls:' + self.d.lower(), m.checked_exes)      # looked at when a program there starts again
        m = self.monitor()
        with mock.patch.object(P.time, 'time', return_value=time.time() + 30 * 86400):
            m.scan_beside(self.d)
        self.assertEqual([os.path.basename(p) for p, _ in m.scan_q], ['Version.dll'])


# ----------------------------------------------------------------------------- which antivirus is on
class Antivirus(Base):
    ON, OFF, SNOOZED, EXPIRED = 'Other AV=61000', 'Other AV=60000', 'Other AV=62000', 'Other AV=63000'
    DEFENDER = 'Windows Defender=60100'

    def ask(self, answer):
        c = core()
        c.defender_busy, c.publish_protection = False, mock.Mock()
        with mock.patch.object(P.E, 'run_ps_file', return_value=json.dumps(answer)):
            c.refresh_defender()
            for t in threading.enumerate():
                if t.name == 'defender-query':
                    t.join(10)
        m = self.monitor()
        with mock.patch.object(m, 'is_alive', return_value=True):
            state = P.protection_summary(True, m.status(), c.defender['mode'])['state']
        return state, c.defender

    def test_protected_needs_an_antivirus_that_is_on(self):
        for mode in ('Passive Mode', 'EDR Block Mode', 'Not running'):
            for av in (self.OFF, self.SNOOZED, self.EXPIRED, None):
                answer = {'mode': mode, 'rtp': False}
                if av:
                    answer['av'] = [self.DEFENDER, av]
                state, d = self.ask(answer)
                self.assertEqual(state, 'partial', (mode, av, d))
                self.assertNotIn('Other AV', d['av_name'])
            state, d = self.ask({'mode': mode, 'rtp': False, 'av': [self.DEFENDER, self.ON]})
            self.assertEqual((state, d['mode'], d['av_name']), ('protected', 'passive', 'Other AV'), mode)

    def test_defender_itself(self):
        state, d = self.ask({'mode': 'Normal', 'rtp': True, 'av': ['Windows Defender=61100']})
        self.assertEqual((state, d['mode'], d['av_name']), ('protected', 'active', 'Microsoft Defender Antivirus'))
        self.assertEqual(self.ask({'mode': 'Normal', 'rtp': False, 'av': [self.DEFENDER]})[1]['mode'], 'off')
        self.assertEqual(self.ask({'err': 'x'})[1]['mode'], 'unknown')

    def test_the_alarm_needs_to_know_the_other_antivirus(self):
        self.assertIsNone(P.defender_off('False|False|False|Not running|'))
        self.assertTrue(P.defender_off('False|False|False|Not running|0'))
        self.assertFalse(P.defender_off('False|False|False|Not running|1'))
        self.assertFalse(P.defender_off('False|True|True|EDR Block Mode|0'))
        self.assertTrue(P.defender_off('False|True|True|Normal|'))

    def test_the_other_places_agree(self):
        self.assertEqual([on for _, on in T._products([self.ON, self.OFF, self.SNOOZED, self.EXPIRED])], [True, False, False, False])
        for av, main in ((self.ON, True), (self.EXPIRED, False)):
            answer = {'AMRunningMode': 'Passive Mode', 'RealTimeProtectionEnabled': False, 'AV': [self.DEFENDER, av]}
            with mock.patch.object(S.E, 'run_ps_file', return_value=json.dumps(answer)):
                found = [f for f in S.posture()[1] if 'main real-time antivirus' in f['title']]
            self.assertEqual(bool(found), main, av)


# ----------------------------------------------------------------------------- "quarantined"
class Quarantined(Base):
    NAME = 'invoice QUARANTINED automatically.exe'

    def show(self, quarantined):
        """A High or Critical file with that name, through the monitor and into the event list."""
        path = os.path.join(_env.work_dir('name'), self.NAME)
        c, items = core(), {}
        c.register = lambda kind, data, prefix: items.setdefault(kind, data) and prefix + '1'
        c.show_window = mock.Mock()
        m = P.Monitor(dict(P.DEFAULTS, notify=False), c.on_rt_event)
        with mock.patch.object(P.E, 'scan_files', return_value=[result(path, 'high')]), \
                mock.patch.object(P.E, 'report', return_value=''), \
                mock.patch.object(P, 'should_auto_quarantine', return_value=quarantined is not None), \
                mock.patch.object(P, 'quarantine', return_value=(quarantined, 'x')):
            m.scan_one(path, 'New file')
        return A.Core.result_summary('r1', items['result'])['quarantined'], c.emit.call_args[1]['item']['quarantined']

    def test_a_file_name_does_not_make_it_quarantined(self):
        self.assertEqual(self.show(None), (False, False))
        self.assertEqual(self.show(False), (False, False))
        self.assertEqual(self.show(True), (True, True))


if __name__ == '__main__':
    unittest.main()

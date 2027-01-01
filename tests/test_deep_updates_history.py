# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Updates, protection history, reports, threat-list updates and reminders: what Ellis tells and keeps has to match what
really happened (deep review, 2026-12-24)."""
import csv
import datetime
import hashlib
import http.client
import io
import json
import os
import re
import sys
import threading
import time
import types
import unittest
import urllib.parse
from unittest import mock

from tests import _env
import app as A
import engine as E
import protect as P
import updater as U
from tests.test_updater import FakeResp, V, release

GOOD_KEY = 'TEST-' + 'k' * 27
SEPARATORS = ('\u2028', '\u2029', '\x85')


def read(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class Base(unittest.TestCase):
    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def core(self, **settings):
        self.log = self.patch(P, 'log_event')
        self.toast = self.patch(P, 'toast')
        c = A.Core(smoke=True)
        c._save_state = lambda: None
        c.settings = dict(P.DEFAULTS, first_run=False, **settings)
        c.emit = lambda *a, **k: None
        return c

    def logged(self):
        return [a.args for a in self.log.call_args_list]

    def quiet(self, **k):
        for name, value in dict({'quiet_now': False, 'battery_saver_on': False, 'connection_state': 'ok'}, **k).items():
            setattr(self, name, self.patch(P, name, return_value=value))

    def history(self):
        p = os.path.join(_env.work_dir('history'), 'history.jsonl')
        self.patch(P, 'HISTORY_FILE', p)
        return p


class History(Base):
    def test_a_name_with_a_line_separator_stays_in_the_history(self):
        p = self.history()
        for ch in SEPARATORS:
            P.history_add('critical', f'found bad{ch}name.exe', path=f'C:\\x\\bad{ch}name.exe')
        P.history_add('info', 'two\nlines')
        for _ in range(2):
            rows = P.history_read()
            self.assertEqual([e['path'] for e in rows], [f'C:\\x\\bad{ch}name.exe' for ch in SEPARATORS] + [''])
            self.assertEqual(rows[-1]['title'], 'two\nlines')
            P.history_prune()
        with open(p, encoding='utf-8') as f:
            self.assertEqual(f.read().count('\n'), 4)

    def test_a_flood_does_not_push_out_what_matters(self):
        """The oldest went first, whatever they said: 5,000 harmless entries were enough to forget that malware was found."""
        p = self.history()
        now = datetime.datetime.now()
        rows = [{'time': (now - datetime.timedelta(seconds=9000 - i)).isoformat(timespec='seconds'), 'title': str(i),
                 'level': {0: 'critical', 1: 'warning', 2: 'medium'}.get(i, 'info')} for i in range(6000)]
        with open(p, 'w', encoding='utf-8') as f:
            f.writelines(json.dumps(r) + '\n' for r in rows)
        self.assertEqual(len(P.history_read()), 6000)
        self.patch(P, 'HISTORY_MAX', 1000)
        self.assertEqual([e['title'] for e in P.history_read()], ['0', '1', '2'] + [str(i) for i in range(5003, 6000)])
        P.history_prune()
        with open(p, encoding='utf-8') as f:
            self.assertEqual(f.read().count('\n'), 1000)

    def test_the_window_names_the_same_limits(self):
        with open(os.path.join(os.path.dirname(P.__file__), 'native', 'EllisNative', 'Core', 'Store.cs'), encoding='utf-8') as f:
            text = f.read()
        self.assertIn(f'KeptEvents = {P.HISTORY_MAX:_};', text)
        self.assertIn(f'MostEvents = {P.HISTORY_SHOWN:_};', text)

    def test_the_history_does_not_fill_the_disk(self):
        p = self.history()
        self.patch(P, 'HISTORY_BYTES', 40_000)
        P.history_add('critical', 'found')
        for i in range(200):
            P.history_add('info', str(i), 'x' * 900)
        self.assertLessEqual(os.path.getsize(p), 52_000)
        P.history_prune()
        self.assertLessEqual(os.path.getsize(p), 40_000)
        titles = [e['title'] for e in P.history_read()]
        self.assertEqual((titles[0], titles[-1]), ('found', '199'))
        self.assertGreater(len(titles), 25)

    def test_the_list_of_errors_does_not_fill_the_disk(self):
        p = os.path.join(_env.work_dir('crash'), 'crash.log')
        self.patch(A, 'CRASH_LOG', p)
        self.patch(A, 'CRASH_MAX', 20_000)
        for i in range(300):
            try:
                raise ValueError(f'number {i}')
            except ValueError:
                A.log_crash('again')
        with open(p, encoding='utf-8') as f:
            text = f.read()
        self.assertLess(len(text), 21_000)
        self.assertTrue(text.startswith('--- '))
        self.assertIn('number 299', text)
        self.assertIn('number 290', text)

    def test_a_history_file_with_windows_line_ends_and_damaged_lines_is_still_read(self):
        p = self.history()
        now = datetime.datetime.now().isoformat(timespec='seconds')
        row = json.dumps({'time': now, 'level': 'info', 'title': 'x'}).encode()
        with open(p, 'wb') as f:
            f.write(row + b'\r\n\r\nnot json\r\n' + row)
        self.assertEqual(len(P.history_read()), 2)

    def test_old_entries_leave_the_disk_while_ellis_keeps_running(self):
        p = self.history()
        old = (datetime.datetime.now() - datetime.timedelta(days=90)).isoformat(timespec='seconds')
        with open(p, 'w', encoding='utf-8') as f:
            f.write(json.dumps({'time': old, 'level': 'info', 'title': 'long ago'}) + '\n')
        c = self.core()
        for name in ('_auto_intel', '_auto_update', '_remind', '_observe_clock', 'tell_update_result'):
            setattr(c, name, lambda: None)
        prune = self.patch(P, 'history_prune', wraps=P.history_prune)

        def rounds(n):
            c.auto_stop = mock.Mock()
            c.auto_stop.wait.side_effect = [False] * n + [True]
            c._auto_worker()
        rounds(3)
        self.assertEqual(prune.call_count, 0, 'the start of Ellis already did it')
        c._history_pruned = time.monotonic() - 25 * 3600
        rounds(3)
        self.assertEqual(prune.call_count, 1, 'once a day, not every round')
        with open(p, encoding='utf-8') as f:
            self.assertEqual(f.read(), '')

    def test_one_odd_file_name_does_not_stop_the_export(self):
        self.history()
        P.history_add('high', 'first', path='C:\\x\\plain \u00e5.exe')
        P.history_add('high', 'second', path='C:\\x\\odd\ud800name.exe')
        P.history_add('high', 'third')
        d = _env.work_dir('export')
        c = self.core()
        with mock.patch.dict(sys.modules, webview=types.SimpleNamespace(FileDialog=types.SimpleNamespace(SAVE=1))):
            for fmt in ('csv', 'html'):
                out = os.path.join(d, 'h.' + fmt)
                c.window = mock.Mock()
                c.window.create_file_dialog.return_value = [out]
                r = c.history_export(fmt)
                self.assertEqual((r['ok'], r.get('rows')), (True, 3), fmt)
                with open(out, encoding='utf-8-sig', newline='') as f:
                    text = f.read()
                for word in ('first', 'second', 'third', 'plain \u00e5.exe', 'odd\\ud800name.exe'):
                    self.assertIn(word, text, fmt)
                if fmt == 'csv':
                    self.assertEqual(len(list(csv.reader(io.StringIO(text)))), 4)

    def test_passwords_in_older_entries_are_not_exported(self):
        old = {'time': '2026-12-01 10:00:00', 'level': 'high', 'source': 'x', 'path': '', 'title': 'tool.exe --password=Example-1234',
               'detail': 'The command line: tool.exe --password=Example-1234 /quiet'}
        c = self.core()
        with mock.patch.object(P, 'history_read', return_value=[old, {'time': 'then', 'title': None}]), \
                mock.patch.dict(sys.modules, webview=types.SimpleNamespace(FileDialog=types.SimpleNamespace(SAVE=1))):
            for fmt in ('csv', 'html'):
                out = os.path.join(_env.work_dir('export'), 'h.' + fmt)
                c.window = mock.Mock()
                c.window.create_file_dialog.return_value = [out]
                self.assertEqual(c.history_export(fmt).get('rows'), 2)
                with open(out, encoding='utf-8-sig', newline='') as f:
                    text = f.read()
                self.assertIn('tool.exe --password=', text)
                self.assertNotIn('Example-1234', text, fmt)
        self.assertIn('Example-1234', old['title'])         # what is kept on the PC is not changed


class Report(unittest.TestCase):
    def sent(self, text):
        url = A.Core.report_wrong_url('b' * 64, 'high', [[-15, text]])
        return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['reasons'][0]

    def test_the_circl_answer_is_left_out_like_the_other_look_ups(self):
        for text in ('known file (CIRCL hashlookup: Some Product)', 'contains "a.exe" (high): known file (CIRCL hashlookup: Some (P)'):
            out = self.sent(text)
            self.assertIn('an online look-up you switched on has a result for it', out)
            self.assertNotIn('known file', out)
        self.assertIn('- -15 circle of friends', self.sent('circle of friends'))


class Stopping(Base):
    def setUp(self):
        self.win = os.path.join(_env.work_dir('win'), 'Windows')
        for d in ('Temp', 'Tasks', 'System32'):
            os.makedirs(os.path.join(self.win, d))
            with open(os.path.join(self.win, d, 'prog.exe'), 'wb') as f:
                f.write(b'MZ harmless')
        self.patch(P, 'windows_dir', return_value=self.win)
        p = mock.patch.dict(os.environ, SystemRoot=self.win)
        p.start()
        self.addCleanup(p.stop)

    def test_a_program_in_the_temp_folder_of_windows_can_be_stopped(self):
        for d in ('Temp', 'Tasks'):
            p = os.path.join(self.win, d, 'prog.exe')
            self.assertEqual((P.quarantine_refused(p), P.stop_refused(p), P.stop_refused('\\\\?\\' + p)), ('', '', ''))

    def test_windows_itself_and_ellis_are_still_not_stopped(self):
        for p in (os.path.join(self.win, 'System32', 'prog.exe'), os.path.join(self.win, 'explorer.exe'),
                  os.path.join(self.win, 'Temp', '..', 'System32', 'prog.exe')):
            self.assertEqual(P.stop_refused(p), 'it is part of Windows', p)
        self.assertEqual(P.stop_refused(sys.executable), 'it is Ellis itself')
        self.assertEqual(P.stop_refused(os.path.join(_env.TMP, 'other.exe')), '')

    @unittest.skipUnless(os.name == 'nt', 'junctions')
    def test_a_link_in_the_temp_folder_does_not_open_the_way_to_windows_files(self):
        import _winapi
        links = [os.path.join(self.win, 'Temp', f'link{i}') for i in range(12)]      # the old answer depended on the order of a set
        for x in links:
            _winapi.CreateJunction(os.path.join(self.win, 'System32'), x)
            self.addCleanup(os.rmdir, x)
        for x in links:
            p = os.path.join(x, 'prog.exe')
            self.assertTrue(P.quarantine_refused(p), p)
            self.assertEqual(P.stop_refused(p), 'it is part of Windows', p)

    def stop(self, gone):
        c = self.core()
        c._path_and_result = lambda it: ('C:\\x\\prog.exe', None)
        c.get_item = lambda iid: {'data': {}}
        c.quarantine = mock.Mock(return_value=['the real result'])
        self.patch(P, 'pids_running', return_value=[(11, 'prog.exe'), (12, 'prog.exe')])
        self.patch(P, 'stop_pids', return_value=gone)
        nap = self.patch(A.time, 'sleep')
        self.assertEqual(c.quarantine_stop('1'), ['the real result'])
        return self.logged(), nap.call_count

    def test_nothing_stopped_is_not_written_down_as_stopped(self):
        log, naps = self.stop([])
        self.assertEqual([x for x in log if x[0] == 'action'], [])
        self.assertEqual(naps, 0)
        self.assertIn('could not stop prog.exe (PID 11, 12)', log[-1][1])

    def test_a_partial_stop_names_both(self):
        log, naps = self.stop([12])
        self.assertIn(('action', 'stopped prog.exe (PID 12) to quarantine it'), log)
        self.assertTrue(any(lv == 'info' and 'could not stop prog.exe (PID 11)' in t for lv, t in log), log)

    def test_a_full_stop_is_written_as_before(self):
        log, naps = self.stop([11, 12])
        self.assertEqual((log, naps), ([('action', 'stopped prog.exe (PID 11, 12) to quarantine it')], 1))


class ThreatLists(Base):
    ANSWER = {'ok': True, 'hashes': 5, 'urls': 6, 'skipped': False, 'warnings': ['MalwareBazaar: no answer', 'URLhaus: server said 500']}

    def daily(self, answer):
        c = self.core(mb_key=GOOD_KEY)
        c.ledger, c.refresh_defender = None, lambda: None
        self.patch(E, 'intel_update', return_value=answer)
        return c._routine_worker('daily', ['intel'])['lines'][0]

    def test_the_daily_record_names_the_lists_that_failed(self):
        line = self.daily(self.ANSWER)
        self.assertIn('(not updated: MalwareBazaar, URLhaus)', line)
        self.assertNotIn('500', line)

    def test_a_full_update_reads_as_before(self):
        self.assertTrue(self.daily(dict(self.ANSWER, warnings=[])).endswith('5 malware fingerprints and 6 bad links on file'))

    def test_just_updated_with_a_failed_list_is_not_up_to_date(self):
        feeds = {'MalwareBazaar': {'ok': '', 'error': 'no answer'}, 'URLhaus': {'ok': 'x', 'error': ''}}
        line = self.daily({'ok': True, 'skipped': True, 'hashes': 5, 'urls': 6, 'feeds': feeds})
        self.assertNotIn('up to date', line)
        self.assertIn('(not updated: MalwareBazaar)', line)
        feeds['MalwareBazaar']['error'] = ''
        self.assertTrue(self.daily({'ok': True, 'skipped': True, 'hashes': 5, 'urls': 6, 'feeds': feeds}).endswith('already up to date'))

    def test_the_log_names_them_too(self):
        c = self.core(mb_key=GOOD_KEY)
        self.quiet()
        self.patch(E, 'intel_update', return_value=self.ANSWER)
        self.patch(E, '_intel', {'meta': {}})
        c._auto_intel()
        c.intel_update()
        texts = [t for lv, t in self.logged() if 'threat' in t]
        self.assertEqual(len(texts), 2)
        for t in texts:
            self.assertTrue(t.endswith('(not updated: MalwareBazaar, URLhaus)'), t)

    def test_a_cut_off_key_is_refused_when_it_is_saved(self):
        c = self.core()
        c._save_settings = lambda: None
        for bad in ('short-key', GOOD_KEY + '.', '"' + GOOD_KEY + '"'):
            r = c.set_setting('mb_key', bad)
            self.assertFalse(r['ok'], bad)
            self.assertNotIn(bad, r['error'])
        self.assertEqual(c.settings['mb_key'], '')
        self.assertTrue(c.set_setting('mb_key', ' ' + GOOD_KEY + ' ')['ok'])
        self.assertEqual(c.settings['mb_key'], GOOD_KEY)
        self.assertTrue(c.set_setting('mb_key', '')['ok'])
        self.assertTrue(c.set_setting('vt_key', 'short-key')['ok'], 'only the abuse.ch key has this form')

    def test_a_bad_key_saved_earlier_is_not_tried_every_two_minutes(self):
        c = self.core(mb_key='short-key')
        self.quiet()
        self.patch(E, '_intel', {'meta': {}})
        for _ in range(3):
            c._auto_intel()
        errors = [x for x in self.logged() if x[0] == 'error']
        self.assertEqual((self.connection_state.call_count, len(errors)), (1, 1))
        up = self.patch(E, 'intel_update', return_value={'ok': True})
        c.settings['mb_key'] = GOOD_KEY                              # a new key is tried at once
        c._auto_intel()
        up.assert_called_once()

    def test_a_failed_try_is_repeated_after_a_while(self):
        c = self.core(mb_key=GOOD_KEY)
        self.quiet()
        self.patch(E, '_intel', {'meta': {}})
        up = self.patch(E, 'intel_update', return_value={'ok': False, 'error': 'Another program has the threat list open.'})
        now = [1000.0]
        self.patch(A.time, 'monotonic', side_effect=lambda: now[0])
        c._auto_intel()
        c._auto_intel()
        self.assertEqual(up.call_count, 1)
        now[0] += 31 * 60
        c._auto_intel()
        self.assertEqual(up.call_count, 2)
        now[0] += 31 * 60
        up.side_effect = OSError(28, 'No space left on device')      # after the whole download: not again in two minutes
        with self.assertRaises(OSError):
            c._auto_intel()
        c._auto_intel()
        self.assertEqual(up.call_count, 3)


class Reminders(Base):
    def test_a_reminder_waits_for_the_full_screen_app_to_close(self):
        c = self.core(check_reminders=True, notify=True)
        c.window_visible = lambda: False
        c.REMIND_HOURS, c.REMIND_AFTER = (0, 24), 0
        c.daily_status, c.weekly_status = (lambda: {'last': None}), (lambda: {'due': True, 'last': None})
        c.streak_status = lambda: {'days': 0}
        c.state = {}
        self.quiet(quiet_now=True)
        c._remind()
        self.assertEqual((self.toast.call_count, c.state), (0, {}), 'nothing sent and nothing marked as sent')
        self.quiet_now.return_value = False
        c._remind()
        c._remind()
        self.assertEqual([a.args[0] for a in self.toast.call_args_list], ['Do your daily check', 'Do your weekly check'])


class Updates(Base):
    def ready(self, mode='auto', **k):
        c = self.core(update_check=mode)
        self.quiet()
        self.patch(A, 'FROZEN', True)
        self.patch(A.Core, 'UPDATE_DIR', _env.work_dir('upd'))
        c._update_model = lambda info: None
        self.info = dict(U.parse_release(release(), '1.0.0'), sha256='ab' * 32)
        self.check = self.patch(U, 'check', return_value=self.info)
        self.download = self.patch(U, 'download', return_value='C:/x/Setup.exe')
        self.launch = self.patch(U, 'launch')
        return c

    @staticmethod
    def gate(*states):
        return types.SimpleNamespace(lock=threading.Lock(), held={i: {'pid': i, 'state': s} for i, s in enumerate(states)})

    def test_an_automatic_update_does_not_let_a_paused_program_go(self):
        c = self.ready()
        c.monitor = types.SimpleNamespace(gate=self.gate('held'))
        c._auto_update()
        self.assertEqual((self.download.call_count, self.launch.call_count), (0, 0))
        self.assertIn('paused', self.toast.call_args.args[1])
        self.assertTrue(any('paused' in t for lv, t in self.logged()))
        self.assertNotIn('update_started', c.state)

    def test_a_program_paused_during_the_download_counts_too(self):
        c = self.ready()
        c.monitor = types.SimpleNamespace(gate=self.gate())
        self.download.side_effect = lambda *a, **k: c.monitor.gate.held.update({1: {'pid': 1, 'state': 'held'}}) or 'C:/x/Setup.exe'
        c._auto_update()
        self.launch.assert_not_called()

    def test_a_program_that_is_being_checked_is_waited_for(self):
        c = self.ready()
        c.monitor = types.SimpleNamespace(gate=self.gate('checking'))
        c.auto_stop = mock.Mock()
        c.auto_stop.wait.side_effect = lambda s: c.monitor.gate.held.clear() or False
        c._auto_update()
        self.assertEqual((c.auto_stop.wait.call_count, self.launch.call_count), (1, 1))

    def test_with_nothing_paused_it_installs_as_before(self):
        for monitor in (None, types.SimpleNamespace(gate=None), types.SimpleNamespace(gate=self.gate())):
            c = self.ready()
            c.monitor = monitor
            c._auto_update()
            self.launch.assert_called_once()

    def test_the_users_own_update_is_not_held_up(self):
        c = self.ready()
        c.monitor = types.SimpleNamespace(gate=self.gate('held'))
        c.update_info = self.info
        self.assertTrue(c.update_install()['ok'])
        self.launch.assert_called_once()

    def test_a_failed_check_does_not_count_as_a_check(self):
        c = self.ready('notify')
        self.check.return_value = dict(self.info, newer=False)
        c._auto_update()
        good = (datetime.datetime.now() - datetime.timedelta(days=2)).isoformat(timespec='seconds')
        c.state['update_checked'] = good
        self.check.return_value = {'ok': False, 'error': 'GitHub answered with an error (404).'}
        now = [5000.0]
        self.patch(A.time, 'monotonic', side_effect=lambda: now[0])
        for _ in range(3):
            c._auto_update()
        self.assertEqual(self.check.call_count, 2, 'not every two minutes')
        st = c.update_status()
        self.assertEqual((st['checked'], st.get('error')), (good, 'GitHub answered with an error (404).'))
        now[0] += 61 * 60
        c._auto_update()
        self.assertEqual(self.check.call_count, 3, 'and not only the next day')
        self.check.return_value = dict(self.info, newer=False)
        c.update_check()
        st = c.update_status()
        self.assertEqual(st['error'], '')
        self.assertGreater(st['checked'], good)

    def test_both_windows_show_the_failed_try(self):
        for text in (read('ui', 'app.js'), read('native', 'EllisNative', 'Views', 'SettingsExtras.cs')):
            self.assertTrue('The last try failed: ' in text)
            self.assertTrue('It was up to date at the last check that worked.' in text)


class Download(unittest.TestCase):
    """With Python's own HTTP answer, because it is the one that ends quietly when a connection is cut."""

    def answer(self, body, announced):
        sock = mock.Mock()
        head = b'HTTP/1.1 200 OK\r\n' + (b'' if announced is None else b'Content-Length: %d\r\n' % announced) + b'\r\n'
        sock.makefile.return_value = io.BytesIO(head + body)
        r = http.client.HTTPResponse(sock)
        r.begin()
        return r

    def fetch(self, body, announced):
        root = _env.work_dir('cut')
        full = b'MZ' + b'x' * 5000
        sums = f'{hashlib.sha256(full).hexdigest()}  Ellis-Setup-{V}.exe\n'.encode()
        info = U.parse_release(release(), '1.0.0')
        # (one that breaks off is asked for again a few times: here it breaks off every time)
        tries = [self.answer(body(full), announced(full)) for _ in range(1 + len(U.WAITS))]
        with mock.patch.object(U, '_open', side_effect=[FakeResp(sums), *tries]), mock.patch.object(U, 'WAITS', (0,) * len(U.WAITS)):
            try:
                return U.download(info, root)
            finally:
                self.left = os.listdir(root)

    def test_a_cut_short_installer_is_not_called_a_changed_one(self):
        with self.assertRaises(U.UpdateError) as cm:
            self.fetch(lambda b: b[:2500], len)
        self.assertIn('cut short', str(cm.exception))
        self.assertNotIn('SHA-256', str(cm.exception))
        self.assertEqual(self.left, [])

    def test_a_whole_one_and_one_without_a_length_still_work(self):
        for announced in (len, lambda b: None):
            self.assertTrue(self.fetch(lambda b: b, announced).endswith('.exe'))

    def test_a_changed_one_is_still_refused_as_changed(self):
        with self.assertRaises(U.UpdateError) as cm:
            self.fetch(lambda b: b[:-1] + b'y', len)
        self.assertIn('SHA-256', str(cm.exception))

    def test_small_answers_are_checked_too(self):
        with mock.patch.object(U, '_open', return_value=self.answer(b'{"tag_name"', 500)):
            self.assertIn('cut short', U.check('1.0.0')['error'])
        with mock.patch.object(U, '_open', return_value=self.answer(b'x' * 30, 30)):
            self.assertEqual(U._get('u', 30, 'a'), b'x' * 30)
        with mock.patch.object(U, '_open', return_value=self.answer(b'x' * 40, 40)):
            with self.assertRaises(U.UpdateError) as cm:
                U._get('u', 30, 'a')
            self.assertIn('more data', str(cm.exception))


class Import(Base):
    def weaker(self, now, new):
        c = self.core()
        c.settings.update(now)
        p = os.path.join(_env.work_dir('settings'), 's.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump({'ellis_settings': 1, 'settings': new}, f)
        r = c.settings_read_file(p)
        self.assertTrue(r['ok'])
        return sorted(r['weaker'])

    def test_every_protection_a_file_lowers_is_named(self):
        on = {k: True for k in (*A.PROTECTIVE_SETTINGS, 'notify', 'auto_intel', 'start_with_windows')}
        self.assertEqual(self.weaker(on, {k: False for k in on}), sorted(on))
        self.assertEqual(self.weaker({'gatekeeper': 'block'}, {'gatekeeper': 'watch'}), ['gatekeeper'])
        self.assertEqual(self.weaker({'watch_folders': 'downloads,desktop'}, {'watch_folders': 'desktop,documents'}), ['watch_folders'])
        self.assertEqual(self.weaker({'trusted_launchers': 'Example A'}, {'trusted_launchers': 'Example A; Example B'}), ['trusted_launchers'])
        self.assertEqual(self.weaker({'trusted_launchers': 'Example A; Example B'}, {'trusted_launchers': 'example b'}), [])

    def test_switching_on_and_other_changes_are_no_warning(self):
        off = {k: False for k in A.PROTECTIVE_SETTINGS}
        self.assertEqual(self.weaker(off, {k: True for k in off}), [])
        self.assertEqual(self.weaker({'gatekeeper': 'off', 'watch_folders': 'desktop', 'show_clean': True, 'quiet_mode': True},
                                     {'gatekeeper': 'block', 'watch_folders': 'desktop,downloads', 'show_clean': False,
                                      'quiet_mode': False}), [])

    def test_both_windows_use_that_list(self):
        js, cs = read('ui', 'app.js'), read('native', 'EllisNative', 'Views', 'SettingsExtras.cs')
        self.assertTrue('r.weaker' in js)
        self.assertTrue('J.Arr(r, "weaker")' in cs)
        for text in (js, cs):
            self.assertTrue('Ellis will no longer start with Windows' in text)
            self.assertTrue('This file switches off or weakens ' in text)
            self.assertIsNone(re.search(r'\^\(realtime\|rt_', text), 'the old, shorter list')


if __name__ == '__main__':
    unittest.main()

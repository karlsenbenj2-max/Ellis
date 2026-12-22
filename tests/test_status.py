# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis must not say "Protected" when protection has stopped, is failing, or cannot be confirmed."""
import threading
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import protect as P
import app as A
from tests.test_quarantine import put


def mon(**kw):
    checks = {name: {'enabled': True, 'ok': True, 'error': ''} for name, key, every in P.Monitor.CHECKS}
    for name, c in (kw.pop('checks', None) or {}).items():
        checks[name].update(c)
    m = {'alive': True, 'beat_age': 1.0, 'start_error': '', 'queued': 0, 'checks': checks}
    m.update(kw)
    return m


class Summary(unittest.TestCase):
    def state(self, *a, **kw):
        return P.protection_summary(*a, **kw)['state']

    def test_protected_only_when_everything_is_confirmed(self):
        self.assertEqual(P.protection_summary(True, mon(), 'active'), {'state': 'protected', 'problems': []})
        self.assertEqual(self.state(True, mon(), 'passive'), 'protected')

    def test_unknown_antivirus_is_never_protected(self):
        for mode in ('unknown', '', None, 'something-new'):
            self.assertEqual(self.state(True, mon(), mode), 'partial', mode)
        self.assertEqual(self.state(True, mon(), 'unknown', True), 'checking')

    def test_no_antivirus(self):
        self.assertEqual(self.state(True, mon(), 'off'), 'partial')

    def test_monitor_not_running(self):
        self.assertEqual(self.state(False, None, 'active'), 'off')
        self.assertEqual(self.state(True, None, 'active'), 'off')
        self.assertEqual(self.state(True, mon(alive=False), 'active'), 'off')

    def test_stuck_loop(self):
        self.assertEqual(self.state(True, mon(beat_age=P.BEAT_LIMIT + 1), 'active'), 'partial')

    def test_core_check_switched_off(self):
        for name in P.CORE_CHECKS:
            p = P.protection_summary(True, mon(checks={name: {'enabled': False}}), 'active')
            self.assertEqual(p['state'], 'partial')
            self.assertIn('switched off', p['problems'][0])
        # an optional check that is off is the user's choice and does not change the readout
        self.assertEqual(self.state(True, mon(checks={'network': {'enabled': False}}), 'active'), 'protected')

    def test_failing_check(self):
        p = P.protection_summary(True, mon(checks={'network': {'ok': False, 'error': 'OSError: boom'}}), 'active')
        self.assertEqual(p['state'], 'partial')
        self.assertIn('boom', p['problems'][0])
        # failing but switched off: not counted
        self.assertEqual(self.state(True, mon(checks={'network': {'ok': False, 'enabled': False}}), 'active'), 'protected')

    def test_start_problem(self):
        self.assertEqual(self.state(True, mon(start_error='OSError: x'), 'active'), 'partial')

    def test_checking_does_not_hide_a_real_problem(self):
        self.assertEqual(self.state(True, mon(beat_age=9999), 'unknown', True), 'partial')


class MonitorHealth(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.m = P.Monitor({'notify': False}, self.events.append)

    def test_check_health(self):
        m = self.m
        m.poll_network = mock.Mock(side_effect=OSError('boom'))
        for n in range(m.FAILS_TO_REPORT - 1):
            self.assertFalse(m.run_check('network'))
            self.assertTrue(m.status()['checks']['network']['ok'])       # one blip is not a failure
        m.run_check('network')
        c = m.status()['checks']['network']
        self.assertFalse(c['ok'])
        self.assertIn('boom', c['error'])
        m.poll_network = mock.Mock()
        self.assertTrue(m.run_check('network'))
        self.assertTrue(m.status()['checks']['network']['ok'])

    def test_not_started_is_not_alive(self):
        self.assertFalse(self.m.status()['alive'])
        self.assertEqual(P.protection_summary(True, self.m.status(), 'active')['state'], 'off')

    def test_run_always_marks_itself_stopped(self):
        """If the loop dies for any reason, stop_ev is set, so nothing can go on believing the monitor runs."""
        m = self.m
        with mock.patch.object(m, 'snapshot_files', return_value={}), \
                mock.patch.object(P.S, 'list_processes', return_value=[]), \
                mock.patch.object(P.S, 'autostart_entries', return_value={}), \
                mock.patch.object(P.S, 'reg_values', return_value={}), \
                mock.patch.object(P.S, 'tcp_table', return_value=[]), \
                mock.patch.object(P, 'removable_drives', return_value=[]), \
                mock.patch.object(m.stop_ev, 'wait', side_effect=RuntimeError('loop died')):
            with self.assertRaises(RuntimeError):
                m.run()
        self.assertTrue(m.stop_ev.is_set())

    def test_queue_is_bounded_and_drops_nothing_silently(self):
        m = self.m
        m.SCAN_QUEUE_MAX = 3
        self.assertTrue(all(m.queue_scan(f'C:\\x\\{i}.exe', 'new') for i in range(3)))
        self.assertFalse(m.queue_scan('C:\\x\\late.exe', 'new'))         # caller keeps it pending
        self.assertTrue(m.queue_scan('C:\\x\\0.exe', 'new'))             # already waiting
        self.assertEqual(len(m.scan_q), 3)
        self.assertTrue(m.queue_scan('C:\\x\\running.exe', 'started', urgent=True))
        self.assertEqual(m.scan_q[0][0], 'C:\\x\\running.exe')

    def test_unreadable_file_is_retried_then_reported(self):
        m = self.m
        d = _env.work_dir('locked')
        path = d + '\\new.exe'
        put(path, b'harmless')
        err = {'path': path, 'name': 'new.exe', 'level': 'low', 'error': 'PermissionError', 'score': 0, 'verdict': ''}
        with mock.patch.object(P.E, 'scan_files', return_value=[err]):
            for n in range(len(m.RETRY_DELAYS)):
                m.scan_one(path, 'New file')
                self.assertIn(path.lower(), m.retry_due, n)
                self.assertFalse(self.events)                            # nothing claimed yet
                m.retry_due[path.lower()] = (0, path, 'New file')        # make it due now
                m.poll_retries()
                self.assertEqual(len(m.scan_q), 1)
                m.scan_q.clear(); m.scan_keys.clear()
            m.scan_one(path, 'New file')
        self.assertEqual(len(self.events), 1)
        self.assertIn('Could not check', self.events[0]['title'])
        self.assertIn('NOT been checked', self.events[0]['detail'])
        self.assertNotIn(path.lower(), m.retry_due)

    def test_scan_thread_survives_a_scanner_crash(self):
        m = self.m
        done = threading.Event()
        calls = []

        def scan(path, why):
            calls.append(path)
            if len(calls) == 1:
                raise RuntimeError('scanner bug')
            done.set()
        m.scan_one = scan
        t = threading.Thread(target=m._scan_loop, daemon=True)
        with mock.patch.object(P, 'background_thread'):
            t.start()
            m.queue_scan('C:\\x\\a.exe', 'new')
            m.queue_scan('C:\\x\\b.exe', 'new')
            self.assertTrue(done.wait(5))
        m.stop()
        t.join(5)
        self.assertEqual(calls, ['C:\\x\\a.exe', 'C:\\x\\b.exe'])


class FakeMonitor:
    def __init__(self, alive=True):
        self.alive, self.stop_ev = alive, threading.Event()

    def is_alive(self):
        return self.alive

    def status(self):
        return mon(alive=self.alive and not self.stop_ev.is_set())


class Watchdog(unittest.TestCase):
    def core(self):
        c = object.__new__(A.Core)
        c.lock = threading.RLock()
        c.settings = {'realtime': True, 'notify': False}
        c.quitting = c.smoke = c.gave_up = False
        c.restarts, c.prot_last, c.started_ts = [], None, time.time() - 1000
        c.defender = {'mode': 'active', 'av_name': '', 'answered': True}
        c.monitor = FakeMonitor()
        c.sent, c.notices, c.starts = [], [], 0
        c.emit = lambda typ, **f: c.sent.append((typ, f))
        c.notice = lambda level, text: c.notices.append((level, text))
        c.update_tray = lambda: None
        c.window_visible = lambda: True

        def start():
            c.starts += 1
            c.monitor = FakeMonitor()
        c.start_monitor = start
        return c

    def test_healthy(self):
        c = self.core()
        with mock.patch.object(A.P, 'log_event'):
            self.assertEqual(c.watch_once()['state'], 'protected')
        self.assertEqual(c.starts, 0)

    def test_dead_monitor_is_restarted_and_said(self):
        c = self.core()
        c.watch_once()
        c.monitor.alive = False
        with mock.patch.object(A.P, 'log_event') as log:
            self.assertEqual(c.watch_once()['state'], 'protected')
        self.assertEqual(c.starts, 1)
        self.assertTrue(c.notices)
        self.assertTrue(any('stopped unexpectedly' in str(x) for x in log.call_args_list))

    def test_gives_up_loudly_and_never_says_protected(self):
        c = self.core()
        c.watch_once()
        with mock.patch.object(A.P, 'log_event'), mock.patch.object(A.P, 'toast'):
            for n in range(c.MAX_RESTARTS):
                c.monitor.alive = False
                c.watch_once()
            c.monitor.alive = False
            p = c.watch_once()
        self.assertEqual(c.starts, c.MAX_RESTARTS)
        self.assertEqual(p['state'], 'off')
        self.assertTrue(c.gave_up)
        self.assertEqual(c.notices[-1][0], 'critical')
        self.assertEqual(c.sent[-1][0], 'protection')
        self.assertEqual(c.sent[-1][1]['protection']['state'], 'off')

    def test_turned_off_on_purpose_is_left_alone(self):
        c = self.core()
        c.settings['realtime'] = False
        c.monitor = None
        self.assertEqual(c.watch_once()['state'], 'off')
        self.assertEqual(c.starts, 0)

    def test_antivirus_unknown_after_start_up(self):
        c = self.core()
        c.defender = {'mode': 'unknown', 'av_name': '', 'answered': False}
        self.assertEqual(c.protection()['state'], 'partial')
        c.started_ts = time.time()
        self.assertEqual(c.protection()['state'], 'checking')

    def test_drop_from_protected_is_logged(self):
        c = self.core()
        with mock.patch.object(A.P, 'log_event') as log:
            c.publish_protection()
            c.defender = {'mode': 'off', 'av_name': '', 'answered': True}
            c.publish_protection()
        self.assertTrue(any('real-time protection needs attention' in str(x) for x in log.call_args_list))


if __name__ == '__main__':
    unittest.main()

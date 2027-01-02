# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the window shows while Ellis works: how many things were checked today, hour by hour, the last ones, and a running scan."""
import datetime
import json
import threading
import time
import unittest
from unittest import mock

from tests import _env
import app as A
import engine as E
import protect as P


def core():
    c = A.Core.__new__(A.Core)
    c.day, c.day_hours, c.day_new, c.day_told, c.day_lock = None, [0] * 24, [], 0.0, threading.Lock()
    c.sent, c.state, c.lock, c._save_state = [], {}, threading.RLock(), lambda: True
    c.emit = lambda typ, **f: c.sent.append(dict(f, type=typ))
    return c


class Today(unittest.TestCase):
    def test_counted_by_the_hour(self):
        c = core()
        c.note_checks([('a.zip', 'download', 'low'), ('b.exe', 'program', 'high')])
        c.note_checks([], 500)
        t = c.today()
        self.assertEqual((t['total'], max(t['hours']), len(t['hours'])), (502, 502, 24))
        self.assertEqual([x['name'] for x in c.sent[0]['items']], ['a.zip', 'b.exe'])
        self.assertRegex(c.sent[0]['items'][0]['at'], r'^\d\d:\d\d:\d\d$')

    def test_at_most_twice_a_second_and_the_last_ones_still_come(self):
        c = core()
        for i in range(300):
            c.note_checks([(f'{i}.txt', 'download', 'low')])
        self.assertLessEqual(len(c.sent), 2)
        end = time.monotonic() + 5
        while c.sent[-1]['today']['total'] != 300 and time.monotonic() < end:
            time.sleep(0.05)
        self.assertEqual((c.sent[-1]['today']['total'], c.sent[-1]['items'][-1]['name']), (300, '299.txt'))
        self.assertTrue(all(len(x['items']) <= A.LINES for x in c.sent))

    def test_a_new_day_starts_at_nothing(self):
        c = core()
        c.note_checks([], 7)
        c.day -= datetime.timedelta(days=1)
        self.assertEqual(c.today()['total'], 0)
        c.note_checks([], 2)
        self.assertEqual(c.today()['total'], 2)


class Scan(unittest.TestCase):
    def test_speed_and_last_files(self):
        c = core()
        live = A.Live(c)
        for i in range(30):
            live.add({'path': f'C:\\{i}.exe', 'level': 'low', '_again': i % 2})
        now = live.marks[-1][0]
        with mock.patch.object(A.time, 'monotonic', lambda: now + 2):
            d = live.now(3000)
        self.assertEqual((d['rate'], d['reused'], len(d['recent']), d['recent'][-1]), (1500.0, 15, A.LINES, ['C:\\29.exe', 'low']))
        self.assertEqual(c.today()['total'], 30)
        self.assertEqual([(x['name'], x['what']) for x in c.sent[-1]['items']], [('29.exe', 'scan')])
        self.assertEqual(live.now(3000)['recent'], [], 'each file once')

    def test_files_of_an_event_that_waits_are_not_lost(self):
        import collections
        c = A.Core.__new__(A.Core)
        c.q, c.q_lock, c.prog_slots = collections.deque(maxlen=50), threading.Lock(), {}
        for i in range(3):
            c.emit('scan_progress', done=i, recent=[[f'{i}', 'low']])
        ev, = c.poll()
        self.assertEqual((ev['done'], [x[0] for x in ev['recent']]), (2, ['0', '1', '2']))

    def test_fewer_at_once_in_a_game_or_on_battery(self):
        for game, battery, want in ((False, False, None), (True, False, 2), (False, True, 2)):
            c = core()
            with mock.patch.object(P, 'fullscreen_busy', return_value=game), mock.patch.object(P, 'on_battery', return_value=battery):
                self.assertEqual(c._hands_now(), want)

    def test_short_breaks_by_the_clock(self):
        c, slept = core(), []
        c.breath_at, c.scan_run = 0.0, threading.Event()
        c.scan_run.set()
        with mock.patch.object(P, 'idle_seconds', return_value=0), mock.patch.object(A.time, 'sleep', slept.append):
            for _ in range(1000):
                c._scan_gate(threading.Event())
        self.assertLessEqual(len(slept), 2)


class AfterARestart(unittest.TestCase):
    def test_the_day_goes_on(self):
        c, kept = core(), []
        c.state, c.lock, c._save_state = {}, threading.RLock(), lambda: kept.append(json.loads(json.dumps(c.state)))
        c.note_checks([], 40)
        c.note_checks([], 2)
        c.keep_day()
        again = core()
        again.state = kept[-1]
        again._day_before()
        self.assertEqual(again.today(), c.today())
        self.assertEqual(again.today()['total'], 42)
        for odd in ({}, {'date': '2020-01-01', 'hours': [9] * 24}, {'date': again.today()['date'], 'hours': ['x'] * 24}, 'x'):
            new = core()
            new.state = {'day': odd}
            new._day_before()
            self.assertEqual(new.today()['total'], 0)

    def test_a_finding_in_a_scan_is_what_the_log_shows(self):
        c = mock.Mock()
        live = A.Live(c)
        for i in range(50):
            live.add({'path': f'C:\\x\\{i}.py', 'level': 'high' if i == 5 else 'low'})
        with mock.patch.object(A.time, 'monotonic', return_value=time.monotonic() + 1):
            live.now(50)
        c.note_checks.assert_called_once_with([('5.py', 'scan', 'high')], 50)


class SystemCheck(unittest.TestCase):
    def test_the_parts_run_at_the_same_time_and_stay_in_order(self):
        c, both = core(), threading.Barrier(3, timeout=10)
        c.lock, c.checking, c.state, c._save_state, c.refresh_defender = threading.RLock(), False, {}, lambda: None, lambda: None
        c.register = lambda kind, data, prefix: prefix
        done = threading.Event()
        c.emit = lambda typ, **f: (c.sent.append(dict(f, type=typ)), typ == 'findings' and done.set())

        def part(i):
            def run():
                both.wait()                                     # goes on only when all three are at work
                time.sleep(0.05 * (3 - i))                      # and the last one is ready first
                if i == 1:
                    raise OSError('x')
                return [A.S.finding('a', 'low', f'part {i}')]
            return f'Part {i}', run
        with mock.patch.object(A, 'CHECKS', {str(i): part(i) for i in range(3)}), mock.patch.object(A, 'log_crash') as crash:
            self.assertTrue(c.run_check('all')['ok'])
            self.assertTrue(done.wait(20))
        self.assertEqual([x['title'] for x in c.sent[-1]['items']], ['part 0', 'part 2', 'Part 1: check failed'])
        self.assertEqual((crash.call_count, c.last_check_failed, c.checking), (1, ['Part 1'], False))
        steps = [x for x in c.sent if x['type'] == 'check_progress']
        self.assertEqual(([x['step'] for x in steps], steps[0]['steps']), ([1, 2, 3], 3))


class Protection(unittest.TestCase):
    def test_what_was_checked_is_told_without_the_command(self):
        m = P.Monitor.__new__(P.Monitor)
        seen = []
        m.on_check = lambda *a: seen.append(a)
        m.said_lately = m.told_above = lambda *a: True
        m.note_said = lambda *a: None
        with mock.patch.object(P.S, 'check_process', return_value=[]):
            m.judge_command({'name': 'tool.exe', 'pid': 5, 'cmd': 'tool.exe --password secret'}, {})
        self.assertEqual(seen, [('tool.exe', 'command', 'low')])

    def test_a_window_that_fails_stops_no_check(self):
        m = P.Monitor.__new__(P.Monitor)
        m.on_check = mock.Mock(side_effect=RuntimeError('x'))
        m.checked('a', 'download', 'low')
        P.Monitor.__new__(P.Monitor).checked('a', 'download', 'low')


class InOrder(unittest.TestCase):
    def test_results_come_back_in_the_order_asked_for(self):
        import os
        d = _env.work_dir('inorder')
        ps = []
        for i in range(50):
            ps.append(os.path.join(d, f'{i}.py'))
            with open(ps[-1], 'w') as f:
                f.write(f'x = {i}\n')
        rs = E.scan_in_order(ps + ps[:3], {'defender': False})
        self.assertEqual([r['path'] for r in rs], ps)


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
""""Check my PC", the main button of Home, and the weekly check, the only check Ellis reminds of: the daily check and its
streak are gone, and what an earlier version saved for them stays where it is. The window's half of it, the advice with a
result and the short set-up are in native/tests/unit/MoreWindow.cs."""
import json
import os
import unittest
from unittest import mock

from tests.test_deep_scan_summaries import ScanBase

if os.name == 'nt':
    import app as A
    import protect as P
    import tzday as TZ

OLD_RUNS = [{'date': '2026-12-14', 'lines': ['a daily check of an earlier version']}]


@unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
class CheckPc(ScanBase):
    def ready(self):
        c = self.core()
        c.settings = dict(c.settings, notify=False)
        c.state['daily_history'] = list(OLD_RUNS)
        c.state.pop('weekly_history', None)
        return c

    def tasks(self, c):
        with mock.patch.object(A.threading, 'Thread') as t:
            r = c.check_pc()
        self.assertTrue(r['ok'], r)
        self.assertTrue(c.pc_running)
        return t.call_args.kwargs['args']

    def test_the_scan_and_the_system_check_as_often_as_wanted(self):
        c = self.ready()
        for _ in range(3):
            self.assertEqual(self.tasks(c), ('pc', ['threat', 'check']))
            c.pc_running = False

    def test_what_was_chosen_for_the_daily_check_changes_nothing(self):
        c = self.ready()
        c.settings['daily_tasks'] = 'intel,updates'
        self.assertEqual(self.tasks(c), ('pc', ['threat', 'check']))

    def test_not_while_something_runs(self):
        for busy in ('scan_busy', 'checking', 'pc_running', 'weekly_running'):
            with self.subTest(busy):
                c = self.ready()
                setattr(c, busy, True)
                with mock.patch.object(A.threading, 'Thread') as t:
                    self.assertFalse(c.check_pc()['ok'])
                t.assert_not_called()

    def run_it(self, kind, task):
        c, said = self.ready(), []
        c.emit = lambda k, **more: said.append((k, more))
        with mock.patch.object(c, 'start_scan', return_value={'ok': False, 'error': 'not in a test'}):
            rec = c._routine_worker(kind, [task])
        done = [more for k, more in said if k == kind and more['state'] == 'done']
        self.assertEqual([d['last'] for d in done], [rec])
        self.assertFalse(c.pc_running or c.weekly_running)
        self.assertEqual(c.state['daily_history'], OLD_RUNS, 'the records of an earlier version are left alone')
        return c

    def test_a_pc_check_is_no_weekly_check(self):
        c = self.run_it('pc', 'threat')
        self.assertNotIn('weekly_history', c.state)
        self.assertTrue(c.weekly_status()['due'])

    def test_a_weekly_check_is_recorded(self):
        self.assertEqual(len(self.run_it('weekly', 'full').state['weekly_history']), 1)

    def test_the_weekly_check_does_what_the_daily_one_did(self):
        for task in ('intel', 'check', 'updates'):
            self.assertIn(task, P.WEEKLY_TASKS)
        self.assertIn('full', P.WEEKLY_TASKS)                       # more than the threat scan and the quick scan

    def test_once_a_week(self):
        c = self.ready()
        now = TZ.now_utc()
        c.state['weekly_history'] = [{'date': TZ.day_of(now, c.tz_key()), 'utc': TZ.iso(now), 'tz': c.tz_key(), 'complete': True}]
        r = c.run_weekly()
        self.assertEqual((r['ok'], r['locked']), (False, True))
        left = TZ.parse(r['next_open']) - now
        self.assertTrue(0 < left.total_seconds() <= 7 * 86400 + 3600, left)     # (the week in which the clocks go back is an hour longer)
        self.assertEqual(TZ.to_local(TZ.parse(r['next_open']), c.tz_key()).strftime('%a %H:%M'), 'Mon 00:00')

    def test_no_word_of_a_daily_check_is_left(self):
        c = self.ready()
        state = json.dumps({'pc': c.pc_status(), 'weekly': c.weekly_status(), 'settings': sorted(P.DEFAULTS)})
        self.assertNotIn('daily', state)
        self.assertNotIn('streak', state)
        for name in ('run_daily', 'daily_run_now', 'daily_status', 'streak_status'):
            self.assertFalse(hasattr(A.Core, name) or hasattr(A.Api, name), name)

    def test_settings_of_an_earlier_version_keep_their_old_choice(self):
        with open(P.SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump({'daily_tasks': 'threat,check', 'check_reminders': False}, f)
        self.addCleanup(os.remove, P.SETTINGS_FILE)
        s = P.load_settings()
        self.assertEqual((s['daily_tasks'], s['check_reminders']), ('threat,check', False))

    def test_the_window_can_ask_for_it(self):
        api = A.Api.__new__(A.Api)
        api._c = mock.MagicMock()
        api._c.check_pc.return_value = {'ok': True}
        self.assertEqual(api.check_pc(), {'ok': True})


if __name__ == '__main__':
    unittest.main()

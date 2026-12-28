# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
""""Check my PC", the main button of Home: the first one of a day is the daily check, and it can be repeated after that. The
window's half of it, the advice with a result and the short set-up are in native/tests/unit/MoreWindow.cs."""
import datetime
import os
import unittest
from unittest import mock

from tests.test_deep_scan_summaries import ScanBase

if os.name == 'nt':
    import app as A

NOT_YET = datetime.datetime(2030, 1, 2, tzinfo=datetime.timezone.utc)


@unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
class CheckPc(ScanBase):
    def ready(self, done_today, tasks='threat,check'):
        c = self.core()
        c.settings = dict(c.settings, notify=False, daily_tasks=tasks)
        c.ledger = mock.MagicMock()
        c.ledger.can_start.return_value = (not done_today, NOT_YET if done_today else None)
        c.ledger.finish.return_value = {'counted': True}
        c.state.pop('daily_history', None)
        return c

    def tasks(self, c):
        with mock.patch.object(A.threading, 'Thread') as t:
            r = c.check_pc()
        self.assertTrue(r['ok'], r)
        self.assertTrue(c.daily_running)
        return t.call_args.kwargs['args']

    def test_the_first_of_a_day_is_the_daily_check(self):
        self.assertEqual(self.tasks(self.ready(False)), ('daily', ['threat', 'check'], False))

    def test_with_what_else_was_chosen_for_it(self):
        self.assertEqual(self.tasks(self.ready(False, 'intel,quick,updates')), ('daily', ['intel', 'threat', 'check', 'updates'], False))

    def test_it_can_be_repeated(self):
        c = self.ready(True, 'intel,updates')
        self.assertFalse(c.run_daily()['ok'])                       # the daily check itself stays once a day
        self.assertEqual(self.tasks(c), ('daily', ['threat', 'check'], True))

    def test_not_while_something_runs(self):
        for busy in ('scan_busy', 'checking', 'daily_running', 'weekly_running'):
            with self.subTest(busy):
                c = self.ready(True)
                setattr(c, busy, True)
                with mock.patch.object(A.threading, 'Thread') as t:
                    self.assertFalse(c.check_pc()['ok'])
                t.assert_not_called()

    def run_it(self, again):
        c = self.ready(again)
        c.state['daily_history'] = [{'date': '2030-01-01', 'lines': ['the daily check of today']}]
        said = []
        c.emit = lambda kind, **k: said.append((kind, k))
        with mock.patch.object(c, 'start_scan', return_value={'ok': False, 'error': 'not in a test'}):
            c._routine_worker('daily', ['threat'], again)
        self.assertFalse(c.daily_running)
        return c, [k for kind, k in said if kind == 'daily' and k['state'] == 'done'][0]['last']

    def test_a_repeat_leaves_the_streak_and_the_history_alone(self):
        c, last = self.run_it(True)
        c.ledger.begin.assert_not_called()
        c.ledger.finish.assert_not_called()
        self.assertEqual([r['lines'] for r in c.state['daily_history']], [['the daily check of today']])
        self.assertTrue(last['again'])
        self.assertNotIn('counted', last)

    def test_the_daily_check_still_counts(self):
        c, last = self.run_it(False)
        c.ledger.begin.assert_called_once()
        c.ledger.finish.assert_called_once()
        self.assertEqual(len(c.state['daily_history']), 2)
        self.assertNotIn('again', last)
        self.assertTrue(last['counted'])

    def test_the_window_can_ask_for_it(self):
        api = A.Api.__new__(A.Api)
        api._c = mock.MagicMock()
        api._c.check_pc.return_value = {'ok': True}
        self.assertEqual(api.check_pc(), {'ok': True})


if __name__ == '__main__':
    unittest.main()

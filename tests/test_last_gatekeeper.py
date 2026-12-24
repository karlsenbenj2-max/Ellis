# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A Block that came too late is said instead of being dropped without a word, and a new file that cannot be read yet
keeps its alarm when it is also looked at as a library beside a started program. Nothing real is started, paused or
closed here."""
import os
import threading
import unittest
from unittest import mock

from tests import _env
from tests.test_gatekeeper import wait_for
from tests.test_deep_gatekeeper_more import Gated, HIGH
import gatekeeper as GK
import protect as P


class LateBlock(Gated):
    def late(self, meanwhile, pid=5):
        """Answers "Block it" in a question that is still open after meanwhile(gate)."""
        go = threading.Event()
        self.addCleanup(go.set)
        g = self.gate(HIGH, lambda info: (go.wait(5), 'block')[1])
        self.start(g, pid)
        self.assertTrue(wait_for(lambda: self.asked))
        meanwhile(g)
        self.said.clear()
        go.set()
        return g

    def watch_only(self, g):
        self.mode = 'watch'
        g.look()

    def test_a_program_that_was_let_continue_meanwhile_is_said(self):
        for meanwhile in (self.watch_only, lambda g: g.close(), lambda g: g.allow(5)):
            self.late(meanwhile)
            self.assertTrue(wait_for(lambda: self.said))
            level, title, detail, path = self.said[0]
            self.assertEqual((level, path, len(self.said)), ('high', self.prog, 1))
            self.assertIn('did not block tool.exe', title)
            self.assertIn('still running', detail)
            self.assertIn('its file is not blocked', detail)
            self.assertEqual((self.win.resumed, self.win.ended, GK.is_locked(self.prog)), ([5], [], False))

    def test_a_file_that_is_blocked_already_is_not_called_unblocked(self):
        def meanwhile(g):
            self.watch_only(g)
            self.addCleanup(GK.unlock_file, self.prog)
            self.assertTrue(GK.lock_file(self.prog, {'name': 'tool.exe'})[0])
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: self.said))
        self.assertNotIn('not blocked', self.said[0][2])

    def test_one_that_is_gone_is_only_logged(self):
        def meanwhile(g):
            self.watch_only(g)
            del self.win.procs[5], self.win.paths[5]
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: any('not running any more' in t for t in self.logged)), self.logged)
        self.assertEqual(self.said, [])

    def test_one_that_has_ended_but_still_has_its_number_is_no_alarm(self):
        def meanwhile(g):
            self.watch_only(g)
            self.win.dead.add(5)
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: any('not running any more' in t for t in self.logged)), self.logged)
        self.assertEqual(self.said, [])


class RetryReason(unittest.TestCase):
    def setUp(self):
        for name in ('log_event', 'history_add', 'toast'):
            p = mock.patch.object(P, name)
            p.start()
            self.addCleanup(p.stop)
        self.events = []
        self.m = P.Monitor(dict(P.DEFAULTS, notify=False, auto_quarantine=False), self.events.append)
        d = _env.work_dir('retry')
        self.addCleanup(_env.remove_tree, d)
        self.dll = os.path.join(d, 'Version.dll')
        with open(self.dll, 'wb') as f:
            f.write(b'text')
        self.key = self.dll.lower()

    def scan(self, why, **result):
        r = dict({'path': self.dll, 'name': 'Version.dll', 'level': 'low', 'error': '', 'score': 0, 'verdict': ''}, **result)
        with mock.patch.object(P.E, 'scan_files', return_value=[r]), mock.patch.object(P.E, 'report', return_value='why'):
            self.m.scan_one(self.dll, why)

    def reason_after(self, *whys):
        for why in whys:
            self.scan(why, error='in use')
        return self.m.retry_due[self.key][2]

    def test_a_new_file_keeps_its_alarm(self):
        self.assertEqual(self.reason_after('New file', self.m.BESIDE), 'New file')
        self.m.retry_due[self.key] = (0, *self.m.retry_due[self.key][1:])        # make it due now
        self.m.poll_retries()
        path, why = self.m.scan_q.popleft()
        self.scan(why, level='high', score=70, verdict='High risk')
        self.assertEqual([e['level'] for e in self.events], ['high'])

    def test_a_new_file_wins_over_a_waiting_library(self):
        self.assertEqual(self.reason_after(self.m.BESIDE, 'New file'), 'New file')

    def test_only_a_library_stays_a_library(self):
        self.assertEqual(self.reason_after(self.m.BESIDE, self.m.BESIDE), self.m.BESIDE)


if __name__ == '__main__':
    unittest.main()

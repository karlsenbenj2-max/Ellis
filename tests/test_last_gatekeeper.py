# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A Block that comes after the program was let go still closes and blocks it, or says why not, and a new file that cannot be read yet
keeps its alarm when it is also looked at as a library beside a started program. Nothing real is started, paused or
closed here."""
import hashlib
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

    def blocked(self):
        self.addCleanup(GK.unlock_file, self.prog)
        return wait_for(lambda: self.win.ended and GK.is_locked(self.prog) and not GK.allow_has(HIGH['sha256'])
                        and any('is blocked from starting' in t for t in self.logged))

    def test_a_program_that_was_let_continue_meanwhile_is_closed_and_blocked(self):
        for meanwhile in (self.watch_only, lambda g: g.close(), lambda g: g.allow(5)):
            g = self.late(meanwhile)
            self.assertTrue(self.blocked(), self.logged)
            self.assertEqual((self.win.resumed, self.win.ended, self.said), ([5], [5], []))
            self.assertEqual((g.cleared, g.let_go), (set(), {}))
            self.assertTrue(any('It was closed now' in t for t in self.logged), self.logged)
            GK.unlock_file(self.prog)

    def test_other_copies_are_closed_with_it(self):
        def meanwhile(g):
            self.watch_only(g)
            self.start(g, 6, 7)
        self.late(meanwhile)
        self.assertTrue(self.blocked(), self.logged)
        self.assertTrue(wait_for(lambda: sorted(self.win.ended) == [5, 6, 7]), self.win.ended)

    def test_one_that_cannot_be_closed_is_said(self):
        def meanwhile(g):
            self.watch_only(g)
            self.win.admin.add(5)
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: self.said))
        level, title, detail, path = self.said[0]
        self.assertEqual((level, path, len(self.said)), ('high', self.prog, 1))
        self.assertIn('did not block tool.exe', title)
        self.assertIn('Windows would not close it', detail)
        self.assertIn('Its file is not blocked', detail)
        self.assertEqual((self.win.ended, GK.is_locked(self.prog)), ([], False))

    def test_another_file_at_the_same_place_is_left_alone(self):
        def meanwhile(g):
            self.watch_only(g)
            with open(self.prog, 'wb') as f:
                f.write(b'MZ' + b'\1' * 300)
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: self.said))
        self.assertIn('was changed since', self.said[0][2])
        self.assertEqual((self.win.ended, GK.is_locked(self.prog)), ([], False))

    def test_another_program_with_the_same_number_is_left_alone(self):
        other = os.path.join(self.tmp, 'other.exe')

        def meanwhile(g):
            self.watch_only(g)
            self.win.paths[5] = other
        self.late(meanwhile)
        self.assertTrue(wait_for(lambda: GK.is_locked(self.prog)), self.logged)
        self.addCleanup(GK.unlock_file, self.prog)
        self.assertEqual((self.win.ended, self.said), ([], []))

    def test_a_file_that_is_blocked_already_is_not_called_unblocked(self):
        def meanwhile(g):
            self.watch_only(g)
            self.win.admin.add(5)
            self.addCleanup(GK.unlock_file, self.prog)
            self.assertTrue(GK.lock_file(self.prog, {'name': 'tool.exe'})[0])
        with open(self.prog, 'rb') as f, mock.patch.dict(HIGH, sha256=hashlib.sha256(f.read()).hexdigest()):
            self.late(meanwhile)
            self.assertTrue(wait_for(lambda: self.said))
        self.assertIn('Windows would not close it', self.said[0][2])       # (blocking it did not change what is in it)
        self.assertNotIn('not blocked', self.said[0][2])

    def test_the_file_of_one_that_has_ended_is_blocked_without_an_alarm(self):
        def gone(g):
            self.watch_only(g)
            del self.win.procs[5], self.win.paths[5]

        def dead(g):
            self.watch_only(g)
            self.win.dead.add(5)

        def closed_from_outside(g):
            self.win.dead.add(5)
            g.sweep()
        for meanwhile in (gone, dead, closed_from_outside):
            self.late(meanwhile)
            self.assertTrue(wait_for(lambda: any('It had ended already' in t for t in self.logged) and GK.is_locked(self.prog)), self.logged)
            self.assertEqual((self.said, self.win.ended), ([], []))
            GK.unlock_file(self.prog)

    def test_the_question_in_the_app_counts_too(self):
        self.addCleanup(GK.unlock_file, self.prog)
        g = self.gate(HIGH, 'later')
        self.start(g, 8)
        self.assertTrue(wait_for(lambda: g.status()))
        since = g.status()[0]['since']
        self.watch_only(g)
        self.assertEqual(g.block(8, since + 1), (False, GK.NOT_PAUSED))      # not the program that was asked about
        self.assertEqual(self.win.ended, [])
        self.assertEqual((g.block(8, since), self.win.ended), ((True, ''), [8]))
        self.assertEqual(g.block(8, since), (False, GK.NOT_PAUSED))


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

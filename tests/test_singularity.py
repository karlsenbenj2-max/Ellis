# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Singularity (M1): circuit breaker, one finding counted once, and honest layer status. No real checks run."""
import threading
import unittest
from unittest import mock

from tests import _env
import singularity as SG


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class BreakerTest(unittest.TestCase):
    def test_trips_after_repeated_failures_and_recovers(self):
        c = Clock()
        b = SG.Breaker(clock=c)
        for i in range(SG.TRIP_FAILS - 1):
            self.assertFalse(b.record('network', False))
            c.t += 10
        self.assertTrue(b.record('network', False))
        self.assertFalse(b.allowed('network'))
        self.assertIn('network', b.paused())
        self.assertTrue(b.allowed('files'))                       # other checks carry on
        c.t += SG.PAUSE + 1
        self.assertTrue(b.allowed('network'))
        self.assertEqual(b.paused(), {})

    def test_spread_out_failures_do_not_trip(self):
        c = Clock()
        b = SG.Breaker(clock=c)
        for i in range(SG.TRIP_FAILS * 2):
            self.assertFalse(b.record('defender', False))
            c.t += SG.TRIP_WINDOW / (SG.TRIP_FAILS - 1) + 1
        self.assertTrue(b.allowed('defender'))

    def test_success_resets(self):
        b = SG.Breaker(clock=Clock())
        for i in range(SG.TRIP_FAILS - 1):
            b.record('files', False)
        b.record('files', True)
        self.assertFalse(b.record('files', False))


class SameProgramAgain(unittest.TestCase):
    def test_a_suspicious_program_that_is_used_every_day_pops_up_once_a_day(self):
        """Gatekeeper rates a program at every start. The same unchanged tool gave a notification each time."""
        import engine as E
        import protect as P
        c, shown, logged, kept = Clock(), [], [], []
        c.t = 1000.0
        m = P.Monitor(dict(P.DEFAULTS, notify=True), lambda e: None)
        m.dedup = SG.Dedup(c)

        def start(sha='a' * 64, score=35, level='medium', name='tool.exe', known=False):
            c.t += SG.DEDUP_WINDOW + 1
            r = E.new_result('C:\\t\\' + name, 10)
            r.update(name=name, sha256=sha, score=score, level=level, verdict='Suspicious', known_malware=known)
            n = len(shown)
            with mock.patch.object(E, 'scan_files', lambda *a, **k: [r]), mock.patch.object(P, 'should_auto_quarantine', lambda *a: False), \
                    mock.patch.object(P, 'toast', lambda *a, **k: shown.append(a) or True), \
                    mock.patch.object(P, 'log_event', lambda *a: logged.append(a)), mock.patch.object(P, 'history_add', lambda *a: kept.append(a)):
                m.scan_one(r['path'], f'Program started (PID {int(c.t)})')
            return len(shown) - n
        self.assertEqual([start() for _ in range(6)], [1, 0, 0, 0, 0, 0])
        self.assertEqual((len(logged), len(kept)), (6, 6))          # the Event log and the history have every start
        self.assertEqual(start(sha='b' * 64), 1)                    # another program at the same place
        self.assertEqual(start(score=44), 1)                        # rated worse than before
        self.assertEqual(start(name='other.exe'), 1)
        self.assertEqual([start(level='high', score=60) for _ in range(3)], [1, 1, 1])
        self.assertEqual([start(known=True, name='bad.exe') for _ in range(2)], [1, 1])
        self.assertEqual([start(sha='', name='unread.exe') for _ in range(2)], [1, 1])
        c.t += 86400
        self.assertEqual(start(), 1)


class DedupTest(unittest.TestCase):
    def test_same_finding_once(self):
        c = Clock()
        d = SG.Dedup(clock=c)
        k1 = SG.event_key('high', '12 files changed in 20 seconds', 'C:\\X')
        k2 = SG.event_key('high', '13 files changed in 20 seconds', 'c:\\x')
        self.assertEqual(k1, k2)
        self.assertFalse(d.seen(k1))
        self.assertTrue(d.seen(k2))
        c.t += SG.DEDUP_WINDOW + 1
        self.assertFalse(d.seen(k1))

    def test_monitor_says_a_repeat_once(self):
        import protect as P
        mon = P.Monitor.__new__(P.Monitor)
        mon.dedup, mon.settings = SG.Dedup(), {}
        shown = []
        mon.emit = shown.append
        with mock.patch.object(P, 'log_event'), mock.patch.object(P, 'history_add'):
            for pid in (100, 200):
                mon.say('high', f'odd.exe (PID {pid}) connected to 192.0.2.7:4444', '', 'C:\\x\\odd.exe')
            mon.say('info', 'Real-time protection started')
            mon.say('info', 'Real-time protection started')
        self.assertEqual(len([e for e in shown if e['level'] == 'high']), 1)
        self.assertEqual(len([e for e in shown if e['level'] == 'info']), 2)       # info is never held back


class Layers(unittest.TestCase):
    def status(self, **over):
        checks = {n: {'enabled': True, 'ok': True} for n in SG.CHECK_AGENT}
        checks.update(over)
        return {'alive': True, 'checks': checks}

    def test_honest_capabilities(self):
        ls = {l['name']: l for l in SG.layers({}, self.status(), {})}
        self.assertEqual(ls['Aegis']['state'], 'on')
        self.assertEqual(ls['Sentinel']['can'], 'detects')          # never claims to block
        self.assertFalse(any(l['can'] == 'blocks' for l in ls.values()))
        self.assertEqual(ls['Gatekeeper']['can'], 'pauses')         # and Gatekeeper says "pauses", not "blocks"
        self.assertEqual(ls['Gatekeeper']['state'], 'watching')     # until the user chooses Block
        on = {l['name']: l for l in SG.layers({'gatekeeper': 'block'}, self.status(), {})}
        self.assertEqual(on['Gatekeeper']['state'], 'on')
        off = {l['name']: l for l in SG.layers({'gatekeeper': 'block'}, None, {})}
        self.assertEqual(off['Gatekeeper']['state'], 'off')         # real-time protection is not running

    def test_failing_or_paused_check_shows_offline(self):
        ls = {l['name']: l for l in SG.layers({}, self.status(network={'enabled': True, 'ok': False}), {})}
        self.assertEqual(ls['Sentinel']['state'], 'offline')
        ls = {l['name']: l for l in SG.layers({}, self.status(), {'files': 300})}
        self.assertEqual(ls['Aegis']['state'], 'offline')

    def test_monitor_off(self):
        ls = {l['name']: l for l in SG.layers({}, None, {})}
        self.assertEqual(ls['Aegis']['state'], 'off')

    def test_every_monitor_check_belongs_to_an_agent(self):
        import protect as P
        self.assertEqual({n for n, k, e in P.Monitor.CHECKS}, set(SG.CHECK_AGENT))


if __name__ == '__main__':
    unittest.main()

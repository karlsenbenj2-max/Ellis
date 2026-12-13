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

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Rewind switched on in the app (trial). It is off unless the user turns it on; it only copies files into Ellis's own
folder by itself; a ransomware alarm stops the saving; a file is put back only when asked, after a confirmation outside
the page, and that can be undone. Everything here happens in temporary folders."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import protect as P
import app as A
import singularity as SG


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ellis-rw-')
        self.docs = os.path.join(self.tmp, 'Documents')
        os.makedirs(self.docs)
        self.store = os.path.join(self.tmp, 'data', 'Rewind')
        os.makedirs(os.path.dirname(self.store))
        self.logged = []
        for target, name, value in ((P, 'REWIND_DIR', self.store), (P.E, 'APP_DIR', os.path.dirname(self.store)),
                                    (P, 'rewind_folders', lambda: [self.docs]),
                                    (P, 'log_event', lambda lvl, text: self.logged.append(text))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        P._rewind.update(vault=None, cap=None, thread=None, last=0.0, stored=0, error='')
        self.addCleanup(lambda: P._rewind.update(vault=None, thread=None, last=0.0))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.s = dict(P.DEFAULTS, rewind=True)

    def write(self, name, data, age=0):
        p = os.path.join(self.docs, name)
        with open(p, 'wb') as f:
            f.write(data)
        if age:
            t = time.time() - age
            os.utime(p, (t, t))
        return p

    def core(self):
        c = object.__new__(A.Core)
        c.lock = threading.RLock()
        c.settings = self.s
        c.window, c.smoke = None, False
        c.realtime_on = lambda: True
        c._save_settings = lambda: None
        return c


class OffByDefault(Base):
    def test_it_is_off_unless_turned_on_and_then_nothing_is_stored(self):
        self.assertIs(P.DEFAULTS['rewind'], False)
        self.assertIn(P.DEFAULTS['rewind_cap'], P.REWIND_CAPS)
        self.assertTrue(P.valid_choice('rewind_cap', '5'))
        self.assertFalse(P.valid_choice('rewind_cap', '5000'))
        self.assertIn(('rewind', 'rewind', 30), P.Monitor.CHECKS)       # the monitor only runs it when the setting is on
        self.assertEqual(P.rewind_alarm(dict(P.DEFAULTS), 'x'), 0)
        self.assertFalse(os.path.exists(self.store))
        self.assertFalse(P.rewind_status(dict(P.DEFAULTS))['exists'])

    def test_turning_it_off_asks_like_other_protection(self):
        self.assertIn('rewind', A.PROTECTIVE_SETTINGS)

    def test_the_layer_says_what_it_is(self):
        ls = {x['name']: x for x in SG.layers(dict(P.DEFAULTS), None, {})}
        self.assertEqual((ls['Rewind']['state'], ls['Rewind']['can']), ('off', 'restores'))
        self.assertEqual({x['name']: x for x in SG.layers(self.s, None, {})}['Rewind']['state'], 'off')      # real-time is off
        self.assertEqual({x['name']: x for x in SG.layers(self.s, {'alive': True}, {})}['Rewind']['state'], 'on')
        self.assertEqual({x['name']: x for x in SG.layers({}, None, {})}['Rewind']['state'], 'off')


class SaveAndPutBack(Base):
    def test_an_alarm_stops_saving_and_the_good_version_comes_back(self):
        a = self.write('letter.txt', b'the good letter' * 50, age=7200)
        b = self.write('notes.txt', b'notes I am happy with' * 50, age=7200)
        self.assertEqual(P.rewind_snapshot(self.s), 2)
        v = P.rewind_vault(self.s)
        for e in v.index.values():                           # the versions were saved before the attack
            e['versions'][-1]['taken'] = time.time() - 3600
        v._save()
        self.write('letter.txt', os.urandom(900))            # the "attack": harmless random bytes in a temp folder
        self.assertEqual(P.rewind_alarm(self.s, 'many files rewritten'), 2)
        self.assertTrue(P.rewind_status(self.s)['frozen'])
        self.assertEqual(P.rewind_snapshot(self.s), 0)       # what the attack wrote is not taken in
        plan = P.rewind_plan(self.s, 10)
        self.assertEqual((plan['restore'], plan['sample']), (1, [a]))
        with open(a, 'rb') as f:
            self.assertNotEqual(f.read(), b'the good letter' * 50)      # looking changed nothing
        res = P.rewind_restore(self.s, 10)
        self.assertEqual((res['restored'], res['failed_count']), (1, 0))
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'the good letter' * 50)
        with open(b, 'rb') as f:
            self.assertEqual(f.read(), b'notes I am happy with' * 50)
        self.assertEqual(len(v.index[os.path.normcase(a)]['versions']), 2)   # what was replaced is kept: undoable
        P.rewind_resume(self.s)
        self.assertFalse(P.rewind_status(self.s)['frozen'])
        self.assertIsNone(P.rewind_status(self.s)['incident'])

    def test_only_the_listed_time_spans_are_taken(self):
        self.write('a.txt', b'x' * 100)
        P.rewind_snapshot(self.s)
        self.assertFalse(P.rewind_plan(self.s, 7)['ok'])
        self.assertTrue(P.rewind_plan(self.s, 60)['ok'])

    def test_clearing_removes_only_the_store(self):
        a = self.write('a.txt', b'x' * 100)
        P.rewind_snapshot(self.s)
        self.assertTrue(P.rewind_clear()['ok'])
        self.assertFalse(os.path.exists(self.store))
        self.assertTrue(os.path.exists(a))
        with mock.patch.object(P, 'REWIND_DIR', self.docs):            # a store path that is not Ellis's own: refused
            P.rewind_clear()
        self.assertTrue(os.path.exists(a))


class ThroughTheApp(Base):
    def test_putting_back_needs_a_yes_outside_the_page(self):
        a = self.write('letter.txt', b'good' * 200, age=7200)
        P.rewind_snapshot(self.s)
        v = P.rewind_vault(self.s)
        for e in v.index.values():
            e['versions'][-1]['taken'] = time.time() - 3600
        v._save()
        self.write('letter.txt', b'bad' * 200)
        c = self.core()
        self.assertNotIn('_items', c.rewind_plan(10))
        self.assertFalse(c.rewind_plan('10')['ok'])
        self.assertFalse(c.rewind_plan(True)['ok'])
        c.window = object()
        with mock.patch.object(A, 'native_confirm', lambda *a: False):
            self.assertEqual(c.rewind_restore(10)['error'], 'cancelled')
            self.assertEqual(c.rewind_clear()['error'], 'cancelled')
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'bad' * 200)
        self.assertTrue(os.path.isdir(self.store))
        with mock.patch.object(A, 'native_confirm', lambda *a: True):
            self.assertEqual(c.rewind_restore(10)['restored'], 1)
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'good' * 200)

    def test_the_page_can_call_them_and_nothing_else_new(self):
        names = A.bridge_names()
        for n in ('rewind_status', 'rewind_plan', 'rewind_restore', 'rewind_resume', 'rewind_clear'):
            self.assertIn(n, names)

    def test_the_alert_says_what_rewind_holds(self):
        self.write('a.txt', b'x' * 100)
        P.rewind_snapshot(self.s)
        m = object.__new__(P.Monitor)
        m.settings, m.ransom, said = self.s, mock.Mock(watchers={}, bad=set()), []
        m.ransom_alarms = [('files rewritten', ['why'], ['C:\\x\\a.txt'])]
        m.say = lambda *a: said.append(a)
        with mock.patch.object(P.S, 'list_processes', lambda **k: {}):
            m.poll_ransom()
        self.assertIn('Rewind has stopped saving and holds earlier versions of 1 of your files', said[0][2])
        self.assertTrue(P.rewind_vault(self.s).frozen())


class OneFileAndSooner(Base):
    """1.5.2: put one file back from a list, and save a changed file soon after it settles instead of waiting for
    the half-hourly walk."""

    def two_versions(self):
        a = self.write('report.txt', b'first draft ' * 30, age=7200)
        P.rewind_snapshot(self.s)
        self.write('report.txt', b'second draft ' * 30, age=3600)
        P.rewind_snapshot(self.s)
        self.write('other.txt', b'something else ' * 30)
        P.rewind_snapshot(self.s)
        return a

    def test_the_list_finds_files_and_their_versions(self):
        a = self.two_versions()
        r = P.rewind_files(self.s, 'REPORT')
        self.assertEqual((r['total'], r['files'][0]['path'], len(r['files'][0]['versions'])), (1, a, 2))
        self.assertEqual(P.rewind_files(self.s, '')['total'], 2)
        self.assertEqual(P.rewind_files(self.s, 'nothing-like-this')['total'], 0)
        self.assertNotIn('sha', r['files'][0]['versions'][0])

    def test_one_chosen_version_is_put_back_after_a_yes_and_it_can_be_undone(self):
        a = self.two_versions()
        self.write('report.txt', b'ruined ' * 30)
        oldest = P.rewind_files(self.s, 'report')['files'][0]['versions'][-1]['taken']
        c = self.core()
        c.window = object()
        with mock.patch.object(A, 'native_confirm', lambda *x: False):
            self.assertEqual(c.rewind_restore_one(a, oldest)['error'], 'cancelled')
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'ruined ' * 30)
        with mock.patch.object(A, 'native_confirm', lambda *x: True):
            self.assertTrue(c.rewind_restore_one(a, oldest)['ok'])
            self.assertFalse(c.rewind_restore_one(a, 12345.0)['ok'])                # no such version
            self.assertFalse(c.rewind_restore_one(self.docs + '\\..\\elsewhere.txt', oldest)['ok'])   # not a saved file
            self.assertFalse(c.rewind_restore_one(a, True)['ok'])
            self.assertFalse(c.rewind_restore_one(['x'], oldest)['ok'])
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'first draft ' * 30)
        self.assertEqual(len(P.rewind_files(self.s, 'report')['files'][0]['versions']), 3)   # the ruined text was kept
        for n in ('rewind_files', 'rewind_restore_one'):
            self.assertIn(n, A.bridge_names())

    def test_a_changed_file_is_saved_once_it_has_settled(self):
        w = object.__new__(P.RansomWatch)
        w.changed = {}
        a = self.write('fresh.txt', b'new words ' * 30)
        w.note(a)
        self.assertEqual(w.settled(120), [])                    # still being worked on
        w.changed[a] -= 500
        self.assertEqual(w.settled(120), [a])
        self.assertEqual(w.settled(120), [])                    # handed over once
        v = P.rewind_vault(self.s)
        self.assertEqual(v.save_paths([a, self.docs + '\\gone.txt']), 1)
        self.assertEqual(v.save_paths([a]), 0)                  # unchanged: nothing new
        v.freeze('alarm')
        self.write('fresh.txt', b'attack ' * 30)
        self.assertEqual(v.save_paths([a]), 0)                  # frozen: what an attack wrote is not taken in

    def test_the_change_list_is_bounded(self):
        w = object.__new__(P.RansomWatch)
        w.changed = {}
        for i in range(P.RansomWatch.CHANGED_MAX + 50):
            w.note(f'C:\\x\\{i}.txt')
        self.assertEqual(len(w.changed), P.RansomWatch.CHANGED_MAX)

    def test_the_monitor_saves_settled_files_between_walks(self):
        a = self.write('fresh.txt', b'new words ' * 30)
        m = object.__new__(P.Monitor)
        m.settings, m.stop_ev = self.s, threading.Event()
        m.ransom = mock.Mock(settled=lambda quiet: [a])
        P._rewind.update(last=time.time(), thread=None)          # a walk has just been done
        m.poll_rewind()
        P._rewind['thread'].join(10)
        self.assertEqual(P.rewind_files(self.s, 'fresh')['total'], 1)
        m.settings = dict(self.s, rewind=False)                  # off: nothing runs
        m.ransom = mock.Mock(settled=mock.Mock(side_effect=AssertionError('asked while off')))
        P._rewind['thread'] = None
        m.poll_rewind()
        self.assertIsNone(P._rewind['thread'])


if __name__ == '__main__':
    unittest.main()

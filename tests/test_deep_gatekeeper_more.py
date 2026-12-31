# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper: what could not be read is not let go as clean, a Block that did not fully work is said, other running
copies are closed with it, an old rating does not outlive a new threat list, and an answer is only ever used for the
program it was given about. Nothing real is started, paused or closed here."""
import ctypes
import json
import os
import re
import shutil
import subprocess
import threading
import unittest
from ctypes import wintypes as W
from unittest import mock

from tests import _env
from tests.test_gatekeeper import Base, FakeWin, wait_for
import gatekeeper as GK
import protect as P
import app as A
import selftest

E = GK.E
HIGH = {'level': 'high', 'verdict': 'High risk', 'score': 80, 'sha256': 'ab' * 32, 'reasons': [[30, 'It is not signed']]}
LOW = {'level': 'low', 'verdict': 'Low risk', 'score': 3}


class Procs(FakeWin):
    """FakeWin where a program that was closed is gone, and one started as administrator cannot be opened."""

    def __init__(self):
        super().__init__()
        self.admin = set()

    def open(self, pid, path):
        return None if pid in self.admin else super().open(pid, path)

    def end(self, h):
        super().end(h)
        self.procs.pop(h, None)
        self.paths.pop(h, None)
        return True


class Gated(Base):
    def gate(self, scan, answer=None, mode='block'):
        self.win, self.said, self.logged, self.asked, self.mode = Procs(), [], [], [], mode

        def ask(info):
            self.asked.append(info)
            return answer(info) if callable(answer) else answer
        g = GK.Gate(lambda: self.mode, scan if callable(scan) else lambda path, why: dict(scan),
                    lambda *a: self.said.append(a), lambda lvl, text: self.logged.append(text), win=self.win, own_pid=999,
                    ask=ask, signed=lambda p: False)
        g.look()
        self.addCleanup(g.release_all, 'the test is over')
        return g

    def start(self, g, *pids, path=None):
        for pid in pids:
            self.win.start(pid, path or self.prog)
        g.look()

    def lock_out(self, path):
        """Holds the file open so that nobody else may read it, as a program can do with its own file."""
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        k32.CreateFileW.restype = W.HANDLE
        k32.CloseHandle.argtypes = [W.HANDLE]
        h = k32.CreateFileW(path, 0x80000000, 0, None, 3, 0, None)
        self.assertNotEqual(h, W.HANDLE(-1).value)
        done = []

        def close():
            if not done:
                done.append(k32.CloseHandle(h))
        self.addCleanup(close)
        return close


class NotRead(Gated):
    def scan(self, path, why):
        return list(E.scan_files([path], {'defender': False}, total=1))[0]

    def test_a_program_that_cannot_be_read_stays_paused_and_is_asked_about(self):
        self.lock_out(self.prog)
        with mock.patch.object(GK, 'READ_MARGIN', GK.HOLD_DEADLINE - 0.5):
            g = self.gate(self.scan)
            self.start(g, 51)
            self.assertTrue(wait_for(lambda: self.asked or self.win.resumed))
        self.assertEqual((self.win.resumed, len(g.status()), g.cleared), ([], 1, set()))
        self.assertEqual(self.asked[0]['verdict'], 'Could not be checked')      # no "0/100", which reads as safe
        self.assertIn('could not read the file', self.asked[0]['reasons'][0])

    def test_one_that_can_be_read_a_moment_later_is_checked_and_goes_on(self):
        close = self.lock_out(self.prog)
        seen = []

        def scan(path, why):
            seen.append(self.scan(path, why))
            if len(seen) == 1:
                threading.Timer(0.2, close).start()
            return seen[-1]
        g = self.gate(scan)
        self.start(g, 52)
        self.assertTrue(wait_for(lambda: self.asked or self.win.resumed))
        self.assertEqual((self.win.resumed, self.asked), ([52], []))
        self.assertEqual([bool(r['error']) for r in seen], [True, False])

    def test_one_whose_file_is_gone_goes_on_but_is_not_remembered_as_checked(self):
        def scan(path, why):
            os.remove(path)
            return dict(LOW, error='the file disappeared')
        g = self.gate(scan)
        self.start(g, 53)
        self.assertTrue(wait_for(lambda: self.win.resumed == [53] and self.logged))
        self.assertEqual((self.asked, g.cleared), ([], set()))
        self.assertIn('could not be checked', self.logged[-1])

    def test_one_that_nobody_may_look_at_does_not_count_as_gone(self):
        real = os.stat

        def stat(p, *a, **k):
            if p == self.prog:
                raise PermissionError(13, 'Access is denied')
            return real(p, *a, **k)
        with mock.patch.object(os, 'stat', stat), mock.patch.object(GK, 'READ_MARGIN', GK.HOLD_DEADLINE - 0.1):
            g = self.gate(self.scan)
            self.start(g, 57)
            self.assertTrue(wait_for(lambda: self.asked or self.win.resumed))
            self.assertEqual((self.win.resumed, len(self.asked), g.cleared), ([], 1, set()))
            with mock.patch.object(GK.GL, 'add', lambda p: (False, 'Access is denied.')):
                self.assertIn('it can be started again', g.block(57)[1])

    def test_an_allowed_one_is_not_asked_about(self):
        for error in ({'error': 'in use'}, {'error': 'scanner error', 'crashed': True}):
            g = self.gate(dict(LOW, level='clean', allowed=True, **error))
            self.start(g, 54)
            self.assertTrue(wait_for(lambda: self.asked or self.win.resumed))
            self.assertEqual((self.asked, self.win.resumed), ([], [54]))

    def test_allow_holds_until_protection_is_started_again(self):
        with mock.patch.object(GK, 'READ_MARGIN', GK.HOLD_DEADLINE - 0.1):
            g = self.gate(dict(LOW, error='in use'), 'allow')
            self.start(g, 55)
            self.assertTrue(wait_for(lambda: self.win.resumed == [55]))
            g.forget_checked()                      # a new threat list does not take the user's answer back
            self.start(g, 56)
            self.assertEqual((self.win.suspended, GK.allowed_list()), ([55], []))
        # and the box does not promise more than that
        self.assertIn('until real-time protection is next started', A.gate_after_allow(self.asked[0]))
        self.assertIn('not pause this program again', A.gate_after_allow({'sha256': 'a' * 64}))


class Block(Gated):
    def test_a_file_that_cannot_be_blocked_is_said(self):
        g = self.gate(HIGH, 'block')
        with mock.patch.object(GK.GL, 'add', lambda p: (False, 'Access is denied.')):
            self.start(g, 60)
            self.assertTrue(wait_for(lambda: len(self.said) == 2))
        self.assertEqual((self.win.ended, GK.locked_files()), ([60], []))
        level, title, detail, path = self.said[1]
        self.assertEqual((level, path), ('high', self.prog))
        self.assertIn('could not fully block tool.exe', title)
        self.assertIn('it can be started again', detail)
        self.assertIn('Access is denied', detail)

    def test_a_program_that_cannot_be_closed_is_said(self):
        g = self.gate(HIGH, 'block')
        self.win.end = lambda h: False
        self.start(g, 61)
        self.assertTrue(wait_for(lambda: len(self.said) == 2))
        self.assertIn('let continue', self.said[1][2])
        self.assertEqual((self.win.resumed, GK.is_locked(self.prog)), ([61], False))

    def test_a_file_that_is_gone_is_no_alarm(self):
        def answer(info):
            os.remove(self.prog)                    # quarantined while the question was open
            return 'block'
        g = self.gate(HIGH, answer)
        self.start(g, 62)
        self.assertTrue(wait_for(lambda: any('no longer there' in t for t in self.logged)))
        self.assertEqual((self.win.ended, len(self.said)), ([62], 1))

    def test_every_running_copy_is_closed(self):
        ask = threading.Event()
        g = self.gate(HIGH, lambda info: (ask.wait(5), 'block')[1])
        self.addCleanup(GK.unlock_file, self.prog)
        other = os.path.join(self.tmp, 'other.exe')
        shutil.copyfile(self.prog, other)
        self.win.start(40, self.prog)               # it ran before Ellis started
        self.win.start(41, other)
        g.known = None
        g.look()
        n = GK.MAX_HELD + 2
        self.start(g, *range(100, 100 + n))
        self.assertTrue(wait_for(lambda: len(self.asked) == GK.MAX_HELD))
        ask.set()
        self.assertTrue(wait_for(lambda: len(self.win.ended) >= n + 1))
        self.assertEqual(sorted(self.win.ended), [40] + list(range(100, 100 + n)))      # each one once
        self.assertEqual((set(self.win.procs), self.win.resumed, g.status()), ({41}, [], []))
        self.assertTrue(GK.is_locked(self.prog))
        self.assertFalse([s for s in self.said if 'could not fully block' in s[1]])

    def test_a_copy_that_cannot_be_closed_is_said(self):
        g = self.gate(HIGH, 'block')
        self.addCleanup(GK.unlock_file, self.prog)
        self.win.start(40, self.prog)
        self.win.admin.add(40)
        g.known = None
        g.look()
        self.start(g, 70)
        self.assertTrue(wait_for(lambda: len(self.said) == 2))
        self.assertIn('another running copy of it could not be closed', self.said[1][2])
        self.assertTrue(GK.is_locked(self.prog))


class NotPaused(Gated):
    def test_a_risky_program_that_could_not_be_paused_is_said(self):
        g = self.gate(HIGH)
        self.win.admin.add(75)
        self.start(g, 75)
        self.assertTrue(wait_for(lambda: self.said))
        level, title, detail, path = self.said[0]
        self.assertEqual((level, path, self.asked), ('info', self.prog, []))     # the scan itself gives the loud warning
        self.assertIn('could not pause tool.exe, so it keeps running', title)
        self.assertIn('administrator', detail)

    def test_loudly_when_nothing_else_warned(self):
        def scan(path, why):
            raise RuntimeError('broken')
        g = self.gate(scan)
        self.win.admin.add(76)
        self.start(g, 76)
        self.assertTrue(wait_for(lambda: self.said))
        self.assertEqual(self.said[0][0], 'high')

    def test_no_alarm_for_a_service_that_ellis_may_neither_read_nor_pause(self):
        with mock.patch.object(GK, 'READ_MARGIN', GK.HOLD_DEADLINE - 0.1):
            g = self.gate(dict(LOW, error='in use'))
            self.win.admin.add(79)
            self.start(g, 79)
            self.assertTrue(wait_for(lambda: self.said))
        self.assertEqual((self.said[0][0], self.asked), ('info', []))
        self.assertIn('so it keeps running - Could not be checked', self.said[0][1])

    def test_said_once_for_a_program_that_starts_many_copies(self):
        g = self.gate(HIGH)
        self.win.admin.update(range(200, 220))
        self.start(g, *range(200, 220))
        self.assertTrue(wait_for(lambda: len([t for t in self.logged if 'would have been kept paused' in t]) == 20))
        self.assertTrue(wait_for(lambda: self.said))
        self.assertEqual(len(self.said), 1)

    def test_past_the_limit(self):
        g = self.gate(HIGH)
        self.start(g, *range(100, 101 + GK.MAX_HELD))
        self.assertTrue(wait_for(lambda: [s for s in self.said if 'could not pause' in s[1]]))
        self.assertIn(f'at most {GK.MAX_HELD} programs', [s for s in self.said if 'could not pause' in s[1]][0][2])

    def test_not_for_low_ended_or_watched_ones(self):
        g = self.gate(LOW)
        self.win.admin.add(77)
        self.start(g, 77)
        self.assertTrue(wait_for(lambda: self.logged))
        self.assertEqual(self.said, [])

        def ends(path, why):
            self.win.paths.pop(78, None)
            return dict(HIGH)
        for scan, mode in ((ends, 'block'), (HIGH, 'watch')):
            g = self.gate(scan, mode=mode)
            self.win.admin.add(78)
            self.start(g, 78)
            self.assertTrue(wait_for(lambda: any('would have been kept paused' in t for t in self.logged)))
            self.assertEqual(self.said, [])

    def test_the_limits_are_written_down(self):
        for f in ('README.md', 'DETECTIONS.md', 'native/EllisNative/Views/SettingsExtras.cs', 'ui/index.html'):
            with open(os.path.join(_env.ROOT, *f.split('/')), encoding='utf-8') as h:
                t = h.read()
            for x in ("can't pause a program that was started as administrator", f'more than {GK.MAX_HELD} programs', 'network share'):
                self.assertIn(x, t, f)
        self.assertFalse(E.user_writable(r'\\server\share\a.exe'))


class OldRatings(Gated):
    def monitor(self, g):
        p = mock.patch.object(P, 'log_event', lambda *a: None)
        p.start()
        self.addCleanup(p.stop)
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        m.gate = g
        return m

    def test_a_new_threat_list_has_programs_checked_again(self):
        now = [dict(LOW)]
        g = self.gate(lambda path, why: dict(now[0]))
        m = self.monitor(g)
        g.claim = m.gate_claim
        m.checked_exes['net:' + self.prog.lower()] = True
        m.look_for_new_rules()
        self.start(g, 80)
        self.assertTrue(wait_for(lambda: g.cleared))
        m.look_for_new_rules()                      # nothing changed: not paused a second time
        self.start(g, 81)
        self.assertEqual(self.win.suspended, [80])
        now[0] = HIGH
        with mock.patch.dict(E.IOCS, {'sha256': {'c' * 64}}):
            m.look_for_new_rules()
            self.assertEqual(list(m.checked_exes), ['net:' + self.prog.lower()])
            self.start(g, 82)
            self.assertTrue(wait_for(lambda: self.asked))
        self.assertEqual(self.win.suspended, [80, 82])

    def test_the_loop_asks_for_it(self):
        m = self.monitor(None)
        calls = []

        class Stop:
            n = 0

            def wait(self, t):
                self.n += 1
                return self.n > 61

            def is_set(self):
                return self.n > 61

            def set(self):
                self.n = 99
        m.stop_ev = Stop()
        m.look_for_new_rules = lambda: calls.append(1)
        nothing = lambda *a, **k: None
        with mock.patch.multiple(m, create=True, snapshot_files=dict, keep_scanning=nothing, keep_watching_commands=nothing,
                                 run_check=lambda n: True, stop_watchers=nothing), \
                mock.patch.object(P, 'background_thread', nothing), mock.patch.object(GK, 'Gate', mock.Mock()), \
                mock.patch.object(P, 'removable_drives', list), \
                mock.patch.multiple(P.S, list_processes=lambda **k: {}, autostart_entries=dict, reg_values=lambda *a: {}, tcp_table=list):
            m.settings['tripwire'] = False
            m.run()
        self.assertEqual(len(calls), 3)             # at the start, then once a minute

    def test_a_scan_begun_before_the_change_clears_nothing(self):
        go = threading.Event()
        self.addCleanup(go.set)
        g = self.gate(lambda path, why: (go.wait(5), dict(LOW))[1])
        self.start(g, 83)
        g.forget_checked()
        go.set()
        self.assertTrue(wait_for(lambda: self.win.resumed == [83] and any('then continued' in t for t in self.logged)))
        self.assertEqual(g.cleared, set())

    def test_taking_a_file_off_the_allow_list(self):
        g = self.gate(dict(LOW, level='clean', allowed=True))
        self.start(g, 84)
        self.assertTrue(wait_for(lambda: g.cleared))
        c = A.Core.__new__(A.Core)
        c.monitor = self.monitor(g)
        c.monitor.checked_exes['x'] = True
        with mock.patch.object(E, 'allow_remove', lambda i: {'path': self.prog}), mock.patch.object(E, 'allow_items', list):
            self.assertTrue(c.allow_remove('1')['ok'])
        self.assertEqual((g.cleared, c.monitor.checked_exes), (set(), {}))
        c.monitor = None                            # with real-time protection off
        with mock.patch.object(E, 'allow_remove', lambda i: {'path': self.prog}), mock.patch.object(E, 'allow_items', list):
            self.assertTrue(c.allow_remove('1')['ok'])


class TheSameNumber(Gated):
    """Windows gives the number of a program that has ended to another program."""

    def setUp(self):
        super().setUp()
        self.addCleanup(GK.unlock_file, self.prog)

    def swap(self, g):
        self.win.dead.add(90)
        del self.win.procs[90], self.win.paths[90]
        g.look()                                    # noticed: forgotten
        self.win.dead.discard(90)
        other = os.path.join(self.tmp, 'other.exe')
        shutil.copyfile(self.prog, other)
        self.start(g, 90, path=other)
        self.assertTrue(wait_for(lambda: [x['name'] for x in g.status()] == ['other.exe']))

    def test_a_late_answer_is_not_used_for_it(self):
        for answer in ('allow', 'block'):
            go = threading.Event()
            self.addCleanup(go.set)
            g = self.gate(HIGH, lambda info: (go.wait(5), answer)[1] if info['name'] == 'tool.exe' else None)
            self.start(g, 90)
            self.assertTrue(wait_for(lambda: self.asked))
            self.swap(g)
            with mock.patch.object(g, answer, side_effect=getattr(g, answer)) as used:
                go.set()
                self.assertTrue(wait_for(lambda: used.called))
                wait_for(lambda: self.win.resumed or self.win.ended, 0.2)
            self.assertEqual((self.win.resumed, self.win.ended, len(g.status())), ([], [], 1), answer)
            # Block still holds for the file the user was asked about, and only for that one
            self.assertEqual((GK.allowed_list(), [x['path'] for x in GK.locked_files()]), ([], [self.prog] if answer == 'block' else []))
            self.assertEqual(len(self.said), 2)     # the two pauses, no alarm about a Block

    def test_nor_an_answer_in_the_app(self):
        for call in ('gate_release', 'gate_end'):
            g = self.gate(HIGH)
            self.start(g, 90)
            self.assertTrue(wait_for(lambda: g.status()))
            c = A.Core.__new__(A.Core)
            c.monitor, c.realtime_on = mock.Mock(gate=g), lambda: True
            c.confirm = lambda title, text: (self.swap(g), True)[1]
            self.assertEqual(getattr(c, call)(90), {'ok': True} if call == 'gate_end' else {'ok': False, 'error': 'That program is no longer paused.'})
            self.assertEqual([x['path'] for x in GK.locked_files()], [self.prog] if call == 'gate_end' else [])
            self.assertEqual((self.win.resumed, self.win.ended, len(g.status())), ([], [], 1))

    def test_nor_an_old_low_rating(self):
        go = threading.Event()
        self.addCleanup(go.set)
        g = self.gate(lambda path, why: (go.wait(5), dict(LOW))[1] if path == self.prog else dict(HIGH))
        self.start(g, 90)
        self.swap(g)
        go.set()
        self.assertTrue(wait_for(lambda: any(t.startswith('Gatekeeper: tool.exe was paused') for t in self.logged)))
        self.assertEqual((self.win.resumed, len(g.status())), ([], 1))


class OffTheList(Base):
    def test_the_engine_says_that_it_only_forgot_it(self):
        GK.lock_file(self.prog, {'name': 'tool.exe'})
        self.addCleanup(GK.GL.remove, self.prog)
        c = A.Core.__new__(A.Core)
        c.confirm = lambda title, text: True
        with mock.patch.object(GK.GL, 'locate', lambda entry: None), mock.patch.object(P, 'log_event', lambda *a: None):
            self.assertEqual(c.gate_unlock(self.prog), {'ok': True, 'forgotten': True})
        self.assertTrue(GK.is_locked(self.prog))    # so "can be started again" would be untrue

    def test_both_windows_say_so(self):
        for f in (('native', 'EllisNative', 'Views', 'BlockedView.cs'), ('ui', 'app.js')):
            with open(os.path.join(_env.ROOT, *f), encoding='utf-8') as h:
                t = h.read()
            self.assertIn('was taken off the list. Windows still refuses to start that file.', t)
            self.assertIn('forgotten', t)


class Execution(Base):
    """The other tests only see that the permission entry is there. This one asks Windows for the right to run the file,
    which starts nothing and works on every PC."""

    def test_a_blocked_file_may_not_be_run(self):
        self.assertEqual(selftest.may_run(self.prog), 0)
        self.assertEqual(GK.lock_file(self.prog), (True, ''))
        self.assertEqual(selftest.may_run(self.prog), 5)
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))
        self.assertEqual(selftest.may_run(self.prog), 0)

    def test_the_self_test_notices_an_entry_that_stops_nothing(self):
        self.assertTrue(selftest.gate_check()[0])
        with mock.patch.object(selftest, 'may_run', lambda p: 0):
            self.assertFalse(selftest.gate_check()[0])


class CleanUp(unittest.TestCase):
    def test_a_folder_with_a_file_that_is_held_for_a_moment(self):
        d = _env.work_dir('held')
        f = open(os.path.join(d, 'a.exe'), 'wb')
        t = threading.Timer(0.2, f.close)
        t.start()
        _env.remove_tree(d)
        t.join()
        self.assertFalse(os.path.exists(d))


class WebWindow(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_allowed_programs_are_shown_with_ask_again(self):
        with open(os.path.join(_env.ROOT, 'ui', 'app.js'), encoding='utf-8') as f:
            code = re.search(r'^async function renderGate\(\) \{\n.*?^\}\n', f.read().replace('\r\n', '\n'), re.M | re.S).group(0)
        with open(os.path.join(_env.ROOT, 'ui', 'index.html'), encoding='utf-8') as f:
            page = f.read()
        ids = ['gate-state', 'gate-held', 'gate-locked', 'gate-allowed', 'gate-allowed-head']
        for i in ids:
            self.assertIn(f'id="{i}"', page)
        script = code + '''
const made = {}, calls = [], notes = [];
const $ = (id) => made[id] || (made[id] = { replaceChildren(...k) { this.kids = k; } });
const h = (tag, attrs, ...kids) => ({ tag, attrs, kids, addEventListener(e, fn) { this.click = fn; } });
const isOk = (r) => r && r.ok, errText = (r) => r.error, notice = (l, t) => notes.push(t);
const state = { ok: true, mode: 'block', realtime_on: true, programs_watch: true, held: [],
  locked: [{ name: 'usb.exe', path: 'E:\\\\usb.exe', missing: true }, { name: 'b.exe', path: 'C:\\\\x\\\\b.exe' }],
  allowed: [{ sha256: 'aa', path: 'C:\\\\x\\\\tool.exe', verdict: 'High risk' }] };
const call = async (m, arg) => { calls.push([m, arg]);
  return m === 'gate_status' ? state : m === 'gate_unlock' && arg[0] === 'E' ? { ok: true, forgotten: true } : { ok: true }; };
(async () => {
  await renderGate();
  const text = (li) => li.kids[0].kids[0], button = (li) => li.kids[li.kids.length - 1];
  const a = made['gate-allowed'].kids[0], [usb, b] = made['gate-locked'].kids;
  const out = { text: text(a), labels: [a, usb, b].map((x) => button(x).kids[0]), head: made['gate-allowed-head'].hidden };
  for (const x of [a, usb, b]) { button(x).click(); await new Promise((r) => setTimeout(r, 5)); }
  out.calls = calls.filter((c) => c[0] !== 'gate_status'); out.notes = notes;
  console.log(JSON.stringify(out));
})();
'''
        d = _env.work_dir('web-gate')
        self.addCleanup(_env.remove_tree, d)
        p = os.path.join(d, 'run.js')
        with open(p, 'w', encoding='utf-8') as f:
            f.write(script)
        r = subprocess.run(['node', p], capture_output=True, encoding='utf-8', timeout=30, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual(got['text'], 'tool.exe (allowed) · High risk')
        self.assertEqual(got['labels'], ['Ask again', 'Take off the list…', 'Unblock…'])
        self.assertFalse(got['head'])
        self.assertEqual(got['calls'], [['gate_disallow', 'aa'], ['gate_unlock', 'E:\\usb.exe'], ['gate_unlock', 'C:\\x\\b.exe']])
        self.assertEqual(got['notes'], ['Ellis will ask about tool.exe again.',
                                        'usb.exe was taken off the list. Windows still refuses to start that file.',
                                        'b.exe can be started again.'])


if __name__ == '__main__':
    unittest.main()

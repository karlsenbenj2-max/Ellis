# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Gatekeeper (trial). It only writes down what it would do unless the user chooses Block; it never touches a program
outside user folders, a signed one or an allowed one; a pause ends by itself when the scan is slow, when Gatekeeper is
turned off and when real-time protection stops; the file lock adds one permission entry and takes exactly that one
off again. The only programs started here are Python itself and a copy of Windows' own where.exe, in temp folders."""
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from tests import _env
import gatekeeper as GK
import protect as P
import app as A


def wait_for(cond, seconds=5.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


class FakeWin:
    """Stands in for Windows' process calls: nothing real is paused."""

    def __init__(self):
        self.procs, self.paths = {}, {}
        self.suspended, self.resumed, self.ended, self.closed, self.dead = [], [], [], [], set()

    def start(self, pid, path, ppid=1):
        self.procs[pid] = {'pid': pid, 'ppid': ppid, 'name': os.path.basename(path)}
        self.paths[pid] = path

    def pids(self):
        return set(self.procs)

    def parent(self, pid):
        return self.procs[pid]['ppid']

    def path(self, pid):
        return self.paths.get(pid, '')

    def open(self, pid, path):
        return pid if self.paths.get(pid) == path else None

    def suspend(self, h):
        self.suspended.append(h)
        return True

    def resume(self, h):
        self.resumed.append(h)
        return True

    def end(self, h):
        self.ended.append(h)
        return True

    def gone(self, h):
        return h in self.dead

    def close(self, h):
        self.closed.append(h)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = _env.work_dir('ellis-gk')
        self.addCleanup(_env.remove_tree, self.tmp)
        for target, name, value in ((GK, 'signed_valid', lambda path: False),        # the test files are not signed
                                    (GK, 'STATE_FILE', os.path.join(self.tmp, 'data', 'gatekeeper.json')),
                                    (GK.E, 'APP_DIR', os.path.join(self.tmp, 'data'))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.prog = os.path.join(self.tmp, 'tool.exe')
        with open(self.prog, 'wb') as f:
            f.write(b'MZ' + b'\0' * 200)            # only looks like a program by its first two bytes; it cannot run


class Pause(Base):
    def gate(self, mode='block', result=None, scan=None):
        self.win, self.said, self.logged = FakeWin(), [], []
        self.mode = mode
        res = {'level': 'low', 'verdict': 'Low risk', 'score': 3} if result is None else result
        g = GK.Gate(lambda: self.mode, scan or (lambda path, why: res), lambda *a: self.said.append(a),
                    lambda lvl, text: self.logged.append(text), win=self.win, own_pid=999)
        self.win.start(10, r'C:\Windows\explorer.exe')
        g.look()                                    # the first look: what is already running
        return g

    def test_programs_already_running_are_left_alone(self):
        self.win = FakeWin()
        self.win.start(50, self.prog)
        g = GK.Gate(lambda: 'block', lambda p, w: self.fail('scanned'), lambda *a: None, lambda *a: None, win=self.win, own_pid=999)
        g.look()
        g.look()
        self.assertEqual(self.win.suspended, [])

    def test_a_program_is_let_go_when_its_check_cannot_start(self):
        real = GK.threading.Thread.start
        for name in ('gatekeeper-scan', 'gatekeeper-scan-file', 'gatekeeper-sign'):
            g = self.gate()
            self.win.start(51, self.prog)

            def start(t):
                if t.name == name:
                    raise RuntimeError("can't start new thread")
                real(t)
            with mock.patch.object(GK.threading.Thread, 'start', start):
                g.look()
                self.assertTrue(wait_for(lambda: self.win.resumed), name)
            self.assertEqual((self.win.suspended, self.win.resumed, g.held), ([51], [51], {}), name)
            self.assertTrue(wait_for(lambda: any('could not check' in t for t in self.logged)), name)

    def test_low_risk_program_is_paused_then_continues(self):
        g = self.gate()
        self.win.start(51, self.prog)
        g.look()
        self.assertEqual(self.win.suspended, [51])
        self.assertTrue(wait_for(lambda: self.win.resumed == [51]))
        self.assertEqual(g.status(), [])
        self.assertTrue(wait_for(lambda: any('was paused for' in t and 'then continued' in t for t in self.logged)))
        self.assertEqual(self.said, [])

    def test_high_risk_program_stays_paused_until_the_user_chooses(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        self.win.start(52, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        self.assertEqual(self.win.resumed, [])
        self.assertEqual(g.status()[0]['pid'], 52)
        self.assertIn('Gatekeeper paused tool.exe', self.said[0][1])
        self.assertTrue(g.release(52))
        self.assertEqual(self.win.resumed, [52])
        self.assertEqual((g.status(), self.win.ended), ([], []))
        self.assertFalse(g.release(52))             # once only

    def test_stop_it_ends_only_that_program(self):
        g = self.gate(result={'level': 'critical', 'verdict': 'Critical', 'score': 95})
        self.win.start(53, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        self.assertTrue(g.end(53))
        self.assertEqual((self.win.ended, self.win.resumed), ([53], []))

    def test_watch_mode_pauses_nothing_and_says_what_it_would_do(self):
        g = self.gate(mode='watch', result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        self.win.start(54, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: any('would have been kept paused' in t for t in self.logged)))
        self.assertEqual((self.win.suspended, self.win.ended, g.status(), self.said), ([], [], [], []))

    def test_slow_scan_lets_the_program_go(self):
        go = threading.Event()
        self.addCleanup(go.set)

        def slow(path, why):
            go.wait(10)
            return {'level': 'critical', 'verdict': 'Critical', 'score': 99}
        with mock.patch.object(GK, 'HOLD_DEADLINE', 0.2):
            g = self.gate(scan=slow)
            self.win.start(55, self.prog)
            g.look()
            self.assertEqual(self.win.suspended, [55])
            self.assertTrue(wait_for(lambda: self.win.resumed == [55]))
        self.assertTrue(wait_for(lambda: any('not finished' in t for t in self.logged)))
        self.assertEqual(g.status(), [])

    def test_never_touches_installed_signed_allowed_or_own_programs(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80, 'signed_valid': True})
        self.win.start(60, r'C:\Program Files\Thing\thing.exe')
        self.win.start(61, r'C:\Windows\System32\notepad.exe')
        self.win.start(62, self.prog, ppid=999)     # started by Ellis itself
        self.win.start(999, self.prog)              # Ellis
        g.look()
        self.assertEqual(self.win.suspended, [])
        self.win.start(63, self.prog)               # user folder, but validly signed: released after the scan
        g.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [63]))
        self.assertEqual(g.status(), [])
        g2 = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80, 'allowed': True})
        self.win.start(64, self.prog)
        g2.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [64]))

    def test_everything_continues_when_turned_off_or_stopped(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        self.win.start(70, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        self.mode = 'off'
        g.look()
        self.assertEqual((self.win.resumed, g.status()), ([70], []))
        self.mode = 'block'
        g.look()
        self.win.start(71, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        g.release_all('real-time protection stopped')
        self.assertEqual(self.win.resumed, [70, 71])

    def test_a_program_closed_from_outside_is_forgotten(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        self.win.start(72, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        self.win.dead.add(72)
        del self.win.procs[72]
        g.look()
        self.assertEqual((g.status(), self.win.resumed), ([], []))

    def test_no_more_than_the_limit_is_paused_at_once(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        for pid in range(100, 100 + GK.MAX_HELD + 3):
            self.win.start(pid, self.prog)
        g.look()
        self.assertEqual(len(self.win.suspended), GK.MAX_HELD)

    def test_programs_left_paused_by_a_crash_are_released_at_the_next_start(self):
        g = self.gate(result={'level': 'high', 'verdict': 'High risk', 'score': 80})
        self.win.start(80, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        self.assertEqual(GK._load()['held'], [{'pid': 80, 'path': self.prog}])
        later = FakeWin()                           # Ellis starts again; PID 80 is still that program, 81 is not
        later.start(80, self.prog)
        self.assertEqual(GK.release_leftovers(later), 1)
        self.assertEqual(later.resumed, [80])
        self.assertEqual(GK._load()['held'], [])
        self.assertEqual(GK.release_leftovers(later), 0)


class RealPause(unittest.TestCase):
    """The real Windows calls, on a Python process that only counts."""

    def test_pause_and_continue(self):
        tmp = _env.work_dir('ellis-gk')
        self.addCleanup(_env.remove_tree, tmp)
        out = os.path.join(tmp, 'count.txt')
        code = ("import sys, time\nn = 0\nwhile True:\n    n += 1\n    open(sys.argv[1], 'w').write(str(n))\n    time.sleep(0.03)\n")
        p = subprocess.Popen([sys.executable, '-I', '-c', code, out], creationflags=0x08000000)
        self.addCleanup(p.kill)

        def count():
            try:
                with open(out) as f:
                    return int(f.read() or 0)
            except (OSError, ValueError):
                return -1
        self.assertTrue(wait_for(lambda: count() > 2, 20))
        win = GK.Win()
        real = os.path.realpath(win.path(p.pid))
        self.assertIsNone(win.open(p.pid, os.path.join(tmp, 'other.exe')))      # not that program: no handle
        h = win.open(p.pid, win.path(p.pid))
        self.assertTrue(h, real)
        try:
            self.assertTrue(win.suspend(h))
            time.sleep(0.2)
            a = count()
            time.sleep(0.4)
            self.assertEqual(count(), a)            # paused: it stopped counting
            self.assertFalse(win.gone(h))
            self.assertTrue(win.resume(h))
            self.assertTrue(wait_for(lambda: count() > a))
            self.assertTrue(win.end(h))
            self.assertTrue(win.gone(h))
        finally:
            win.close(h)


class FileLock(Base):
    def aces(self, path):
        """The file's whole permission list as Windows writes it (SDDL): every entry with its marks, in order, and
        whether the list inherits. Two lists are the same only if this text is."""
        import ctypes
        import gatelock
        adv, k32 = gatelock._api()
        dacl, sd = gatelock._dacl(adv, path)
        text = ctypes.c_wchar_p()
        adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p]
        self.assertTrue(adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(text), None))
        out = text.value
        self.assertTrue(out.startswith('D:'), out)
        return out

    def count(self, path):
        return self.aces(path).count('(')

    def test_lock_adds_one_entry_and_unlock_takes_exactly_it_off(self):
        before = self.aces(self.prog)
        self.assertFalse(GK.is_locked(self.prog))
        self.assertEqual(GK.lock_file(self.prog, {'name': 'tool.exe', 'level': 'high'}), (True, ''))
        self.assertTrue(GK.is_locked(self.prog))
        self.assertEqual(self.count(self.prog), before.count('(') + 1)
        self.assertEqual(GK.lock_file(self.prog), (True, ''))           # twice is still one entry
        self.assertEqual(self.count(self.prog), before.count('(') + 1)
        with open(self.prog, 'rb') as f:                                # still readable: it can be scanned and moved
            self.assertEqual(f.read(2), b'MZ')
        self.assertEqual([v['path'] for v in GK.locked_files()], [self.prog])
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))
        self.assertFalse(GK.is_locked(self.prog))
        self.assertEqual(self.aces(self.prog), before)
        self.assertEqual(GK.locked_files(), [])

    def test_a_file_that_does_not_inherit_permissions_is_restored_exactly(self):
        # Seen on GitHub's build machine: the file's entries were its own, and after lock + unlock they had turned
        # into inherited ones. A file that has inheritance switched off must keep it off.
        subprocess.run(['icacls', self.prog, '/inheritance:d'], capture_output=True, creationflags=0x08000000)
        before = self.aces(self.prog)
        self.assertNotIn(';ID;', before)
        self.assertIn('D:P', before)
        self.assertEqual(GK.lock_file(self.prog), (True, ''))
        self.assertEqual(self.count(self.prog), before.count('(') + 1)
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))
        self.assertEqual(self.aces(self.prog), before)

    def test_own_entries_that_look_inherited_stay_the_files_own(self):
        # GitHub's build machine: entries equal to what the folder would hand down, but not marked as inherited.
        import gatelock
        adv, k32 = gatelock._api()
        dacl, sd = gatelock._dacl(adv, self.prog)
        count = gatelock.ctypes.cast(dacl.value + 4, gatelock.ctypes.POINTER(gatelock.ctypes.c_ushort))[0]
        for i in range(count):                      # take the "inherited" mark off every entry, and off the list
            ace = gatelock.ctypes.c_void_p()
            adv.GetAce(dacl, i, gatelock.ctypes.byref(ace))
            flags = gatelock.ctypes.cast(ace.value + 1, gatelock.ctypes.POINTER(gatelock.ctypes.c_ubyte))
            flags[0] = flags[0] & 0xEF
        plain = gatelock.ctypes.create_string_buffer(64)
        adv.InitializeSecurityDescriptor(plain, 1)
        self.assertEqual(gatelock._write(adv, self.prog, dacl, plain), 0)
        before = self.aces(self.prog)
        self.assertNotIn(';ID;', before)
        self.assertNotIn('AI', before.split('(')[0])
        self.assertEqual(GK.lock_file(self.prog), (True, ''))
        self.assertEqual(self.count(self.prog), before.count('(') + 1)
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))
        self.assertEqual(self.aces(self.prog), before)

    def test_unlock_leaves_other_entries_alone(self):
        subprocess.run(['icacls', self.prog, '/deny', '*S-1-1-0:(WD)'], capture_output=True, creationflags=0x08000000)
        before = self.aces(self.prog)                                   # somebody else's "deny write" for Everyone
        self.assertFalse(GK.is_locked(self.prog))
        GK.lock_file(self.prog)
        GK.unlock_file(self.prog)
        self.assertEqual(self.aces(self.prog), before)
        subprocess.run(['icacls', self.prog, '/remove:d', '*S-1-1-0'], capture_output=True, creationflags=0x08000000)

    def test_a_locked_program_does_not_start_and_an_unlocked_one_does(self):
        src = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'where.exe')
        exe = os.path.join(self.tmp, 'where-copy.exe')
        shutil.copyfile(src, exe)
        run = lambda: subprocess.run([exe, 'cmd'], capture_output=True, creationflags=0x08000000, timeout=30)
        try:
            if run().returncode != 0:
                self.skipTest('a copy of where.exe does not run here')
        except OSError:
            self.skipTest('a copy of where.exe does not run here')
        self.assertEqual(GK.lock_file(exe), (True, ''))
        with self.assertRaises(PermissionError):
            run()
        self.assertEqual(GK.unlock_file(exe), (True, ''))
        self.assertEqual(run().returncode, 0)

    def test_a_file_that_is_gone_or_replaced_drops_off_the_list(self):
        GK.lock_file(self.prog)
        os.remove(self.prog)
        self.assertEqual(GK.locked_files(), [])
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))

    def test_which_files_get_locked(self):
        r = {'level': 'high', 'path': self.prog, 'sha256': 'a' * 64}
        self.assertTrue(GK.wants_lock(r))
        self.assertTrue(GK.wants_lock(dict(r, level='critical')))
        for change in ({'level': 'medium'}, {'level': 'low'}, {'allowed': True}, {'signed_valid': True},
                       {'path': r'C:\Program Files\Thing\thing.exe'}, {'path': sys.executable}):
            self.assertFalse(GK.wants_lock(dict(r, **change)), change)
        self.assertFalse(GK.wants_lock(r, refused=lambda p: 'it is part of Windows'))
        self.assertFalse(GK.wants_lock(r, restored=lambda h: True))     # the user put it back from quarantine
        script = os.path.join(self.tmp, 'run.ps1')
        with open(script, 'w') as f:
            f.write('Write-Output 1')
        self.assertFalse(GK.wants_lock(dict(r, path=script)))           # "deny execute" does not stop a script


HIGH = {'level': 'high', 'verdict': 'High risk', 'score': 80, 'sha256': 'ab' * 32,
        'reasons': [[30, 'It is not signed'], [0, 'Checked 3 things'], [45, 'The learned check (Aegis) scores it 0.99'],
                    [-10, 'It is common']]}


class AskTheUser(Base):
    """A High-risk program stays paused and the user is asked: Allow, Block, or later."""

    def gate(self, answer, result=HIGH):
        self.win, self.said, self.logged, self.asked = FakeWin(), [], [], []
        g = GK.Gate(lambda: 'block', lambda path, why: dict(result), lambda *a: self.said.append(a),
                    lambda lvl, text: self.logged.append(text), win=self.win, own_pid=999,
                    ask=lambda info: (self.asked.append(info), answer)[1])
        self.win.start(10, r'C:\Windows\explorer.exe')
        g.look()
        return g

    def start(self, g, pid):
        self.win.start(pid, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(self.asked) >= 1))

    def test_the_question_carries_the_reasons_strongest_first(self):
        g = self.gate(None)
        self.start(g, 60)
        info = self.asked[0]
        self.assertEqual((info['name'], info['path'], info['pid']), ('tool.exe', self.prog, 60))
        self.assertEqual(info['reasons'], ['The learned check (Aegis) scores it 0.99', 'It is not signed'])
        self.assertIn('High risk', info['verdict'])

    def test_later_keeps_it_paused_and_blocks_nothing(self):
        g = self.gate(None)
        self.start(g, 61)
        time.sleep(0.1)
        self.assertEqual((len(g.status()), self.win.resumed, self.win.ended), (1, [], []))
        self.assertFalse(GK.is_locked(self.prog))
        self.assertEqual(g.status()[0]['reasons'][0], 'The learned check (Aegis) scores it 0.99')

    def test_allow_of_an_electron_app_is_for_its_own_code_too(self):
        """Every app made with the same Electron can have the very same program file."""
        one, other = dict(HIGH, allow_id='a' * 64), dict(HIGH, allow_id='b' * 64)
        g = self.gate('allow', one)
        self.start(g, 70)
        self.assertTrue(wait_for(lambda: self.win.resumed == [70]))
        self.assertTrue(wait_for(lambda: GK.allow_has('a' * 64)))
        self.assertFalse(GK.allow_has(HIGH['sha256']))
        g = self.gate(None, other)                  # after a restart: the same program file with other code
        self.start(g, 71)
        self.assertEqual(self.win.resumed, [])
        g = self.gate(None, one)
        self.win.start(72, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [72]))
        self.assertEqual(self.asked, [])

    def test_allow_lets_it_continue_and_it_is_not_paused_again(self):
        g = self.gate('allow')
        self.start(g, 62)
        self.assertTrue(wait_for(lambda: self.win.resumed == [62]))
        self.assertEqual((g.status(), self.win.ended, GK.is_locked(self.prog)), ([], [], False))
        self.assertTrue(wait_for(lambda: GK.allow_has(HIGH['sha256'])))     # saved just after it continues
        self.assertEqual(GK.allowed_list()[0]['name'], 'tool.exe')
        self.win.start(63, self.prog)               # started again: left alone, not asked
        g.look()
        time.sleep(0.1)
        self.assertEqual((self.win.suspended, len(self.asked)), ([62], 1))

    def test_an_allowed_program_is_recognised_by_its_content_after_a_restart(self):
        GK.allow_add(HIGH['sha256'], {'name': 'tool.exe'})
        g = self.gate('block')
        self.win.start(64, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [64]))
        self.assertEqual((self.asked, self.win.ended), ([], []))
        self.assertTrue(GK.allow_remove(HIGH['sha256']))        # "Ask again"
        self.assertFalse(GK.allow_has(HIGH['sha256']))

    def test_block_closes_it_and_puts_the_file_on_the_blocked_list_with_the_reasons(self):
        g = self.gate('block')
        self.start(g, 65)
        self.assertTrue(wait_for(lambda: GK.is_locked(self.prog)))
        self.addCleanup(GK.unlock_file, self.prog)
        self.assertEqual((self.win.ended, self.win.resumed, g.status()), ([65], [], []))
        entry = GK.locked_files()[0]
        self.assertEqual((entry['name'], entry['level'], entry['sha256']), ('tool.exe', 'high', HIGH['sha256']))
        self.assertEqual(entry['reasons'], ['The learned check (Aegis) scores it 0.99', 'It is not signed'])
        self.assertIn('High risk', entry['verdict'])
        self.assertFalse(GK.allow_has(HIGH['sha256']))
        ok, _ = GK.unlock_file(self.prog)           # unblock: off the list, and not on the allowed list either
        self.assertTrue(ok)
        self.assertEqual((GK.is_locked(self.prog), GK.locked_files()), (False, []))

    def test_a_question_that_fails_leaves_it_paused(self):
        self.win, self.said, self.logged = FakeWin(), [], []
        g = GK.Gate(lambda: 'block', lambda path, why: dict(HIGH), lambda *a: None, lambda lvl, text: self.logged.append(text),
                    win=self.win, own_pid=999, ask=lambda info: 1 / 0)
        g.look()
        self.win.start(66, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: any('gatekeeper question' in t for t in self.logged)))
        self.assertEqual((len(g.status()), self.win.resumed, self.win.ended, GK.is_locked(self.prog)), (1, [], [], False))

    def test_a_low_risk_program_is_not_asked_about_and_is_paused_once(self):
        g = self.gate('block', result={'level': 'low', 'verdict': 'Low risk', 'score': 2})
        self.win.start(67, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [67]))
        self.win.start(68, self.prog)
        g.look()
        time.sleep(0.1)
        self.assertEqual((self.win.suspended, self.asked, self.win.ended), ([67], [], []))

    def test_watch_only_says_it_would_have_asked(self):
        self.win, self.logged, asked = FakeWin(), [], []
        g = GK.Gate(lambda: 'watch', lambda path, why: dict(HIGH), lambda *a: None, lambda lvl, text: self.logged.append(text),
                    win=self.win, own_pid=999, ask=asked.append)
        g.look()
        self.win.start(69, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: any('you would have been asked' in t for t in self.logged)))
        self.assertEqual((self.win.suspended, asked, GK.is_locked(self.prog)), ([], [], False))


class SignedAndSlow(Base):
    """On the owner's PC the 3-second limit was missed again and again for large signed programs, and a program whose
    scan came late was never asked about."""

    def gate(self, scan, signed=lambda path: False, answer=None):
        self.win, self.logged, self.asked = FakeWin(), [], []
        g = GK.Gate(lambda: 'block', scan, lambda *a: None, lambda lvl, text: self.logged.append(text), win=self.win,
                    own_pid=999, ask=lambda info: (self.asked.append(info), answer)[1], signed=signed)
        g.look()
        return g

    def test_a_signed_program_does_not_wait_for_its_scan(self):
        done = threading.Event()
        scanned = []

        def slow(path, why):
            done.wait(5)
            scanned.append(path)
            return {'level': 'low', 'signed_valid': True}

        g = self.gate(slow, signed=lambda path: True)
        self.win.start(80, self.prog)
        t0 = time.time()
        g.look()
        self.assertTrue(wait_for(lambda: self.win.resumed == [80]))
        self.assertLess(time.time() - t0, 1.0)              # released long before the scan is done
        self.assertEqual(scanned, [])
        done.set()
        self.assertTrue(wait_for(lambda: scanned == [self.prog]))      # and it is still scanned
        self.assertFalse(any('not finished' in t for t in self.logged))
        self.win.start(81, self.prog)
        g.look()
        time.sleep(0.1)
        self.assertEqual(self.win.suspended, [80])          # not paused a second time

    def test_a_late_high_result_pauses_it_again_and_asks(self):
        go = threading.Event()
        with mock.patch.object(GK, 'HOLD_DEADLINE', 0.2):
            g = self.gate(lambda path, why: (go.wait(5), dict(HIGH))[1])
            self.win.start(82, self.prog)
            g.look()
            self.assertTrue(wait_for(lambda: self.win.resumed == [82]))        # the limit passed: let go
            self.assertEqual(self.asked, [])
            go.set()                                                             # now the scan says High
            self.assertTrue(wait_for(lambda: len(self.asked) == 1))
        self.assertEqual((self.win.suspended, self.win.ended), ([82, 82], []))
        self.assertEqual(g.status()[0]['pid'], 82)
        self.assertFalse(GK.is_locked(self.prog))

    def test_a_late_low_result_changes_nothing(self):
        go = threading.Event()
        with mock.patch.object(GK, 'HOLD_DEADLINE', 0.2):
            g = self.gate(lambda path, why: (go.wait(5), {'level': 'low'})[1])
            self.win.start(83, self.prog)
            g.look()
            self.assertTrue(wait_for(lambda: self.win.resumed == [83]))
            go.set()
            time.sleep(0.3)
        self.assertEqual((self.win.suspended, self.asked, g.status()), ([83], [], []))

    def test_a_late_high_result_for_a_program_that_has_ended_pauses_nothing(self):
        go = threading.Event()
        with mock.patch.object(GK, 'HOLD_DEADLINE', 0.2):
            g = self.gate(lambda path, why: (go.wait(5), dict(HIGH))[1])
            self.win.start(84, self.prog)
            g.look()
            self.assertTrue(wait_for(lambda: self.win.resumed == [84]))
            del self.win.paths[84]                           # it has ended; the PID may belong to something else now
            go.set()
            time.sleep(0.3)
        self.assertEqual((self.win.suspended, self.asked, g.status()), ([84], [], []))


class TheQuestion(unittest.TestCase):
    INFO = {'name': 'tool.exe', 'path': r'C:\Users\x\Downloads\tool.exe', 'verdict': 'High risk (80/100)',
            'reasons': ['It is not signed', 'Aegis scores it 0.99']}

    def test_it_says_why_and_that_ellis_could_be_completely_wrong(self):
        heading, body = A.gate_text(self.INFO)
        self.assertIn('tool.exe', heading)
        for part in (self.INFO['path'], 'High risk (80/100)', 'It is not signed', 'Aegis scores it 0.99',
                     'Ellis could be completely wrong', 'paused, not closed'):
            self.assertIn(part, body)

    def test_doing_nothing_is_the_default_and_allow_is_asked_twice(self):
        self.assertEqual([c for _, c, _ in A.GATE_BUTTONS], ['allow', 'block', None])
        c = A.Core.__new__(A.Core)
        c.window, c.smoke = object(), False
        for first, sure, want, asks in (('allow', False, 'block', 2), ('allow', True, 'allow', 1), ('block', None, 'block', 1),
                                        (None, None, None, 1)):
            answers = [first, 'block']
            confirms = []
            with mock.patch.object(A, 'gate_question', lambda info: answers.pop(0)), \
                    mock.patch.object(A, 'native_confirm', lambda t, x: (confirms.append(t), sure)[1]):
                self.assertEqual(c.gate_ask(self.INFO), want)
            self.assertEqual(2 - len(answers), asks)
            self.assertEqual(len(confirms), 1 if first == 'allow' else 0)
            if confirms:
                self.assertIn('are you sure', confirms[0])

    def test_with_no_window_nobody_is_asked(self):
        c = A.Core.__new__(A.Core)
        c.window, c.smoke = None, False
        with mock.patch.object(A, 'gate_question', lambda info: self.fail('asked')):
            self.assertIsNone(c.gate_ask(self.INFO))


class InTheMonitor(Base):
    def monitor(self, mode):
        self.logged = []
        p = mock.patch.object(P, 'log_event', lambda lvl, text: self.logged.append(text))
        p.start()
        self.addCleanup(p.stop)
        return P.Monitor(dict(P.DEFAULTS, gatekeeper=mode), lambda e: None)

    def test_default_is_pause_and_ask(self):
        # Watch only was the default while Gatekeeper was on trial; the owner made "Pause and ask" the default in 1.7.3.
        self.assertEqual(P.DEFAULTS['gatekeeper'], 'block')
        self.assertTrue(P.valid_choice('gatekeeper', 'watch'))
        self.assertTrue(P.valid_choice('gatekeeper', 'block'))
        self.assertFalse(P.valid_choice('gatekeeper', 'everything'))

    def test_a_scan_alone_never_blocks_a_file(self):
        # Before: a High rating in Block mode put "deny execute" on the file by itself. Now only the user's Block does.
        for mode in ('watch', 'off', 'block'):
            m = self.monitor(mode)
            self.assertFalse(hasattr(m, 'gate_lock'))
            with mock.patch.object(P.E, 'scan_files', lambda paths, *a, **k: [{'level': 'high', 'score': 80, 'verdict': 'High risk',
                                                                               'path': paths[0], 'name': 'tool.exe', 'reasons': []}]), \
                    mock.patch.object(P, 'should_auto_quarantine', lambda r, s: False), \
                    mock.patch.object(P.E, 'report', lambda r: ''):
                m.scan_one(self.prog, 'created')
            self.assertFalse(GK.is_locked(self.prog), mode)
            self.assertEqual(GK.locked_files(), [])

    def test_off_is_off(self):
        self.assertEqual(self.monitor('off').gate_mode(), 'off')

    def test_pause_needs_the_watch_on_programs(self):
        m = self.monitor('block')
        self.assertEqual(m.gate_mode(), 'block')
        m.settings['rt_processes'] = False
        self.assertEqual(m.gate_mode(), 'off')

    def test_a_started_program_is_scanned_once(self):
        m = self.monitor('block')
        self.assertTrue(m.gate_claim(self.prog))
        self.assertFalse(m.gate_claim(self.prog))


class InTheApp(Base):
    def core(self, answer):
        c = A.Core.__new__(A.Core)
        c.lock, c.settings, c.monitor, c.asked = threading.RLock(), dict(P.DEFAULTS), None, []
        c.confirm = lambda title, text: (c.asked.append(title), answer)[1]
        c.realtime_on = lambda: False
        return c

    def test_allowing_a_file_again_asks_first(self):
        GK.lock_file(self.prog, {'name': 'tool.exe', 'verdict': 'High risk'})
        c = self.core(False)
        self.assertEqual(c.gate_unlock(self.prog), {'ok': False, 'error': 'cancelled'})
        self.assertTrue(GK.is_locked(self.prog))
        c = self.core(True)
        self.assertEqual(c.gate_unlock(self.prog), {'ok': True})
        self.assertEqual((GK.is_locked(self.prog), len(c.asked)), (False, 1))

    def test_only_files_gatekeeper_stopped_can_be_allowed(self):
        c = self.core(True)
        other = os.path.join(self.tmp, 'other.exe')
        open(other, 'wb').close()
        self.assertFalse(c.gate_unlock(other)['ok'])
        self.assertFalse(c.gate_unlock(None)['ok'])
        self.assertEqual(c.asked, [])

    def test_status_with_protection_off(self):
        st = self.core(True).gate_status()
        self.assertEqual((st['mode'], st['held'], st['locked'], st['allowed'], st['realtime_on']), ('block', [], [], [], False))
        self.assertIn('Ellis could be completely wrong', st['caution'])
        self.assertFalse(self.core(True).gate_release(5)['ok'])
        self.assertFalse(self.core(True).gate_end(True)['ok'])

    def held(self, answer):
        """A Core whose real-time protection holds one paused High-risk program (pid 70)."""
        c = self.core(answer)
        self.win = FakeWin()
        g = GK.Gate(lambda: 'block', lambda path, why: dict(HIGH), lambda *a: None, lambda *a: None, win=self.win, own_pid=999)
        g.look()
        self.win.start(70, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: len(g.status()) == 1))
        c.monitor = mock.Mock(gate=g)
        c.realtime_on = lambda: True
        return c, g

    def test_allow_from_the_list_asks_are_you_sure(self):
        c, g = self.held(False)
        self.assertEqual(c.gate_release(70), {'ok': False, 'error': 'cancelled'})
        self.assertEqual((len(g.status()), self.win.resumed), (1, []))
        self.assertIn('are you sure', c.asked[0])
        c.confirm = lambda title, text: True
        self.assertEqual(c.gate_release(70), {'ok': True})
        self.assertEqual((g.status(), self.win.resumed, self.win.ended), ([], [70], []))
        self.assertTrue(GK.allow_has(HIGH['sha256']))
        self.assertEqual(c.gate_status()['allowed'][0]['name'], 'tool.exe')
        self.assertEqual(c.gate_disallow(HIGH['sha256']), {'ok': True})      # "Ask again" needs no confirmation
        self.assertFalse(GK.allow_has(HIGH['sha256']))
        self.assertFalse(c.gate_disallow('not a hash')['ok'])

    def test_block_from_the_list_closes_it_and_lists_it_with_the_reasons(self):
        c, g = self.held(True)
        self.assertEqual(c.gate_end(70), {'ok': True})
        self.addCleanup(GK.unlock_file, self.prog)
        self.assertEqual(self.win.ended, [70])
        locked = c.gate_status()['locked']
        self.assertEqual((locked[0]['path'], locked[0]['reasons'][0]), (self.prog, 'The learned check (Aegis) scores it 0.99'))
        self.assertEqual(c.gate_unlock(self.prog), {'ok': True})
        self.assertEqual(c.gate_status()['locked'], [])


if __name__ == '__main__':
    unittest.main()

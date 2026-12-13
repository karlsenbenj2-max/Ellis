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
import tempfile
import threading
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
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
        self.tmp = tempfile.mkdtemp(prefix='ellis-gk-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for target, name, value in ((GK, 'STATE_FILE', os.path.join(self.tmp, 'data', 'gatekeeper.json')),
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
        tmp = tempfile.mkdtemp(prefix='ellis-gk-')
        self.addCleanup(shutil.rmtree, tmp, True)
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


class InTheMonitor(Base):
    def monitor(self, mode):
        self.logged = []
        p = mock.patch.object(P, 'log_event', lambda lvl, text: self.logged.append(text))
        p.start()
        self.addCleanup(p.stop)
        return P.Monitor(dict(P.DEFAULTS, gatekeeper=mode), lambda e: None)

    def test_default_is_watch_only(self):
        self.assertEqual(P.DEFAULTS['gatekeeper'], 'watch')
        self.assertTrue(P.valid_choice('gatekeeper', 'block'))
        self.assertFalse(P.valid_choice('gatekeeper', 'everything'))

    def test_watch_only_changes_nothing(self):
        m = self.monitor('watch')
        self.assertEqual(m.gate_lock({'level': 'high', 'path': self.prog, 'name': 'tool.exe'}), '')
        self.assertFalse(GK.is_locked(self.prog))
        self.assertTrue(any('would have stopped tool.exe' in t for t in self.logged))

    def test_off_does_nothing_at_all(self):
        m = self.monitor('off')
        self.assertEqual(m.gate_lock({'level': 'high', 'path': self.prog, 'name': 'tool.exe'}), '')
        self.assertEqual((GK.is_locked(self.prog), self.logged), (False, []))
        self.assertEqual(m.gate_mode(), 'off')

    def test_block_stops_the_file_and_says_so(self):
        m = self.monitor('block')
        self.assertIn('stopped it from running', m.gate_lock({'level': 'high', 'path': self.prog, 'name': 'tool.exe'}))
        self.assertTrue(GK.is_locked(self.prog))
        self.assertEqual(m.gate_lock({'level': 'medium', 'path': self.prog, 'name': 'tool.exe'}), '')
        GK.unlock_file(self.prog)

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
        self.assertEqual((st['mode'], st['held'], st['locked'], st['realtime_on']), ('watch', [], [], False))
        self.assertFalse(self.core(True).gate_release(5)['ok'])
        self.assertFalse(self.core(True).gate_end(True)['ok'])


if __name__ == '__main__':
    unittest.main()

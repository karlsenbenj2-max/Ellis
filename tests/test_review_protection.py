# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Faults found in the review of 1.7.7 in real-time protection, Gatekeeper, Rewind and the ransomware watch: one test
for each. Throwaway folders and harmless files only; the one program started is Python itself."""
import ctypes
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from tests import _env
from tests.test_gatekeeper import Base as GateBase, FakeWin, wait_for
from tests.test_ransom import JPG_HEAD, make_files, simulate_encryptor
import app as A  # noqa: F401
import gatekeeper as GK
import gatelock as GL
import protect as P
import ransom as R
import rewind as RW
import syscheck as S

ODD = 'odd\ud800name.exe'                       # NTFS allows this; UTF-8 does not


def full(p):
    """The full name of an existing file. %TEMP% can be a short 8.3 name (RUNNER~1 on GitHub's build machines), and
    Ellis lists a blocked file by its full name."""
    return os.path.normcase(os.path.realpath(p))


class Clock:
    def __init__(self, t=None):
        self.t = t or time.time() - 3600

    def __call__(self):
        return self.t


class OddFileNames(unittest.TestCase):
    def test_the_log_and_the_history_take_any_file_name(self):
        P.log_event('error', 'scanned ' + ODD)
        P.history_add('high', 'found ' + ODD, 'detail', 'C:\\x\\' + ODD, 'real-time')
        self.assertTrue(any('found odd' in e['title'] for e in P.history_read()))
        P.history_prune()
        self.assertTrue(any('found odd' in e['title'] for e in P.history_read()))

    def test_the_scan_thread_survives_a_file_that_breaks_everything(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        self.addCleanup(m.stop)
        done = []

        def scan_one(path, why):
            if 'bad' in path:
                raise RuntimeError('broken')
            done.append(path)
        m.scan_one = scan_one
        with mock.patch.object(P, 'log_event', side_effect=UnicodeEncodeError('utf-8', 'x', 0, 1, 'surrogates')):
            m.keep_scanning()
            m.queue_scan('C:\\x\\bad.exe', 'new')
            m.queue_scan('C:\\x\\good.exe', 'new')
            self.assertTrue(wait_for(lambda: done == ['C:\\x\\good.exe']))
        self.assertTrue(m.scan_thread.is_alive())

    def test_a_dead_scan_thread_is_reported_and_replaced(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        self.addCleanup(m.stop)
        m.scan_thread = threading.Thread(target=lambda: None)
        m.scan_thread.start()
        m.scan_thread.join()
        self.assertFalse(m.status()['checks']['files']['ok'])
        m.keep_scanning()
        self.assertTrue(m.scan_thread.is_alive())
        self.assertTrue(m.status()['checks']['files']['ok'])

    def test_the_window_always_gets_text_it_can_read(self):
        code = ("import sys, os, json\nsys.path[:0] = [os.path.join(sys.argv[1], 'native', 'engine'), sys.argv[1]]\n"
                "import engine_host as H\nH.send({'path': 'C:\\\\x\\\\odd' + chr(0xD800) + '.exe', 'face': chr(0x1F600)})\n")
        r = subprocess.run([sys.executable, '-c', code, _env.ROOT], capture_output=True, timeout=120, creationflags=0x08000000)
        line = r.stdout.decode('ascii').strip().splitlines()[-1]
        d = json.loads(line)
        d['path'].encode('utf-8')                                   # no half pair left
        self.assertEqual(d['face'], '\U0001F600')                   # a whole pair is untouched
        self.assertTrue(d['path'].startswith('C:\\x\\odd'))


class Gatekeeper(GateBase):
    HIGH = {'level': 'high', 'verdict': 'High risk', 'score': 80, 'sha256': 'a' * 64}

    def gate(self, scan, mode='block', **kw):
        self.win, self.mode = FakeWin(), mode
        g = GK.Gate(lambda: self.mode, scan, lambda *a: None, lambda *a: None, win=self.win, own_pid=999, **kw)
        self.win.start(10, r'C:\Windows\explorer.exe')
        g.look()
        return g

    def test_a_scan_that_fails_does_not_let_the_program_through(self):
        def scan(path, why):
            raise RuntimeError('broken')
        g = self.gate(scan)
        self.win.start(51, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: g.status()))
        self.assertEqual(self.win.resumed, [])
        self.assertIn('Could not be checked', g.status()[0]['verdict'])

    def test_closing_ellis_lets_every_paused_program_go_first(self):
        g = self.gate(lambda p, w: dict(self.HIGH))
        self.win.start(52, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: g.status()))
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        m.gate = g
        m.close()
        self.assertEqual(self.win.resumed, [52])                    # already done when close() returns
        self.win.start(53, self.prog)
        g.look()
        self.assertEqual(self.win.suspended, [52])                  # and nothing is paused after it

    def test_switching_to_watch_only_lets_paused_programs_go(self):
        g = self.gate(lambda p, w: dict(self.HIGH))
        self.win.start(54, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: g.status()))
        self.mode = 'watch'
        g.look()
        self.assertEqual((self.win.resumed, g.status()), ([54], []))

    def test_a_slow_signature_check_counts_towards_the_deadline(self):
        stop = threading.Event()
        self.addCleanup(stop.set)
        with mock.patch.object(GK, 'HOLD_DEADLINE', 0.3):
            g = self.gate(lambda p, w: stop.wait(20), signed=lambda p: stop.wait(20))
            self.win.start(55, self.prog)
            t = time.time()
            g.look()
            self.assertTrue(wait_for(lambda: self.win.resumed == [55], 4))
            self.assertLess(time.time() - t, 3)

    def test_a_blocked_file_that_is_moved_stays_on_the_list_and_can_be_unblocked(self):
        self.assertEqual(GK.lock_file(self.prog, {'name': 'tool.exe'}), (True, ''))
        os.makedirs(os.path.join(self.tmp, 'other'))
        new = os.path.join(self.tmp, 'other', 'renamed.exe')
        os.replace(self.prog, new)
        self.assertTrue(GK.is_locked(new))                          # Windows moves the entry along with the file
        self.assertEqual([os.path.normcase(v['path']) for v in GK.locked_files()], [full(new)])
        self.assertEqual(GK.unlock_file(GK.locked_files()[0]['path']), (True, ''))
        self.assertFalse(GK.is_locked(new))
        self.assertEqual(GK.locked_files(), [])

    def test_a_file_blocked_by_its_short_name_can_be_unblocked_by_its_full_name(self):
        d = os.path.join(self.tmp, 'a folder with a long name')
        os.makedirs(d)
        buf = ctypes.create_unicode_buffer(1024)
        ctypes.windll.kernel32.GetShortPathNameW(d, buf, 1024)
        if '~' not in os.path.basename(buf.value):
            self.skipTest('this drive makes no short names')
        long, short = os.path.join(d, 'tool.exe'), os.path.join(buf.value, 'tool.exe')
        os.replace(self.prog, long)
        self.assertEqual(GK.lock_file(short, {'name': 'tool.exe'}), (True, ''))
        self.assertTrue(GK.is_locked(long))
        moved = os.path.join(d, 'renamed.exe')
        os.replace(long, moved)
        self.assertEqual([os.path.normcase(v['path']) for v in GK.locked_files()], [full(moved)])
        self.assertEqual(GK.unlock_file(GK.locked_files()[0]['path']), (True, ''))
        self.assertFalse(GK.is_locked(moved))
        self.assertEqual(GK.locked_files(), [])

    def test_a_blocked_file_that_was_deleted_drops_off(self):
        GK.lock_file(self.prog)
        os.remove(self.prog)
        self.assertEqual(GK.locked_files(), [])

    def test_a_blocked_file_on_a_missing_drive_stays_listed(self):
        GK.lock_file(self.prog)
        with mock.patch.object(GL, 'locate', lambda e: None):
            got = GK.locked_files()
            self.assertEqual([(v['path'], v.get('missing')) for v in got], [(self.prog, True)])
            self.assertFalse(GK.unlock_file(self.prog)[0])          # says why instead of forgetting it
        self.assertEqual(GK.unlock_file(self.prog), (True, ''))

    def test_nothing_is_blocked_when_the_list_cannot_be_saved(self):
        with mock.patch.object(GK, '_save', side_effect=OSError(28, 'No space left')):
            ok, why = GK.lock_file(self.prog)
        self.assertFalse(ok)
        self.assertIn('No space left', why)
        self.assertFalse(GK.is_locked(self.prog))

    def test_allowing_still_continues_the_program_when_the_list_cannot_be_saved(self):
        g = self.gate(lambda p, w: dict(self.HIGH))
        self.win.start(56, self.prog)
        g.look()
        self.assertTrue(wait_for(lambda: g.status()))
        with mock.patch.object(GK, '_save', side_effect=OSError(28, 'No space left')):
            self.assertTrue(g.allow(56))
        self.assertEqual(self.win.resumed, [56])

    def test_a_changed_program_with_the_same_size_and_time_is_a_new_one(self):
        a, st = GK._pkey(self.prog), os.stat(self.prog)
        with open(self.prog, 'r+b') as f:
            f.write(b'MZ' + b'\1' * 200)
        os.utime(self.prog, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertNotEqual(GK._pkey(self.prog), a)

    def test_an_allowed_list_changed_by_something_else_is_not_believed(self):
        GK._save({'locks': {}, 'held': [], 'allowed': {'a' * 64: {'name': 'x', 'at': 1}}})
        self.assertEqual(len(GK.allowed_list()), 1)                 # a list from before sealing is taken as it is
        with open(GK.STATE_FILE + '.seal', 'w') as f:
            f.write('0' * 64)
        with mock.patch.object(GK.seal, 'check', lambda p, wait=0: GK.seal.CHANGED):
            self.assertEqual(GK.allowed_list(), [])


    def sealed(self):
        for p in (mock.patch.object(GK.seal, 'ENABLED', True), mock.patch.object(GK, '_told', set())):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(GK.seal.take_events)
        self.addCleanup(GK.seal._key.clear)
        GK.allow_add('a' * 64, {'name': 'x.exe'})

    def test_the_allowed_list_survives_saves_that_windows_refuses(self):
        self.sealed()
        with open(GK.STATE_FILE, 'rb'):                             # held open, as a backup tool does: no swap possible
            for n in 'bcd':
                with self.assertRaises(OSError):
                    GK.allow_add(n * 64)
        self.assertEqual([v['sha256'] for v in GK.allowed_list()], ['a' * 64])
        GK.allow_add('e' * 64)
        self.assertEqual({v['sha256'] for v in GK.allowed_list()}, {'a' * 64, 'e' * 64})

    def test_a_list_that_cannot_be_read_is_not_saved_as_empty(self):
        GK.lock_file(self.prog)
        real = open

        def refused(p, *a, **k):
            if p == GK.STATE_FILE:
                raise PermissionError(13, 'in use')
            return real(p, *a, **k)
        with mock.patch('builtins.open', refused), self.assertRaises(OSError):
            GK.allow_add('b' * 64)
        self.assertEqual([v['path'] for v in GK.locked_files()], [self.prog])

    def test_a_damaged_list_is_kept_under_another_name(self):
        os.makedirs(os.path.dirname(GK.STATE_FILE), exist_ok=True)
        with open(GK.STATE_FILE, 'w') as f:
            f.write('{"locks": {"c:\\\\x')
        GK.allow_add('b' * 64)
        kept = [n for n in os.listdir(os.path.dirname(GK.STATE_FILE)) if n.startswith('gatekeeper.json.changed-')]
        self.assertEqual(len(kept), 1)
        os.remove(os.path.join(os.path.dirname(GK.STATE_FILE), kept[0]))

    def test_a_list_changed_outside_is_told_once_in_both_windows(self):
        # What earlier tests in this process left: messages, and a threat list without a seal, which would be told as well.
        A.seal.take_events()
        p = mock.patch.object(A.E, 'INTEL_FILE', os.path.join(_env.work_dir('no-lists'), 'threat-lists.json'))
        p.start()
        self.addCleanup(p.stop)
        self.sealed()
        d = json.load(open(GK.STATE_FILE, encoding='utf-8'))
        d['allowed']['f' * 64] = {'name': 'sneaked in', 'at': 1}
        with open(GK.STATE_FILE, 'w', encoding='utf-8') as f:
            json.dump(d, f)
        told = []
        for _ in range(3):                                          # three starts
            GK._told.clear()
            with mock.patch.object(A.P, 'blank_old_plain_keys', return_value=([], [])), \
                    mock.patch.object(A.E, 'allow_items'), mock.patch.object(A.P, 'was_restored'):
                A.start_checks(mock.Mock(smoke=False, notice=lambda *a: told.append(a)))
        self.assertEqual(len(told), 1)
        self.assertIn('Gatekeeper', told[0][1])
        with open(os.path.join(_env.ROOT, 'native', 'engine', 'engine_host.py'), encoding='utf-8') as f:
            self.assertIn('A.start_checks(core)', f.read())

    def test_a_blocked_file_on_a_drive_with_another_letter_can_be_unblocked(self):
        GK.lock_file(self.prog)
        free = next(c for c in 'QRSTUVWXYZ' if not os.path.exists(c + ':\\'))
        d = GK._load()
        v = d['locks'].pop(GK._key(self.prog))
        v['path'] = free + self.prog[1:]                            # the letter it had when it was blocked
        d['locks'][GK._key(v['path'])] = v
        GK._save(d)
        got = GK.locked_files()
        self.assertEqual([(os.path.normcase(x['path']), x.get('missing')) for x in got], [(full(self.prog), None)])
        self.assertEqual(GK.unlock_file(got[0]['path']), (True, ''))
        self.assertFalse(GK.is_locked(self.prog))

    def test_an_entry_on_a_lost_drive_can_be_taken_off_the_list(self):
        GK.lock_file(self.prog)
        self.addCleanup(GL.remove, self.prog)
        c = mock.Mock()
        with mock.patch.object(GL, 'locate', lambda e: None):
            c.confirm.return_value = False
            self.assertEqual(A.Core.gate_unlock(c, self.prog)['error'], 'cancelled')
            self.assertEqual(len(GK.locked_files()), 1)
            c.confirm.return_value = True
            self.assertTrue(A.Core.gate_unlock(c, self.prog)['ok'])
            self.assertIn('no longer unblock', c.confirm.call_args[0][1])
            self.assertEqual(GK.locked_files(), [])

    def test_switching_real_time_protection_off_waits_for_paused_programs(self):
        c = mock.Mock(lock=threading.RLock())
        m = c.monitor
        A.Core.stop_monitor(c)
        m.close.assert_called_once()

    def test_programs_a_crash_left_paused_continue_also_with_real_time_off(self):
        with mock.patch.object(A.P.GK, 'release_leftovers') as go, mock.patch.object(A.P, 'blank_old_plain_keys', return_value=([], [])):
            A.start_checks(mock.Mock(smoke=False))
        go.assert_called_once()


class Uninstalling(unittest.TestCase):
    def test_a_program_left_paused_is_let_go(self):
        out = os.path.join(_env.work_dir('letgo'), 'n.txt')
        code = "import sys, time\nn = 0\nwhile True:\n    n += 1\n    open(sys.argv[1], 'w').write(str(n))\n    time.sleep(0.03)\n"
        p = subprocess.Popen([sys.executable, '-I', '-c', code, out], creationflags=0x08000000)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)

        def count():
            try:
                with open(out) as f:
                    return int(f.read() or 0)
            except (OSError, ValueError):
                return -1
        self.assertTrue(wait_for(lambda: count() > 2, 20))
        win = GK.Win()
        path = win.path(p.pid)
        h = win.open(p.pid, path)
        self.addCleanup(win.close, h)
        self.assertTrue(win.suspend(h))
        time.sleep(0.2)
        a = count()
        self.assertEqual(GL.let_go([{'pid': p.pid, 'path': 'C:\\other.exe'}, 'nonsense', {'pid': 'x'}]), 0)
        time.sleep(0.2)
        self.assertEqual(count(), a)                                # another program's entry touches nothing
        self.assertEqual(GL.release({'held': [{'pid': p.pid, 'path': path}]}), (0, [], 1))
        self.assertTrue(wait_for(lambda: count() > a))

    def test_the_new_uninstaller_does_it_too(self):
        spec = importlib.util.spec_from_file_location('uh', os.path.join(_env.ROOT, 'native', 'engine', 'uninstall_host.py'))
        with open(spec.origin, encoding='utf-8') as f:
            self.assertIn('gatelock.release(state or {})', f.read())


class Rewind(unittest.TestCase):
    def setUp(self):
        self.work = _env.work_dir('rewind-review')
        self.docs = os.path.join(self.work, 'Documents')
        os.makedirs(self.docs)
        self.clock = Clock()
        self.root = os.path.join(self.work, 'vault')
        self.vault = self.open()

    def open(self):
        return RW.Vault(self.root, 50 * 2 ** 20, clock=self.clock)

    def objects(self):
        return sum(len(fs) for d, ds, fs in os.walk(os.path.join(self.root, 'objects')))

    def test_a_damaged_index_falls_back_and_deletes_nothing(self):
        files = make_files(self.docs, 5)
        self.vault.snapshot([self.docs])
        with open(files[0], 'ab') as f:
            f.write(b'more')
        self.vault.snapshot([self.docs])
        kept = self.objects()
        with open(self.vault.index_path, 'w') as f:
            f.write('{"damaged')
        v = self.open()
        self.assertEqual(v.counts()[0], 5)                          # from the copy before it
        v.snapshot([self.docs])
        self.assertGreaterEqual(self.objects(), kept)
        for p in (v.index_path, v.index_path + '.bak'):
            with open(p, 'w') as f:
                f.write('')
        v = self.open()
        v.snapshot([self.docs])
        self.assertGreaterEqual(self.objects(), kept)               # neither readable: the saved files are still kept

    def test_files_you_deleted_long_ago_are_not_brought_back(self):
        files = make_files(self.docs, 4)
        self.vault.snapshot([self.docs])
        os.remove(files[0])
        self.vault.snapshot([self.docs])
        self.clock.t += 3000
        start = time.time() - 60
        os.remove(files[1])                                         # this one goes during the incident
        self.assertEqual([i['path'] for i in self.vault.plan(start, time.time() + 1)['restore']], [files[1]])

    def test_a_file_that_came_back_unchanged_is_there_again(self):
        p = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        aside = os.path.join(self.work, 'aside')
        os.replace(p, aside)
        self.clock.t += 60
        self.vault.snapshot([self.docs])                            # noticed as gone
        os.replace(aside, p)
        self.vault.save_paths([p])
        self.clock.t += 600
        start = self.clock.t
        os.remove(p)                                                # the incident
        self.assertEqual([i['path'] for i in self.vault.plan(start, start + 10)['restore']], [p])

    def test_nothing_is_overwritten_without_a_whole_copy_of_it(self):
        a = make_files(self.docs, 1)[0]
        self.vault.snapshot([self.docs])
        with open(a, 'wb') as f:
            f.write(b'z' * 5000)
        it = [{'path': a, 'sha': self.vault.index[os.path.normcase(a)]['versions'][-1]['sha'], 'size': 1, 'missing': False}]
        with mock.patch.object(RW, 'MAX_FILE', 1000):
            self.assertEqual(len(self.vault.restore(it)['failed']), 1)
        with mock.patch.object(RW.ransom, 'read_head', lambda *x: None):
            self.assertEqual(len(self.vault.restore(it)['failed']), 1)
        with open(a, 'rb') as f:
            self.assertEqual(f.read(), b'z' * 5000)

    def test_a_file_that_cannot_be_read_does_not_break_the_plan(self):
        make_files(self.docs, 2)
        self.clock.t = time.time() + 5
        self.vault.snapshot([self.docs])
        with mock.patch.object(RW.ransom, 'read_head', lambda *x: None):
            self.vault.plan(self.clock.t, self.clock.t + 1)

    def test_an_edit_after_the_alarm_is_kept_and_later_damage_is_not(self):
        files = make_files(self.docs, 2, exts=('docx',))
        self.vault.snapshot([self.docs])
        end = time.time() - 10
        with open(files[0], 'ab') as f:
            f.write(b'my own edit')
        simulate_encryptor(files[1:])
        plan = self.vault.plan(end - 600, end)
        self.assertEqual(plan['changed_since'], [files[0]])
        self.assertEqual([i['path'] for i in plan['restore']], [files[1]])

    def test_a_run_stops_when_the_alarm_comes(self):
        make_files(self.docs, 10)
        n = []

        def stop():
            n.append(1)
            if len(n) == 4:
                self.vault.freeze('test')
            return False
        self.assertLess(self.vault.snapshot([self.docs], stop=stop), 10)

    def test_the_status_can_be_read_while_a_run_adds_files(self):
        make_files(self.docs, 60)
        errors = []
        t = threading.Thread(target=self.vault.snapshot, args=([self.docs],))
        t.start()
        while t.is_alive():
            try:
                self.vault.counts()
                self.vault.plan(0, 1)
            except Exception as e:
                errors.append(e)
        t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.vault.counts(), (60, 60))


class RansomWatch(unittest.TestCase):
    def test_ordinary_media_is_not_called_encrypted(self):
        rnd = bytes(range(256)) * 16
        for name, head in (('film.mov', b'\x00\x00\x00\x08wide\x00\x00\x10\x00mdat'), ('old.mov', b'\x00\x01\x00\x00mdat'),
                           ('song.mp3', b'\xff\xfa\x90\x00'), ('song2.mp3', b'\xff\xfb\x90\x64'),
                           ('photo.jpg', b'RIFF\x00\x10\x00\x00WEBPVP8 '), ('photo.png', JPG_HEAD)):
            self.assertFalse(R.looks_encrypted(name, head + rnd), name)

    def test_scrambled_media_still_is(self):
        import random
        for ext in ('mov', 'mp3', 'jpg', 'png', 'docx', 'pdf'):
            hits = sum(bool(R.looks_encrypted('a.' + ext, random.Random(i).randbytes(4096))) for i in range(300))
            self.assertGreaterEqual(hits, 297, ext)

    def test_a_cloud_only_file_is_not_opened(self):
        class St:
            st_file_attributes = 0x400000
        with mock.patch.object(R.os, 'stat', lambda p: St), mock.patch.object(R, 'read_head', lambda *a: self.fail('opened')):
            self.assertEqual(R.Detector._read('C:\\x\\a.docx'), b'')


class HonestStatus(unittest.TestCase):
    def test_defender_is_not_called_off_when_another_antivirus_is_on(self):
        self.assertFalse(P.defender_off('False|False|False|Not running|1'))
        self.assertFalse(P.defender_off('False|True|True|Passive Mode|0'))
        self.assertFalse(P.defender_off('True|True|True|Normal|0'))
        self.assertTrue(P.defender_off('False|True|True|Normal|0'))
        self.assertIsNone(P.defender_off(''))
        self.assertIsNone(P.defender_off('||||0'))

    def test_the_alert_about_defender_comes_once(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        said, answers = [], ['False|True|True|Normal|0'] * 3 + ['True|True|True|Normal|0', 'False|True|True|Normal|0']
        m.say = lambda *a, **k: said.append(a)
        with mock.patch.object(P.E, 'run_ps_file', lambda *a, **k: answers.pop(0)):
            for _ in range(5):
                m.poll_defender()
        self.assertEqual(len(said), 2)

    def test_the_monitor_does_not_wait_for_windows_answer_about_defender(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        said, go, asked = [], threading.Event(), []
        self.addCleanup(go.set)
        m.say = lambda *a, **k: said.append(a)

        def slow(*a, **k):
            asked.append(1)
            go.wait(20)
            return 'False|True|True|Normal|0'
        with mock.patch.object(P.E, 'run_ps_file', slow):
            t = time.monotonic()
            m.poll_defender()
            m.poll_defender()                                       # still busy: not asked a second time
            self.assertLess(time.monotonic() - t, 5)
            self.assertEqual((len(asked), said), (1, []))
            m.defender_ask_at -= 200
            self.assertRaisesRegex(P.PartlyWorking, 'does not answer', m.poll_defender)
            go.set()
            m.defender_ask.join(10)
        self.assertEqual(len(said), 1)                              # the late answer counts

    def test_a_question_about_defender_that_failed_is_counted(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        with mock.patch.object(P.E, 'run_ps_file', side_effect=OSError('no PowerShell')), mock.patch.object(P, 'log_event'):
            self.assertFalse(m.run_check('defender'))
        with mock.patch.object(P.E, 'run_ps_file', return_value='True|True|True|Normal|0'):
            self.assertTrue(m.run_check('defender'))

    def test_a_folder_that_cannot_be_watched_is_reported(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        m.ransom = mock.Mock(watchers={}, bad={'D:\\Documents'})
        with self.assertRaisesRegex(OSError, 'D:'):
            m.poll_ransom()

    def test_one_folder_that_cannot_be_watched_does_not_rest_the_ransomware_watch(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        m.ransom = mock.Mock(watchers={}, bad={'D:\\Documents'})
        for _ in range(20):
            self.assertFalse(m.breaker.record('ransom', m.run_check('ransom')))
        self.assertTrue(m.breaker.allowed('ransom'))
        c = m.status()['checks']['ransom']
        self.assertFalse(c['ok'])                                   # still shown as a problem
        self.assertIn('D:', c['error'])

    def test_an_alarm_does_not_wait_for_a_resting_check(self):
        m = P.Monitor(dict(P.DEFAULTS, gatekeeper='off'), lambda e: None)
        said = []
        m.say = lambda *a, **k: said.append(a[1])
        m.CHECKS = ()
        m.ransom_alarms.append(('30 files changed', ['why'], ['C:\\x\\a.docx']))
        with mock.patch.object(P, 'rewind_alarm', return_value=0), mock.patch.object(P.S, 'list_processes', side_effect=OSError), \
                mock.patch.object(P.S, 'autostart_entries', return_value=S.Entries()), mock.patch.object(m, 'snapshot_files', return_value={}):
            m.start()
            try:
                self.assertTrue(wait_for(lambda: any('POSSIBLE RANSOMWARE' in t for t in said), 8))
            finally:
                m.close()
                m.join(10)

    def test_the_first_list_of_tasks_is_not_a_burst_of_alerts(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        said = []
        m.say = lambda *a, **k: said.append(a[1])

        def entries(tasks, known=True, **more):
            e = S.Entries({f'Task\\{n}': ('Scheduled task', n, 'C:\\x\\a.exe') for n in tasks}, **more)
            e.tasks_known = known
            return e
        rounds = [entries([], False), entries([], False), entries('abc'), entries('abcd')]
        with mock.patch.object(P.S, 'autostart_entries', lambda *a, **k: rounds.pop(0)):
            m.auto = rounds.pop(0)
            m.poll_persistence()
            m.poll_persistence()
            self.assertEqual(said, [])
            m.poll_persistence()
        self.assertEqual(len(said), 1)                              # a task made after that is still reported
        self.assertIn('"d"', said[0])
        m.auto, rounds, said[:] = None, [entries('abc')], []        # the first list could not be read at all
        with mock.patch.object(P.S, 'autostart_entries', lambda *a, **k: rounds.pop(0)):
            m.poll_persistence()
        self.assertEqual(said, [])

    def test_tasks_windows_did_not_list_are_not_new_the_next_time(self):
        m = P.Monitor(dict(P.DEFAULTS), lambda e: None)
        said = []
        m.say = lambda *a, **k: said.append(a)

        def entries(tasks, known=True):
            e = S.Entries({f'Task\\{n}': ('Scheduled task', n, 'C:\\x\\a.exe') for n in tasks})
            e.tasks_known = known
            return e
        rounds = [entries(['a', 'b']), entries([], False), entries(['a', 'b'])]
        with mock.patch.object(P.S, 'autostart_entries', lambda *a, **k: rounds.pop(0)):
            m.auto = rounds.pop(0)
            m.poll_persistence()
            m.poll_persistence()
        self.assertEqual(said, [])

    def test_long_program_paths_are_read_whole(self):
        with open(S.__file__, encoding='utf-8') as f:
            self.assertIn('for size in (1024, 32768)', f.read())


if __name__ == '__main__':
    unittest.main()

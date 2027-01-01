# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Protection when the PC does not play along: a drive that goes away, a power cut, a disk that is full, a clock that is put
back. An alarm must be true, and a program must not stay paused. Everything works on harmless files in throwaway folders."""
import os
import threading
import time
import unittest
from unittest import mock

from tests import _env
import gatekeeper as GK
import protect as P
import rewind as RW


def write(p, b):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(b)
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('edges')

    def patch(self, obj, name, *a, **k):
        p = mock.patch.object(obj, name, *a, **k)
        m = p.start()
        self.addCleanup(p.stop)
        return m


class BaitAndDrive(Base):
    """Documents can be on a USB drive or on a network drive. After sleep either is often gone for a while."""
    def setUp(self):
        super().setUp()
        self.patch(P, 'tripwire_dirs', lambda: [self.dir])
        self.patch(P, '_baits_told', lambda: os.path.join(self.dir, 'told.json'))
        self.patch(P, 'rewind_keep', lambda s: 0)
        self.patch(P.S, 'list_processes', lambda **k: {})
        self.said = []
        self.m = object.__new__(P.Monitor)
        self.m.settings, self.m.say = {}, lambda *a: self.said.append(a)
        self.m.set_tripwire()
        self.bait, = self.m.trip

    def no_drive(self):
        """The drive is not there: neither the bait nor the root of the drive can be found."""
        stat, isdir = os.stat, os.path.isdir
        root = os.path.splitdrive(self.bait)[0].lower() + os.sep

        def gone(p, *a, **k):
            if str(p).lower().startswith(root):
                raise FileNotFoundError(2, 'The system cannot find the path specified', str(p))
            return stat(p, *a, **k)
        return mock.patch.multiple(P.os, stat=gone), \
            mock.patch.object(P.os.path, 'isdir', lambda p: not str(p).lower().startswith(root) and isdir(p))

    def test_a_drive_that_is_pulled_out_is_no_alarm(self):
        a, b = self.no_drive()
        with a, b:
            self.m.poll_tripwire()
        self.assertEqual(self.said, [])
        self.m.poll_tripwire()                              # it is back, and the bait is as it was
        self.assertEqual(self.said, [])

    def test_what_happened_to_the_bait_meanwhile_is_an_alarm(self):
        for change in ('changed', 'deleted'):
            with self.subTest(change):
                self.setUp()
                a, b = self.no_drive()
                with a, b:
                    self.m.poll_tripwire()
                os.chmod(self.bait, 0o666)
                if change == 'deleted':
                    os.remove(self.bait)
                else:
                    with open(self.bait, 'r+b') as f:
                        f.truncate(10)
                self.m.poll_tripwire()
                self.assertEqual(len(self.said), 1)

    def test_a_folder_that_is_gone_while_its_drive_is_there_is_an_alarm(self):
        os.chmod(self.bait, 0o666)
        os.remove(self.bait)
        os.remove(P._baits_told())
        os.rmdir(self.dir)
        self.m.poll_tripwire()
        self.assertEqual(len(self.said), 1)

    def test_a_new_bait_is_on_the_disk_at_once(self):
        """Without that a power cut leaves a file of the right name with nothing in it, and the next start says ransomware."""
        os.chmod(self.bait, 0o666)
        os.remove(self.bait)
        done, real = [], os.fsync
        self.patch(P.os, 'fsync', side_effect=lambda fd: (done.append(os.fstat(fd).st_size), real(fd)))
        P.tripwire_setup()
        self.assertEqual(done, [len(P.TRIP_BODY)])


class SecondBaitAlarm(Base):
    def test_it_does_not_promise_thirty_more_days(self):
        now = [time.time()]
        self.patch(P, 'REWIND_DIR', os.path.join(self.dir, 'store'))
        self.patch(P, '_baits_told', lambda: os.path.join(self.dir, 'told.json'))
        self.patch(P, 'rewind_folders', lambda: [os.path.join(self.dir, 'docs')])
        self.patch(P.S, 'list_processes', lambda **k: {})
        self.patch(P.time, 'time', lambda: now[0])
        write(os.path.join(self.dir, 'docs', 'a.txt'), b'a' * 100)
        s = dict(P.DEFAULTS, rewind=True)
        v = P.rewind_vault(s)
        v.clock = lambda: now[0]
        P.rewind_snapshot(s)
        m, said = object.__new__(P.Monitor), []
        m.settings, m.trip_failed, m.say = s, [], lambda *a: said.append(a[2])
        bait = write(os.path.join(self.dir, 'bait.docx'), b'x')
        for day in (0, 27):
            now[0] += day * 86400
            m.trip = {bait: (1, 1)}
            m.poll_tripwire()
        self.assertIn('for 30 days', said[0])
        self.assertNotIn('for 30 days', said[1])
        self.assertIn('for 3 more days', said[1])
        self.assertIn('at least 7 days', said[1])


class FloodedHistory(Base):
    """A history past its size is cleaned up at once. When that cannot be done (the disk is full, or another program has the
    file open), it must not be tried again for each new entry: reading 100 MB takes seconds, and an alarm waits for it."""
    def setUp(self):
        super().setUp()
        self.patch(P, 'HISTORY_FILE', os.path.join(self.dir, 'history.jsonl'))
        self.patch(P, 'HISTORY_BYTES', 20_000)

    def flood(self, n):
        for i in range(n):
            P.history_add('info', f'entry {i}', 'x' * 400)

    def test_a_clean_up_that_fails_is_not_repeated_for_each_entry(self):
        rows = self.patch(P, '_history_rows', wraps=P._history_rows)
        with mock.patch.object(P.seal, 'write_synced', side_effect=OSError(28, 'No space left on device')):
            self.flood(200)
        self.assertLess(rows.call_count, 30)
        self.assertGreater(rows.call_count, 1)              # but it is tried again
        P.history_add('critical', 'the one that matters')   # and nothing was lost meanwhile
        self.assertEqual(len(P.history_read()), 201)

    def test_it_is_cleaned_up_once_that_is_possible(self):
        with mock.patch.object(P.seal, 'write_synced', side_effect=OSError(28, 'No space left on device')):
            self.flood(100)
        self.flood(60)
        self.assertLess(os.path.getsize(P.HISTORY_FILE), 30_000)


class NearlyFullDisk(Base):
    def setUp(self):
        super().setUp()
        self.docs, self.store = os.path.join(self.dir, 'docs'), os.path.join(self.dir, 'store')
        self.v = RW.Vault(self.store, 2 ** 30)
        self.room = 50_000
        self.patch(RW.os, 'fsync', side_effect=self.full)

    def full(self, fd):
        if os.fstat(fd).st_size > self.room:
            raise OSError(28, 'No space left on device')

    def left_over(self):
        return [f for d, ds, fs in os.walk(self.store) for f in fs if f.endswith('.tmp')]

    def big(self, n):
        for i in range(n):
            write(os.path.join(self.docs, f'a{i:02}.jpg'), os.urandom(60_000))

    def test_many_files_too_large_for_the_room_left_do_not_end_the_run(self):
        self.big(25)
        write(os.path.join(self.docs, 'z.txt'), b'my work ' * 50)
        for _ in range(3):
            with self.assertRaises(OSError):                # it is still said that some are not saved
                self.v.snapshot([self.docs])
        self.assertEqual([os.path.basename(p) for k, p, vs, gone in self.v._view()], ['z.txt'])

    def test_a_disk_with_no_room_at_all_ends_it(self):
        self.big(25)
        self.room = -1
        tried = self.patch(RW.Vault, '_version', autospec=True, side_effect=RW.Vault._version)
        with self.assertRaises(OSError):
            self.v.snapshot([self.docs])
        self.assertEqual(tried.call_count, 20)

    def test_a_copy_that_was_not_finished_does_not_stay(self):
        self.big(3)
        with self.assertRaises(OSError):
            self.v.snapshot([self.docs])
        self.assertEqual(self.left_over(), [])

    def test_one_left_by_a_power_cut_goes_too_and_takes_no_room(self):
        write(os.path.join(self.store, 'objects', 'ab', 'ab' * 32 + '.z.tmp'), b'x' * 40_000)
        write(os.path.join(self.docs, 'z.txt'), b'my work ' * 50)
        v = RW.Vault(self.store, 2 ** 30)
        v.snapshot([self.docs])
        self.assertEqual(self.left_over(), [])
        self.assertLess(v.used(), 1000)
        self.assertEqual(v.used(), RW.Vault(self.store, 2 ** 30).used())


class ClockPutBack(Base):
    """Windows sets a wrong clock right soon after the start, which is when programs start too."""
    def test_a_program_is_not_paused_longer_for_it(self):
        self.patch(GK, 'STATE_FILE', os.path.join(self.dir, 'gatekeeper.json'))
        self.patch(GK, 'HOLD_DEADLINE', 0.6)
        self.patch(GK, 'READ_MARGIN', 0.1)
        win = mock.Mock()
        win.open.return_value, win.suspend.return_value, win.gone.return_value = 5, True, False
        p = write(os.path.join(self.dir, 'App.exe'), b'MZ')
        end = threading.Event()
        self.addCleanup(end.set)
        g = GK.Gate(lambda: 'block', lambda path, why: end.wait(20) and None, lambda *a, **k: None, lambda *a: None, win=win,
                    ask=lambda i: 'later', signed=lambda p: False, store=lambda *a: False)
        g.take(77, p, 'block')
        self.assertTrue(g.held)
        real = time.time
        self.patch(GK.time, 'time', lambda: real() - 3600)
        until = time.monotonic() + 4
        while g.held and time.monotonic() < until:
            time.sleep(0.05)
        self.assertFalse(g.held)
        win.resume.assert_called_once()


class WarningThatFails(Base):
    def test_the_user_is_asked_all_the_same(self):
        self.patch(GK, 'STATE_FILE', os.path.join(self.dir, 'gatekeeper.json'))
        win = mock.Mock()
        win.open.return_value, win.suspend.return_value, win.gone.return_value = 5, True, False
        p = write(os.path.join(self.dir, 'App.exe'), b'MZ')
        logs, asked = [], threading.Event()
        g = GK.Gate(lambda: 'block', lambda path, why: {'level': 'high', 'verdict': 'x', 'score': 60, 'sha256': 'a' * 64, 'reasons': []},
                    mock.Mock(side_effect=RuntimeError("can't start new thread")), lambda *a: logs.append(a[1]), win=win,
                    ask=lambda i: asked.set() or 'later', signed=lambda p: False, store=lambda *a: False)
        g.take(77, p, 'block')
        self.assertTrue(asked.wait(5))
        self.assertTrue(g.held)
        self.assertFalse([x for x in logs if 'let continue' in x])


if __name__ == '__main__':
    unittest.main()

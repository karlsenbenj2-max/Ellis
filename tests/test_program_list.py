# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The lists of running programs that Ellis asks for all day: the short form of newer Windows says the same as the full one, the
full one is used where the short one is missing or wrong, and two looks are compared as bytes."""
import ctypes
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import protect as P
import syscheck as S


def names(procs):
    return {pid: (p['ppid'], p['name']) for pid, p in procs.items()}


def full(**k):
    with mock.patch.object(S, 'short_list', lambda: None):
        return S.list_processes(**k)


class Lists(unittest.TestCase):
    def setUp(self):
        if S.short_list() is None:
            self.skipTest('this Windows has no short list')

    def test_short_and_full_list_say_the_same(self):
        for _ in range(5):                      # programs start and end meanwhile: only what stood in both full lists counts
            before, short, after = (names(f(want_cmd=False, want_path=False)) for f in (full, S.list_processes, full))
            steady = {k: v for k, v in before.items() if after.get(k) == v}
            self.assertGreater(len(steady), 5)
            self.assertEqual({k: short.get(k) for k in steady}, steady)

    def test_paths_and_commands_are_still_given(self):
        a, b = S.list_processes()[os.getpid()], full()[os.getpid()]
        self.assertEqual(a, b)
        self.assertTrue(a['path'] and a['cmd'])

    def test_a_new_program_is_in_it(self):
        p = subprocess.Popen([sys.executable, '-c', 'input()'], stdin=subprocess.PIPE, creationflags=0x08000000)
        try:
            self.assertEqual(S.list_processes(want_cmd=False, want_path=False)[p.pid]['ppid'], os.getpid())
        finally:
            p.communicate(b'\n')

    def test_more_programs_than_there_is_room_for(self):
        real, sizes = S.ntdll.NtQuerySystemInformation, []

        def small(what, room, size, need):
            sizes.append(size)
            if len(sizes) < 3:
                need._obj.value = size + 10
                return 0xC0000004 - (1 << 32)
            return real(what, room, size, need)
        with mock.patch.object(S.ntdll, 'NtQuerySystemInformation', small):
            self.assertTrue(S.short_list())
        self.assertEqual(sizes, sorted(set(sizes)))


class NoShortList(unittest.TestCase):
    def answer(self, status, change=None):
        real = S.ntdll.NtQuerySystemInformation

        def call(what, room, size, need):
            got = real(what, room, size, need)
            if change and got == 0:
                change(room, need._obj)
            return got if status is None else status
        with mock.patch.object(S.ntdll, 'NtQuerySystemInformation', call):
            self.assertIsNone(S.short_list())
            self.assertIn(os.getpid(), S.list_processes(want_cmd=False, want_path=False))   # the full list is asked instead

    def test_windows_does_not_know_it(self):
        self.answer(0xC0000003 - (1 << 32))

    def test_always_too_small(self):
        self.answer(0xC0000004 - (1 << 32))

    def test_an_answer_that_means_something_else(self):
        def cut(room, need):
            need.value = 20

        def shifted(room, need):
            ctypes.memmove(room, room.raw[8:need.value], need.value - 8)

        def zeros(room, need):
            ctypes.memset(room, 0, need.value)

        def other_name(room, need):
            mine = os.path.basename(S._path_cmd(S.wintypes.HANDLE(-1), False)[0]).encode('utf-16-le')
            room.raw = room.raw.replace(mine, b'?\0' * (len(mine) // 2))
        for change in (cut, shifted, zeros, other_name):
            with self.subTest(change.__name__):
                self.answer(None, change)


class Numbers(unittest.TestCase):
    def test_same_numbers_as_the_list_of_programs(self):
        one, listed, two = set(S.pid_list()), set(S.list_processes(want_cmd=False, want_path=False)), set(S.pid_list())
        self.assertIn(os.getpid(), one)
        self.assertLessEqual(one & two, listed)

    def test_the_watch_sees_a_program_come_and_go(self):
        w = P.CommandWatch(lambda: True, threading.Event())
        w.look()
        self.assertIn(os.getpid(), w.known)
        p = subprocess.Popen([sys.executable, '-c', 'input()'], stdin=subprocess.PIPE, creationflags=0x08000000)
        try:
            w.look()
            self.assertIn(p.pid, w.known)
            self.look_until(w, lambda: p.pid in w.seen)     # Windows may not have filled in its name yet: then it is looked at again
            self.assertIn(p.pid, w.seen)
        finally:
            p.communicate(b'\n')
        pid = p.pid
        del p                                   # closes the last handle: until then Windows keeps the number
        self.look_until(w, lambda: pid not in w.known)      # another program (an antivirus) may hold on to it for a moment
        self.assertNotIn(pid, w.known)

    @staticmethod
    def look_until(w, done, seconds=5):
        """Looks as the watch does, every 10 ms."""
        end = time.monotonic() + seconds
        w.look()
        while not done() and time.monotonic() < end:
            time.sleep(0.01)
            w.look()

    def test_a_look_at_the_same_programs_opens_none(self):
        w = P.CommandWatch(lambda: True, threading.Event())
        row = S.pid_list()
        w.pids = lambda: row[:]                 # an equal list, not the same one
        w.look()
        with mock.patch.object(S, 'proc_facts') as facts, mock.patch.object(P, 'set', create=True, side_effect=AssertionError):
            w.look()
        facts.assert_not_called()


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Files that cannot be read to their end, and remembered clean results.

A page of a mapped file that could not be read (a stick pulled out, a bad place on the disk) ended the whole engine. And a
clean result was reused although Microsoft Defender was never asked, had failed, or had answered days ago."""
import contextlib
import hashlib
import io
import os
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

from tests import _env
import ellis_scan
import engine as E
import yararules

SETTINGS = {'defender': True, 'online': False}
HELLO = b'@echo off\r\necho hello\r\n'


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)
    return path


def reasons(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


class BadDisk(io.FileIO):
    """A file whose content cannot be read from a certain place on."""
    good = 0

    def readinto(self, b):
        if self.tell() + len(b) > self.good:
            raise OSError(5, 'data error')
        return super().readinto(b)

    def readall(self):
        raise OSError(5, 'data error')

    def read(self, n=-1):
        if n < 0 or self.tell() + n > self.good:
            raise OSError(5, 'data error')
        return super().read(n)


# Analyses a file whose map has a page that cannot be read. Runs in a process of its own: it used to end there.
CHILD = r'''
import ctypes, mmap, os, sys
sys.path.insert(0, sys.argv[1])
from tests import _env
import engine as E
k = ctypes.WinDLL('kernel32')
k.SetErrorMode(0x8007)
k.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_void_p]
real = mmap.mmap


def damaged(fd, n, access=None):
    m = real(fd, n, access=mmap.ACCESS_COPY)
    c = (ctypes.c_char * len(m)).from_buffer(m)
    ok = k.VirtualProtect(ctypes.addressof(c) + 40 * 4096, 4096, 1, ctypes.byref(ctypes.c_ulong()))
    del c
    assert ok
    return m


E.mmap = type('mmap', (), {'mmap': staticmethod(damaged), 'ACCESS_READ': mmap.ACCESS_READ})
if sys.argv[3] == 'map':
    E.READ_WHOLE = 0
r = E.analyze_file(sys.argv[2])
print('sha', r['sha256'])
'''


class Unreadable(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('unreadable')

    @unittest.skipUnless(E.IS_WINDOWS, 'takes the page away with a Windows call')
    def test_a_page_that_cannot_be_read_does_not_end_the_engine(self):
        data = b'quarterly numbers ' * 60000
        for size, how in ((1, 'whole'), (1, 'map'), (17, 'map')):
            p = write(os.path.join(self.d, f'{how}{size}.bin'), data * size)
            done = subprocess.run([sys.executable, '-', _env.ROOT, p, how], input=CHILD, capture_output=True, text=True,
                                  timeout=60, cwd=self.d)
            self.assertEqual(done.returncode, 0, (size, how, done.stderr[-500:]))
            self.assertIn(hashlib.sha256(data * size).hexdigest(), done.stdout)

    def test_a_bad_place_on_the_disk_is_said_and_leaves_no_fingerprint(self):
        for whole, size in ((64 * E.MB, 300000), (0, 300000), (0, 18 * E.MB)):
            p = write(os.path.join(self.d, f'{whole}-{size}.bat'), b'rem x\r\n' * (size // 7))

            def bad(path):
                raw = BadDisk(path)
                raw.good = size // 2
                return io.BufferedReader(raw)
            with mock.patch.object(E, 'open_shared', bad), mock.patch.object(E, 'READ_WHOLE', whole, create=True):
                r = list(E.scan_files([p], {'defender': False}))[0]
            self.assertIn('data error', r['error'])
            self.assertEqual(r['verdict'], 'Could not fully scan')
            self.assertEqual((r['sha256'], r['sha1'], r['md5']), ('', '', ''))
            self.assertIsNone(E.cache_get(p, os.stat(p), 'h'))
            self.assertIsNone(E.cache_get(p, os.stat(p), 'v'))

    def test_a_file_cut_short_during_the_check(self):
        """On Linux this ended the process (SIGBUS)."""
        p = write(os.path.join(self.d, 'cut.bat'), HELLO + b'rem x\r\n' * 40000)
        sha, sniff = hashlib.sha256(HELLO + b'rem x\r\n' * 40000).hexdigest(), E.sniff

        def cut(data, name=''):
            os.truncate(p, 10)
            return sniff(data, name)
        with mock.patch.object(E, 'sniff', cut):
            r = list(E.scan_files([p], {'defender': False}))[0]
        self.assertEqual(r['sha256'], sha)
        self.assertIn('changed while it was being checked', reasons(r))
        self.assertEqual(r['verdict'], 'Could not fully scan')

    def test_a_large_file_that_gets_shorter_while_it_is_read(self):
        p = write(os.path.join(self.d, 'a.bin'), b'x' * 100000)
        r = E.new_result(p)
        with open(p, 'rb') as f, self.assertRaises(OSError):
            E.hash_all(r, bytearray(200000), f)
        self.assertEqual(r['sha256'], '')

    def test_the_list_of_a_mapped_app_archive_is_read_through_slices(self):
        """Only mmap's own methods turn an unreadable page into an error; struct reading the map ended the process."""
        class Map:
            def __len__(self):
                return 100 * E.MB

            def __getitem__(self, at):
                raise OSError(5, 'data error')
        with self.assertRaises(OSError):
            E.asar_files(Map())

    def test_fingerprints_are_right_however_the_file_is_read(self):
        for size in (1, 4 * E.MB, 4 * E.MB + 1, 17 * E.MB + 5):
            data = (b'0123456789abcdef' * (size // 16 + 1))[:size]
            p = write(os.path.join(self.d, 'x.bin'), data)
            for whole in (64 * E.MB, 0):
                with mock.patch.object(E, 'READ_WHOLE', whole, create=True), E.open_shared(p) as f:
                    m = E.file_content(f)
                    self.assertEqual(isinstance(m, bytes), bool(whole))
                    r = E.new_result(p)
                    E.hash_all(r, m, f)
                    if not whole:
                        m.close()
                self.assertEqual((r['sha256'], r['sha1'], r['md5']), tuple(
                    hashlib.new(n, data).hexdigest() for n in ('sha256', 'sha1', 'md5')), (size, whole))

    @unittest.skipUnless(E.IS_WINDOWS, 'locks on a part of a file bind every program on Windows only')
    def test_a_file_with_a_locked_part_is_still_checked(self):
        import msvcrt
        data = HELLO + b'rem x\r\n' * 40000
        for whole in (64 * E.MB, 0):
            p = write(os.path.join(self.d, f'locked{whole}.bat'), data)
            with open(p, 'r+b') as f, mock.patch.object(E, 'READ_WHOLE', whole, create=True):
                f.seek(1000)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 100)
                try:
                    r = E.analyze_file(p)
                finally:
                    f.seek(1000)
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 100)
            self.assertEqual((r['error'], r['sha256']), ('', hashlib.sha256(data).hexdigest()))

    def test_the_command_shows_each_result_before_it_reads_the_next_file(self):
        a, b = (write(os.path.join(self.d, n), HELLO) for n in ('a.bat', 'b.bat'))
        out, before = io.StringIO(), []

        def files(*args, **kw):
            yield a
            before.append(out.getvalue())
            yield b
        with mock.patch.object(E, 'iter_files', files), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            ellis_scan._main(['--json', '--accept-terms', self.d])
        self.assertIn('a.bat', before[0])
        self.assertIn('b.bat', out.getvalue())


class Crashed(unittest.TestCase):
    """The scanner stumbles over a file that is on a malware list."""

    def scan(self, error, change_number=None):
        p = write(os.path.join(_env.work_dir('crash'), 'job.bat'), HELLO)
        sha = hashlib.sha256(HELLO).hexdigest()
        with mock.patch.object(E, 'analyze_blob', side_effect=error), mock.patch.object(E, 'INTEL_HASHES', {sha}), \
                (mock.patch.object(E, 'file_usn', lambda path: change_number) if change_number is not None
                 else contextlib.nullcontext()):
            r = list(E.scan_files([p], {'defender': False}))[0]
        self.assertEqual(r['sha256'], sha)
        return r

    def test_a_listed_file_is_still_reported(self):
        for error in (KeyError('x'), MemoryError(), RecursionError()):
            r = self.scan(error)
            self.assertTrue(r['known_malware'], error)
            self.assertEqual((r['level'], r['verdict']), ('critical', 'Reported as malware'))
            self.assertTrue(r['error'] and r['crashed'])

    def test_also_on_a_drive_without_change_numbers(self):
        self.assertTrue(self.scan(KeyError('x'), 0)['known_malware'])

    def test_a_failure_of_the_lists_themselves_does_not_end_the_scan(self):
        d = _env.work_dir('crash3')
        files = [write(os.path.join(d, n), HELLO) for n in ('a.bat', 'b.bat')]
        with mock.patch.object(E, 'ioc_checks', side_effect=KeyError('x')):
            rs = list(E.scan_files(files, {'defender': False}))
        self.assertEqual([r['verdict'] for r in rs], ['Could not fully scan'] * 2)

    def test_a_file_on_no_list_is_not_called_malware(self):
        p = write(os.path.join(_env.work_dir('crash2'), 'job.bat'), HELLO)
        with mock.patch.object(E, 'analyze_blob', side_effect=KeyError('x')):
            r = list(E.scan_files([p], {'defender': False}))[0]
        self.assertFalse(r['known_malware'])
        self.assertEqual(r['verdict'], 'Could not fully scan')


class Remembered(unittest.TestCase):
    """Remembered clean results and Microsoft Defender's answers."""

    def setUp(self):
        self.d = _env.work_dir('remember')
        self.p = write(os.path.join(self.d, 'job.bat'), HELLO)
        self.answer, self.asked, self.tool = ('clean', []), [], 'MpCmdRun.exe'
        for name, new in (('defender_scan', self.defender), ('find_mpcmdrun', lambda: self.tool)):
            m = mock.patch.object(E, name, new)
            m.start()
            self.addCleanup(m.stop)
        if not E.file_usn(self.p):
            self.skipTest('this drive has no change numbers')

    def defender(self, path):
        self.asked.append(os.path.basename(path))
        return self.answer

    def scan(self, total=1, cancel=None, **settings):
        return list(E.scan_files([self.p], dict(SETTINGS, **settings), total=total, cancel=cancel))[0]

    def later(self, hours):
        now = time.time() + hours * 3600
        return mock.patch.object(E.time, 'time', lambda: now)

    def on(self, day, hour):
        """That day of this week (1 is Monday), whatever day it is today: a new week starts the weekly full check."""
        now = time.localtime()
        at = time.mktime((now.tm_year, now.tm_mon, now.tm_mday - now.tm_wday + day - 1, hour, 0, 0, 0, 0, -1))
        return mock.patch.object(E.time, 'time', lambda: at)

    def downloaded(self):
        return mock.patch.object(E, 'motw_checks', lambda r, path: r.update(downloaded=True))

    def assertThreat(self, r):
        self.assertEqual((r['level'], r['verdict']), ('critical', 'Reported as malware'))
        self.assertIn('Defender identifies it', reasons(r))

    def test_after_a_large_scan_a_single_file_is_still_asked_about(self):
        self.assertEqual(self.scan(5000)['level'], 'low')
        self.assertEqual(self.asked, [])
        self.answer = ('threat', ['Test'])
        with mock.patch.object(E, 'analyze_file', side_effect=AssertionError('read again')):
            self.assertThreat(self.scan(1))
        self.assertEqual(self.asked, ['job.bat'])

    def test_a_clean_answer_counts_for_a_day_in_a_small_scan(self):
        self.scan()
        again = self.scan()
        self.assertEqual(self.asked, ['job.bat'])
        self.assertIn('Last full check', again['details'])
        self.assertEqual(again['verdict'], 'No threats found')
        self.answer = ('threat', ['Test'])
        with self.later(25):
            self.assertThreat(self.scan())

    def test_a_failed_check_is_asked_again(self):
        self.answer = ('error', ['timed out'])
        for total in (1, 5000):
            with self.downloaded():
                self.assertIn('could not run', self.scan(total)['details']['Microsoft Defender'])
        self.assertEqual(len(self.asked), 2)
        self.answer = ('threat', ['Test'])
        with self.downloaded():
            self.assertThreat(self.scan(5000))

    def test_a_large_scan_does_not_ask_every_day_about_every_downloaded_file(self):
        with self.downloaded():
            for day, hour, asked in ((3, 9, 1), (4, 15, 1), (7, 23, 1), (8, 1, 2)):         # (the last is Monday of the next week)
                with self.subTest(day=day), self.on(day, hour):
                    self.scan(5000)
                    self.assertEqual(len(self.asked), asked)

    def test_a_defender_that_is_switched_off_is_not_asked_about_every_file(self):
        """With another antivirus Defender's tool is there but fails every time."""
        self.answer = ('error', ['switched off'])
        names = [write(os.path.join(self.d, f'{i}.bat'), HELLO + b'rem %d\r\n' % i) for i in range(10)]
        with self.downloaded():
            list(E.scan_files(names, SETTINGS, total=10))
            self.assertEqual(len(self.asked), 10)
            rs = list(E.scan_files(names, SETTINGS, total=10))
            self.assertEqual(len(self.asked), 13)
            self.assertIn('not asked', rs[9]['details']['Microsoft Defender'])
            self.answer = ('clean', [])                                 # it works again: every file, at the next scan
            list(E.scan_files(names, SETTINGS, total=10))
        self.assertEqual(len(self.asked), 23)

    def test_without_defenders_tool_results_are_reused_as_before(self):
        self.answer, self.tool = ('error', ['Defender command-line tool not found']), None
        self.scan()
        again = self.scan()
        self.assertEqual(len(self.asked), 1)
        self.assertIn('Last full check', again['details'])

    def test_with_the_setting_off_defender_is_not_asked(self):
        self.scan(defender=False)
        self.scan(defender=False)
        self.assertEqual(self.asked, [])

    def test_a_new_key_means_checking_again(self):
        a, b, c = (E.verdict_gen(dict(SETTINGS, online=True, **k)) for k in ({}, {'vt_key': 'abc'}, {'mb_key': 'abc'}))
        self.assertEqual(len({a, b, c}), 3)
        self.assertEqual(b, E.verdict_gen(dict(SETTINGS, online=True, vt_key='another')))       # which key does not matter
        self.assertEqual(a, E.verdict_gen(dict(SETTINGS, online=True, vt_key=' ', mb_key=None)))

    def test_after_stop_no_defender_scan_is_started(self):
        stop, looked = threading.Event(), []
        names = [write(os.path.join(self.d, f'{i}.bat'), HELLO + b'rem %d\r\n' % i) for i in range(6)]

        def progress(done, total, path):
            if done == 5:
                stop.set()
        with self.downloaded(), mock.patch.object(E, 'online_checks', lambda r, s: looked.append(r['path'])):
            rs = list(E.scan_files(names, dict(SETTINGS, online=True), progress=progress, cancel=stop, total=6))
        self.assertEqual((self.asked, looked, len(rs)), ([], [], 5))
        for r in rs:
            self.assertEqual(r['verdict'], 'Could not fully scan')
            self.assertEqual(r['level'], 'low')
            self.assertLess(r['score'], 20)                             # Stop does not make a file look worse
            self.assertIn('scan stopped', r['details'])
            self.assertIsNone(E.cache_get(r['path'], os.stat(r['path']), 'v'))

    def test_after_stop_a_remembered_result_does_not_read_as_checked(self):
        self.scan(5000)
        stop = threading.Event()
        rs = list(E.scan_files([self.p], SETTINGS, progress=lambda *a: stop.set(), cancel=stop, total=1))
        self.assertEqual(self.asked, [])
        self.assertEqual(rs[0]['verdict'], 'Could not fully scan')

    def test_after_stop_an_answer_from_today_still_counts(self):
        self.scan()
        stop = threading.Event()
        r = list(E.scan_files([self.p], SETTINGS, progress=lambda *a: stop.set(), cancel=stop, total=1))[0]
        self.assertEqual((r['verdict'], len(self.asked)), ('No threats found', 1))


class ChangeTime(unittest.TestCase):
    """Linux and macOS have no NTFS change number; the time of the last change does the same there."""

    def test_the_change_time_is_used_off_windows(self):
        p = write(os.path.join(_env.work_dir('ctime'), 'a.bin'), b'A' * 100)
        st = os.stat(p)
        first = types.SimpleNamespace(st_size=100, st_ino=1, st_mtime_ns=1111111111, st_ctime_ns=1111111111)
        after = types.SimpleNamespace(st_size=100, st_ino=1, st_mtime_ns=1111111111, st_ctime_ns=2222222222)
        real = os.stat
        with mock.patch.object(E, 'IS_WINDOWS', False):
            with mock.patch.object(E.os, 'stat', lambda x, **k: first if x == p else real(x, **k)):
                E.cache_put(p, first, 'test', 'clean')
                self.assertEqual(E.cache_get(p, first, 'test'), 'clean')
            with mock.patch.object(E.os, 'stat', lambda x, **k: after if x == p else real(x, **k)):
                self.assertIsNone(E.cache_get(p, after, 'test'))
        self.assertEqual(st.st_size, 100)

    def test_a_drive_without_a_change_time_reuses_nothing(self):
        fat = types.SimpleNamespace(st_size=1, st_ino=1, st_mtime_ns=1700000000_120000000, st_ctime_ns=1700000000_120000000)
        made = types.SimpleNamespace(st_size=1, st_ino=1, st_mtime_ns=1700000000_000000000, st_ctime_ns=1690000000_370000000)
        for st in (fat, made):                  # older systems show the time the file was made
            with mock.patch.object(E, 'IS_WINDOWS', False), mock.patch.object(E.os, 'stat', lambda x, **k: st):
                self.assertEqual(E.file_usn('/media/stick/a.bin'), 0)
        with mock.patch.object(E, 'IS_WINDOWS', False):
            self.assertEqual(E.file_usn(os.path.join(_env.work_dir('none'), 'nope')), 0)

    def test_a_file_rewritten_with_its_time_put_back_is_read_again(self):
        p = write(os.path.join(_env.work_dir('back'), 'a.bat'), b'rem A\r\n' * 20)
        old = time.time_ns() - 10**10 + 12345
        os.utime(p, ns=(old, old))
        if not E.file_usn(p):
            self.skipTest('this drive has no change numbers')
        list(E.scan_files([p], {'defender': False}))
        write(p, b'rem B\r\n' * 20)
        os.utime(p, ns=(old, old))
        r = list(E.scan_files([p], {'defender': False}))[0]
        self.assertEqual(r['sha256'], hashlib.sha256(b'rem B\r\n' * 20).hexdigest())


@unittest.skipUnless(yararules.available(), 'yara-python is not installed')
class OwnRules(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('ownrules')
        self.rules = os.path.join(self.d, 'yara')
        os.makedirs(self.rules)
        for m in (mock.patch.object(yararules, '_user_rules_dir', return_value=self.rules),
                  mock.patch.object(yararules, '_loaded', False), mock.patch.object(yararules, '_rules', None)):
            m.start()
            self.addCleanup(m.stop)
        self.p = write(os.path.join(self.d, 'note.ps1'), b'# zebra crossing\r\n')

    def scan(self):
        return list(E.scan_files([self.p], {'defender': False}))[0]

    def rule(self, word, name='mine.yar'):
        write(os.path.join(self.rules, name), f'rule mine {{ strings: $a = "{word}" condition: $a }}'.encode())

    def test_a_rule_added_while_ellis_runs_is_used_by_the_next_scan(self):
        self.assertNotIn('matches rule', reasons(self.scan()))
        self.rule('zebra')
        self.assertIn('matches rule mine', reasons(self.scan()))

    def test_a_rule_taken_away_is_gone_and_a_broken_one_is_not_tried_for_every_scan(self):
        self.rule('zebra')
        self.assertIn('matches rule mine', reasons(self.scan()))
        os.remove(os.path.join(self.rules, 'mine.yar'))
        self.assertNotIn('matches rule', reasons(self.scan()))
        write(os.path.join(self.rules, 'broken.yar'), b'rule {')
        with mock.patch.object(yararules, '_compile', wraps=yararules._compile) as c:
            self.scan()
            self.scan()
        self.assertEqual(c.call_count, 1)
        self.assertIsNotNone(yararules._load())


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Ellis does not get in a program's way while it reads a file. Python's open() on Windows lets other programs read
and write the file but not rename, move or delete it, so a browser finishing a download or an installer replacing a
file could fail with "file in use" during a scan. The engine now opens files with delete sharing as well."""
import hashlib
import mmap
import os
import re
import threading
import unittest
from unittest import mock

from tests import _env
import engine as E
import ransom
import rewind

WINDOWS = os.name == 'nt'


class SharedRead(unittest.TestCase):
    def setUp(self):
        self.dir = _env.work_dir('shared')
        self.path = os.path.join(self.dir, 'report.txt')
        self.moved = os.path.join(self.dir, 'report-moved.txt')
        self.data = b'Quarterly report. ' * 500
        with open(self.path, 'wb') as f:
            f.write(self.data)

    @unittest.skipUnless(WINDOWS, 'the sharing rules are a Windows matter')
    def test_plain_open_is_what_blocked_a_rename(self):
        with open(self.path, 'rb'):
            with self.assertRaises(PermissionError):
                os.rename(self.path, self.moved)

    def test_file_can_be_renamed_while_ellis_reads_it(self):
        with E.open_shared(self.path) as f:
            self.assertEqual(f.read(10), self.data[:10])
            os.rename(self.path, self.moved)
            self.assertEqual(f.read(), self.data[10:])           # and Ellis still reads the same file to the end
        self.assertTrue(os.path.exists(self.moved))

    def test_file_can_be_renamed_while_it_is_mapped(self):
        with E.open_shared(self.path) as f:
            m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                os.rename(self.path, self.moved)
                self.assertEqual(hashlib.sha256(m).hexdigest(), hashlib.sha256(self.data).hexdigest())
            finally:
                m.close()

    @unittest.skipUnless(WINDOWS, 'the sharing rules are a Windows matter')
    def test_file_can_be_deleted_while_ellis_reads_it(self):
        with E.open_shared(self.path) as f:
            os.remove(self.path)                                 # goes when Ellis closes it
            self.assertEqual(f.read(), self.data)
        self.assertFalse(os.path.exists(self.path))

    def hold(self, path):
        """Holds the file as a program can (a batch oplock): whoever opens it waits until the holder answers. Returns what lets go."""
        import ctypes
        from ctypes import wintypes as W

        class Overlapped(ctypes.Structure):
            _fields_ = [('a', ctypes.c_size_t), ('b', ctypes.c_size_t), ('c', W.DWORD), ('d', W.DWORD), ('event', W.HANDLE)]
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype, k.CreateEventW.restype = W.HANDLE, W.HANDLE
        k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        k.DeviceIoControl.argtypes = [W.HANDLE, W.DWORD, ctypes.c_void_p, W.DWORD, ctypes.c_void_p, W.DWORD, ctypes.c_void_p, ctypes.c_void_p]
        k.CloseHandle.argtypes = [W.HANDLE]
        h, o = k.CreateFileW(path, 0x80000000, 7, None, 3, 0x40000000, None), Overlapped(event=k.CreateEventW(None, True, False, None))
        k.DeviceIoControl(h, 0x90008, None, 0, None, 0, None, ctypes.byref(o))          # FSCTL_REQUEST_BATCH_OPLOCK
        if ctypes.get_last_error() != 997:                                              # granted, and waiting
            self.skipTest('this drive has no such locks')
        self.kept = o
        done = []
        free = lambda: done or (done.append(1), k.CloseHandle(h))
        self.addCleanup(free)
        return free

    def quickly(self, what, seconds=5):
        out = []

        def run():
            try:
                out.append(what())
            except Exception as e:
                out.append(e)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(seconds)
        self.assertTrue(out, 'still waiting for the program that holds the file')
        return out[0]

    @unittest.skipUnless(WINDOWS, 'the locks are a Windows matter')
    def test_a_program_that_holds_a_file_does_not_hold_ellis_up(self):
        free = self.hold(self.path)
        self.assertIsInstance(self.quickly(lambda: E.open_shared(self.path)), PermissionError)
        self.assertEqual(self.quickly(lambda: ransom.read_head(self.path)), b'')
        self.assertIn('in use', self.quickly(lambda: E.analyze_file(self.path))['error'])
        free()
        with self.quickly(lambda: E.open_shared(self.path)) as f:
            self.assertEqual(f.read(), self.data)
        self.assertEqual(self.quickly(lambda: ransom.read_head(self.path, 9000)), self.data)

    @unittest.skipUnless(WINDOWS, 'the locks are a Windows matter')
    def test_nor_does_it_hold_up_a_whole_scan(self):
        for name in ('held.ps1', 'held.exe', 'held.msi'):
            p = os.path.join(self.dir, name)
            with open(p, 'wb') as f:
                f.write(b'MZ' + self.data)
            self.hold(p)
            r, = self.quickly(lambda: list(E.scan_files([p], {'defender': False}, total=1)), 8)
            self.assertTrue(r['error'], name)

    @unittest.skipUnless(WINDOWS, 'the locks are a Windows matter')
    def test_a_holder_that_lets_go_is_waited_for(self):
        free = self.hold(self.path)
        threading.Timer(0.2, free).start()
        with self.quickly(lambda: E.open_shared(self.path)) as f:
            self.assertEqual(f.read(3), self.data[:3])

    def test_errors_are_the_ones_the_scan_expects(self):
        with self.assertRaises(FileNotFoundError):
            E.open_shared(os.path.join(self.dir, 'gone.txt'))
        with self.assertRaises(OSError):
            E.open_shared(self.dir)                              # a folder

    def test_scan_reads_the_same_bytes_as_before(self):
        r = E.analyze_file(self.path)
        self.assertEqual(r['sha256'], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(r['size'], len(self.data))
        self.assertFalse(r['error'])

    def test_engine_opens_scanned_files_only_this_way(self):
        with open(os.path.join(_env.ROOT, 'engine.py'), encoding='utf-8') as f:
            src = f.read()
        body = src[:src.index('def open_shared(path):')] + src[src.index('_usn_api = []'):]
        self.assertEqual(re.findall(r"(?<![\w.])open\(path, 'rb'\)", body), [])     # only open_shared itself may
        self.assertGreaterEqual(body.count('open_shared(path)'), 5)

    def test_the_streams_of_a_file_and_the_other_parts_too(self):
        """A program can hold one stream of its file (the "downloaded from" mark, say), and whoever opens that one waits."""
        for name, places in (('engine.py', ('def zone_info(', 'def stream_checks(', 'def starts_like_program(')), ('gatekeeper.py', ('def is_program(',)),
                             ('rewind.py', ('def _zone(',)), ('protect.py', ('def quarantine(path',))):
            with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
                src = f.read()
            for place in places:
                body = src[src.index(place):]
                body = body[:body.index('\n\n\n')]
                self.assertIn('open_shared(', body, place)
                self.assertEqual(re.findall(r"(?<![\w.])open\((?:path|f['\"])[^\n]*", body), [], place)

    @unittest.skipUnless(WINDOWS, 'streams are a Windows matter')
    def test_the_mark_of_a_download_is_read_as_before(self):
        with open(self.path + ':Zone.Identifier', 'wb') as f:
            f.write('[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/\u00e9\r\n'.encode())
        self.assertEqual(E.zone_info(self.path), {'ZoneId': '3', 'HostUrl': 'https://example.com/\u00e9'})
        self.assertIsNone(E.zone_info(self.path + '.gone'))
        self.assertTrue(rewind._zone(self.path).startswith(b'[ZoneTransfer]'))
        self.assertIsNone(rewind._zone(self.path + '.gone'))

    @unittest.skipUnless(WINDOWS, 'the sharing rules are a Windows matter')
    def test_a_signed_program_that_is_still_being_written(self):
        """Half of a download does not match its signature. That is no sign that somebody changed it."""
        import wintrust
        with mock.patch.object(wintrust, '_trust', return_value=(0, 'Maker', '')), mock.patch.object(wintrust, '_status', return_value='HashMismatch'):
            with open(self.path, 'r+b'):
                self.assertEqual(wintrust.verify(self.path)[0], 'UnknownError')
            self.assertEqual(wintrust.verify(self.path)[0], 'HashMismatch')
            with open(self.path, 'rb'):                         # (one that only reads it changes nothing)
                self.assertEqual(wintrust.verify(self.path)[0], 'HashMismatch')


if __name__ == '__main__':
    unittest.main()

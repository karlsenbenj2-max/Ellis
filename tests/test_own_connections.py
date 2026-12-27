# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The network watch reported Ellis itself ("unsigned program from a user folder went online: Ellis.exe") when Ellis
fetched its threat lists or checked for an update: Ellis is unsigned and installed in a user folder. Ellis's own
running program is no longer reported for merely going online. A listed malware server or a bad port is still
reported for it, and another program, even one called Ellis.exe, is reported as before."""
import os
import threading
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import protect as P

EXE = r'C:\Users\example\AppData\Local\Programs\Ellis\Ellis.exe'
BIG = r'C:\Users\example\AppData\Local\Big\Big.exe'
UNSIGNED = {'signed_valid': False, 'level': 'low', 'score': 5, 'reasons': [], 'name': 'Big.exe'}


def run(pid, family=None, port=443):
    mon = P.Monitor.__new__(P.Monitor)
    mon.net_seen, mon.checked_exes, mon.settings, mon.online, mon.retries = set(), {}, {}, {}, {}
    mon.chains, queued = mock.Mock(), []
    mon.queue_scan = lambda path, why, urgent=False: queued.append((path, why))
    said = []
    mon.say = lambda lvl, title, *a, **k: said.append((lvl, title))
    conn = {'pid': pid, 'remote': '203.0.113.9', 'rport': port, 'state': 'ESTABLISHED'}
    unsigned = {'signed_valid': False, 'level': 'low', 'score': 5, 'reasons': [], 'name': 'Ellis.exe', 'path': EXE}
    with mock.patch.object(P.S, 'tcp_table', return_value=[conn]), \
            mock.patch.object(P.S, 'is_private', return_value=False), \
            mock.patch.object(P.S, 'list_processes', return_value={pid: {'name': 'Ellis.exe', 'path': EXE}}), \
            mock.patch.object(E, 'c2_family', return_value=family), \
            mock.patch.object(E, 'user_writable', return_value=True), \
            mock.patch.object(E, 'scan_files', return_value=iter([unsigned])) as scan, \
            mock.patch.object(E, 'report', return_value=''):
        mon.poll_network()
        scan.assert_not_called()                                # the monitor's loop does not wait for a scan
        for path, why in queued:                                # (the scan thread's part)
            assert why == mon.ONLINE
            mon.scan_online(path)
    return said, mon


class OwnConnections(unittest.TestCase):
    def test_ellis_going_online_itself_is_not_reported(self):
        said, mon = run(os.getpid())
        self.assertEqual(said, [])
        mon.chains.connected.assert_not_called()

    def test_a_second_process_of_the_same_installed_ellis_is_not_reported(self):
        # 5 Dec 2026 on the owner's PC: "went online: Ellis.exe -> 185.194.93.128:443". The address is
        # hashlookup.circl.lu (Ellis's own known-file lookup), made by another process of the same Ellis.exe.
        with mock.patch.object(P.sys, 'frozen', True, create=True), mock.patch.object(P.sys, 'executable', EXE):
            said, mon = run(os.getpid() + 1)
        self.assertEqual(said, [])
        mon.chains.connected.assert_not_called()

    def test_a_copy_of_ellis_somewhere_else_is_still_reported(self):
        with mock.patch.object(P.sys, 'frozen', True, create=True), \
                mock.patch.object(P.sys, 'executable', r'C:\Users\example\Downloads\Ellis.exe'):
            said, _ = run(os.getpid() + 1)
        self.assertEqual([l for l, t in said], ['medium'])

    def test_another_program_is_still_reported_even_with_the_same_name(self):
        said, mon = run(os.getpid() + 1)
        self.assertEqual([l for l, t in said], ['medium'])
        self.assertIn('went online: Ellis.exe', said[0][1])

    def test_a_listed_server_or_bad_port_is_still_reported_for_ellis_itself(self):
        said, _ = run(os.getpid(), family='AsyncRAT')
        self.assertTrue(any(l == 'high' and 'AsyncRAT' in t for l, t in said), said)
        said, _ = run(os.getpid(), port=sorted(P.S.BAD_PORTS)[0])
        self.assertTrue(any(l == 'high' for l, t in said), said)


class ScannedOnTheScanThread(unittest.TestCase):
    """Until 1.8.5 the first connection of each program was scanned by the monitor's own loop. After signing in many programs go
    online at once, and for all those seconds no new program, file or ransomware was noticed."""

    def monitor(self, scan):
        mon = P.Monitor(dict(P.DEFAULTS, notify=False), lambda e: None)
        said = []
        mon.say = lambda lvl, title, *a, **k: said.append((lvl, title))
        for x in (mock.patch.object(E, 'scan_files', scan), mock.patch.object(E, 'report', return_value=''),
                  mock.patch.object(P, 'log_event'), mock.patch.object(E, 'user_writable', return_value=True),
                  mock.patch.object(E, 'c2_family', return_value=None)):
            x.start()
            self.addCleanup(x.stop)
        self.addCleanup(mon.stop)
        return mon, said

    def go_online(self, mon):
        mon.judge_connection({'pid': 4242, 'remote': '203.0.113.9', 'rport': 443}, {'pid': 4242, 'name': 'Big.exe', 'path': BIG})

    def wait(self, that):
        end = time.monotonic() + 10
        while not that() and time.monotonic() < end:
            time.sleep(0.01)
        return that()

    def test_the_loop_goes_on_while_a_large_program_is_scanned(self):
        go = threading.Event()

        def slow(files, *a, **k):
            go.wait(10)
            return [dict(UNSIGNED, path=files[0])]
        mon, said = self.monitor(slow)
        mon.keep_scanning()
        self.go_online(mon)                                     # comes back although the scan is not done
        self.assertEqual(said, [])
        go.set()
        self.assertTrue(self.wait(lambda: said))
        self.assertEqual(said, [('medium', 'unsigned program from a user folder went online: Big.exe -> 203.0.113.9:443')])

    def test_a_scan_that_fails_is_tried_again(self):
        tries = []

        def odd(files, *a, **k):
            tries.append(files[0])
            if len(tries) == 1:
                raise OSError('locked')
            return [dict(UNSIGNED, path=files[0])]
        mon, said = self.monitor(odd)
        mon.keep_scanning()
        self.go_online(mon)
        self.assertTrue(self.wait(lambda: mon.retry_due))
        mon.retry_due = {k: (0, path, why) for k, (_, path, why) in mon.retry_due.items()}
        with mock.patch.object(P.os.path, 'exists', return_value=True):
            mon.poll_retries()
        self.assertTrue(self.wait(lambda: said))
        self.assertEqual((len(tries), mon.online, mon.retries), (2, {}, {}))

    def test_a_file_that_waits_as_new_does_not_hide_it(self):
        mon, said = self.monitor(lambda files, *a, **k: [dict(UNSIGNED, path=files[0])])
        mon.queue_scan(BIG, 'New file')
        self.go_online(mon)
        self.assertEqual(sorted(w for _, w in mon.scan_q), ['New file', mon.ONLINE])


if __name__ == '__main__':
    unittest.main()

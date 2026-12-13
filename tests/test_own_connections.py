# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The network watch reported Ellis itself ("unsigned program from a user folder went online: Ellis.exe") when Ellis
fetched its threat lists or checked for an update: Ellis is unsigned and installed in a user folder. Ellis's own
running program is no longer reported for merely going online. A listed malware server or a bad port is still
reported for it, and another program, even one called Ellis.exe, is reported as before."""
import os
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import protect as P

EXE = r'C:\Users\example\AppData\Local\Programs\Ellis\Ellis.exe'


def run(pid, family=None, port=443):
    mon = P.Monitor.__new__(P.Monitor)
    mon.net_seen, mon.checked_exes, mon.settings = set(), {}, {}
    mon.chains = mock.Mock()
    said = []
    mon.say = lambda lvl, title, *a, **k: said.append((lvl, title))
    conn = {'pid': pid, 'remote': '203.0.113.9', 'rport': port, 'state': 'ESTABLISHED'}
    unsigned = {'signed_valid': False, 'level': 'low', 'score': 5, 'reasons': [], 'name': 'Ellis.exe', 'path': EXE}
    with mock.patch.object(P.S, 'tcp_table', return_value=[conn]), \
            mock.patch.object(P.S, 'is_private', return_value=False), \
            mock.patch.object(P.S, 'list_processes', return_value={pid: {'name': 'Ellis.exe', 'path': EXE}}), \
            mock.patch.object(E, 'c2_family', return_value=family), \
            mock.patch.object(E, 'user_writable', return_value=True), \
            mock.patch.object(E, 'scan_files', return_value=iter([unsigned])), \
            mock.patch.object(E, 'report', return_value=''):
        mon.poll_network()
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


if __name__ == '__main__':
    unittest.main()

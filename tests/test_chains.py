# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Behaviour chains. The "dropper" is simulated: the process list, start-up entries and connections the monitor reads
are replaced with fixed test data, so nothing is installed, started or connected. Addresses are reserved examples."""
import os
import unittest
from unittest import mock

from tests import _env
import chains as CH


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TrackerTest(unittest.TestCase):
    def setUp(self):
        self.alarms, self.clock = [], Clock()
        self.tr = CH.Tracker(lambda *a: self.alarms.append(a), clock=self.clock)
        self.prog = os.path.join(_env.work_dir('chain'), 'setup_free.exe')

    def test_download_run_persist_online_is_one_alarm(self):
        self.tr.downloaded(self.prog)
        self.clock.t += 30
        self.tr.ran(500, 4, self.prog)
        self.clock.t += 5
        self.tr.persisted(self.prog, 'Run key (you)')
        self.tr.connected(500, self.prog, '192.0.2.7:443')
        self.assertEqual(len(self.alarms), 1)
        title, detail, path = self.alarms[0]
        self.assertIn('was downloaded, then ran, then set itself to start automatically', title)
        self.assertIn('Run key (you)', detail)

    def test_child_process_counts_for_its_parent(self):
        payload = os.path.join(os.path.dirname(self.prog), 'helper.exe')
        self.tr.downloaded(self.prog)
        self.tr.ran(500, 4, self.prog)
        self.tr.ran(501, 500, payload)                    # the dropper starts its payload
        self.tr.connected(501, payload, '192.0.2.7:443')
        self.assertEqual(len(self.alarms), 1)
        self.assertEqual(os.path.basename(self.alarms[0][2]), 'setup_free.exe')

    def test_two_steps_are_ordinary(self):
        self.tr.downloaded(self.prog)
        self.tr.ran(500, 4, self.prog)                     # you downloaded a program and ran it
        self.assertEqual(self.alarms, [])

    def test_steps_far_apart_are_not_a_chain(self):
        self.tr.downloaded(self.prog)
        self.clock.t += CH.CHAIN_WINDOW + 1
        self.tr.ran(500, 4, self.prog)
        self.clock.t += CH.CHAIN_WINDOW + 1
        self.tr.persisted(self.prog, 'Run key (you)')
        self.assertEqual(self.alarms, [])


class ThroughTheMonitor(unittest.TestCase):
    def test_simulated_install_chain(self):
        import protect as P
        prog = os.path.join(os.environ.get('LOCALAPPDATA', _env.work_dir('lad')), 'EllisChainTest', 'tool.exe')
        mon = P.Monitor.__new__(P.Monitor)
        mon.settings, mon.checked_exes, mon.net_seen, mon.auto = {}, {'net:' + prog.lower(): True, prog.lower(): True}, set(), {}
        mon.known_pids = {4}
        mon.chain_alarms = []
        mon.chains = CH.Tracker(lambda *a: mon.chain_alarms.append(a))
        mon.say = lambda *a, **k: None
        mon.queue_scan = lambda *a, **k: True
        mon.chains.downloaded(prog)                                    # (poll_files' part, fed directly)
        procs = {4: {'pid': 4, 'ppid': 0, 'name': 'explorer.exe', 'path': ''},
                 600: {'pid': 600, 'ppid': 4, 'name': 'tool.exe', 'path': prog}}
        with mock.patch.object(P.S, 'list_processes', return_value=procs), \
                mock.patch.object(P.S, 'proc_path_cmd', return_value=(prog, '')), \
                mock.patch.object(P.E, 'user_writable', side_effect=lambda p: 'EllisChainTest' in str(p)):
            mon.poll_processes()
            with mock.patch.object(P.S, 'autostart_entries',
                                   return_value={'run:x': ('Run key (you)', 'tool', f'"{prog}" --tray')}), \
                    mock.patch.object(P.S, 'target_of', return_value=prog), \
                    mock.patch.object(P.S, 'lolbin_cmd', return_value=False):
                mon.poll_persistence()
            conn = {'pid': 600, 'remote': '192.0.2.9', 'rport': 443, 'state': 'ESTABLISHED'}
            with mock.patch.object(P.S, 'tcp_table', return_value=[conn]), \
                    mock.patch.object(P.S, 'is_private', return_value=False), \
                    mock.patch.object(P.E, 'c2_family', return_value=None):
                mon.poll_network()
        self.assertEqual(len(mon.chain_alarms), 1, mon.chain_alarms)
        self.assertIn('tool.exe', mon.chain_alarms[0][0])


if __name__ == '__main__':
    unittest.main()

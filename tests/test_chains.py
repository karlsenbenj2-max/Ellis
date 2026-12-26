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


class HowLoudAChainIs(unittest.TestCase):
    """Well-known programs install themselves with the same steps. Signatures and ratings are made up here."""
    GOOD = ('Valid', 'Roblox Corporation', 'Authenticode', 'r')

    def setUp(self):
        import protect as P
        self.P, self.d = P, _env.work_dir('chain-level')
        self.prog, self.helper, self.lib = (os.path.normcase(os.path.join(self.d, x)) for x in ('game.exe', 'crash.exe', 'game.dll'))
        for f in (self.prog, self.helper, self.lib):
            with open(f, 'wb') as h:
                h.write(b'made up')
        self.mon = P.Monitor.__new__(P.Monitor)
        self.mon.settings = {}
        self.mon.chains = CH.Tracker(lambda *a: None)
        self.mon.chains.ran(600, 4, self.prog)
        self.mon.chains.ran(601, 600, self.helper)
        self.mon.chains.connected(601, self.helper, '192.0.2.9:443')
        self.signed = {f: self.GOOD for f in (self.prog, self.helper)}
        self.signed[self.lib] = ('Valid', 'Microsoft Corporation', 'Authenticode', 'rm')
        self.rated, self.code = {}, []

    def level(self):
        E = self.P.E
        with mock.patch.object(E, 'check_signatures', lambda ps: {p: v for p in ps if (v := self.signed.get(os.path.normcase(p)))}), \
                mock.patch.object(E, 'app_code_places', lambda f: self.code), \
                mock.patch.object(self.P.S, 'runtime_of', lambda f: self.runtime), \
                mock.patch.object(self.P.S, 'built_as', lambda f: self.built), \
                mock.patch.object(E, 'scan_files', lambda fs, *a, **k: [{'path': f, 'level': self.rated.get(f, 'low')} for f in fs]):
            return self.mon.chain_level(self.prog)[0]
    runtime = built = ''

    def test_a_well_known_signed_program_is_only_listed(self):
        self.assertEqual(self.mon.chains.files_of(self.prog), {self.prog, self.helper})
        self.assertEqual(self.level(), 'info')

    def test_everything_else_stays_an_alarm(self):
        other = ('Valid', 'Somebody Pty Ltd', 'Authenticode', 'r')
        for what, f, sig in (('an unsigned library beside it', self.lib, ('NotSigned', '', '', '')),
                             ("somebody else's library", self.lib, other), ('no answer about a library', self.lib, None),
                             ('an unknown publisher', self.prog, other), ('a helper of an unknown publisher', self.helper, other),
                             ('a changed file', self.prog, ('HashMismatch',) + self.GOOD[1:]),
                             ('withdrawal not looked up', self.prog, self.GOOD[:3] + ('',)),
                             ('not known how it was checked', self.prog, self.GOOD[:3] + (None,)),
                             ("Microsoft's name only", self.lib, ('Valid', 'Microsoft Corporation', 'Authenticode', 'r')),
                             ("a program of Microsoft's", self.prog, ('Valid', 'Microsoft Corporation', 'Authenticode', 'rm'))):
            with mock.patch.dict(self.signed, {f: sig}):
                self.assertEqual(self.level(), 'high', what)
        for f in (self.prog, self.helper):
            with mock.patch.dict(self.rated, {f: 'medium'}):
                self.assertEqual(self.level(), 'high', 'rated Suspicious')
        with mock.patch.object(self, 'code', ['resources']):
            self.assertEqual(self.level(), 'medium', 'its code lies beside it')
            with mock.patch.dict(self.signed, {self.lib: other}):
                self.assertEqual(self.level(), 'high')
        with mock.patch.object(self, 'runtime', 'python', create=True):
            self.assertEqual(self.level(), 'high', 'it runs what it is given')
        with mock.patch.object(self.mon, 'CHAIN_FILES', 2, create=True):
            self.assertEqual(self.level(), 'high', 'too much to look at')
        os.remove(self.helper)
        with mock.patch.dict(self.signed, {self.helper: None}):
            self.assertEqual(self.level(), 'high', 'a part of it is gone')

    MS = ('Valid', 'Microsoft Corporation', 'Authenticode', 'rm')

    def test_onedrive_installs_itself_like_this(self):
        folder = os.path.join(self.d, '26.218.1108.0006')
        os.mkdir(folder)
        inner = os.path.normcase(os.path.join(folder, 'sync.dll'))
        with open(inner, 'wb') as h:
            h.write(b'made up')
        self.signed.update({self.prog: self.MS, self.helper: self.MS, inner: self.MS})
        self.assertEqual(self.level(), 'high', "any other program of Microsoft's")
        with mock.patch.object(self, 'built', 'onedrive.exe'):
            self.assertEqual(self.level(), 'info')
            for what, f, sig in (('an unsigned library in the folder of its version', inner, ('NotSigned', '', '', '')),
                                 ('an unsigned library beside it', self.lib, ('NotSigned', '', '', '')),
                                 ("Microsoft's name only", self.prog, self.MS[:3] + ('r',)),
                                 ('the name of OneDrive in an unsigned program', self.prog, ('NotSigned', '', '', '')),
                                 ('a changed file', self.prog, ('HashMismatch',) + self.MS[1:])):
                with mock.patch.dict(self.signed, {f: sig}):
                    self.assertEqual(self.level(), 'high', what)
            with mock.patch.object(self.mon, 'ONEDRIVE_FILES', 3, create=True):
                self.assertEqual(self.level(), 'high', 'too much to look at')
            with mock.patch.object(self, 'runtime', 'powershell'):
                self.assertEqual(self.level(), 'high', 'it runs what it is given')
        with mock.patch.object(self, 'built', 'onedrivestandaloneupdater.exe'):
            self.assertEqual(self.level(), 'high', 'its updater can be told to fetch any file')

    def test_an_electron_app_that_kept_the_name_electron(self):
        with mock.patch.object(self, 'runtime', 'electron'):
            self.assertEqual(self.level(), 'high', 'no app of its own: it runs what it is given')
            with mock.patch.object(self, 'code', ['resources']):
                self.assertEqual(self.level(), 'medium')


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

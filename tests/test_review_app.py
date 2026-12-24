# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Faults found in the review of 1.7.7 in the app, Harden Windows, the tools and the updater: one test for each.
Nothing here changes Windows: the hardening lines run against stand-in functions that only write down the call."""
import hashlib
import json
import os
import re
import subprocess
import threading
import unittest
import urllib.parse
from unittest import mock

from tests import _env
from tests.test_native_confirm import QID, core
import app as A
import engine as E
import hardening as H
import protect as P
import tools as T
import updater as U


class ConfirmedInWindows(unittest.TestCase):
    """The engine writes its levels in small letters; the questions looked for "High" and never came."""

    def restore(self, level):
        c = core(False)
        c._qid_ok.return_value = True
        item = {'id': QID, 'name': 'x.exe', 'level': level, 'original_path': 'C:\\x\\x.exe'}
        with mock.patch.object(P, 'quarantine_list', return_value=[item]), mock.patch.object(P, 'quarantine_restore') as r:
            A.Core.quarantine_restore(c, QID)
        return c.confirm.called, r.called

    def test_restoring(self):
        for level in E.LEVELS + ['unknown', '?', '', None]:
            asks = level not in ('low', 'medium', 'clean')
            self.assertEqual(self.restore(level), (asks, not asks), level)

    def allow(self, r, data=None, kind='result'):
        c = core(False)
        p = os.path.join(_env.work_dir('allow'), 'a.bin')
        with open(p, 'wb') as f:
            f.write(b'x')
        c.get_item.return_value = {'kind': kind, 'data': data or r or {}}
        c._path_and_result.return_value = (p, r)
        with mock.patch.object(A.E, 'allow_add') as add, mock.patch.object(A.E, 'allow_items', return_value=[]):
            A.Core.allow_item(c, 'r1')
        return c.confirm.called, add.called

    def test_allowing(self):
        sha = 'a' * 64
        for level, asks in (('critical', True), ('high', True), ('medium', False), ('low', False)):
            self.assertEqual(self.allow({'level': level, 'sha256': sha}), (asks, not asks), level)
        self.assertEqual(self.allow({'level': 'low', 'sha256': sha, 'known_malware': True}), (True, False))
        self.assertEqual(self.allow(None, {'level': 'high'}, 'finding'), (True, False))      # no scan result: the finding's own level

    def test_more_protections_ask_before_they_go_off(self):
        for key in ('aegis', 'tripwire', 'prevalence'):
            self.assertIn(key, A.PROTECTIVE_SETTINGS)
        c = core(False, watch_folders='downloads,desktop', first_run=False)
        self.assertEqual(A.Core.set_setting(c, 'watch_folders', 'desktop')['error'], 'cancelled')
        self.assertEqual(c.settings['watch_folders'], 'downloads,desktop')
        c = core(False, watch_folders='downloads', first_run=False)
        A.Core.set_setting(c, 'watch_folders', 'downloads,desktop')
        c.confirm.assert_not_called()

    def test_choosing_folders_in_the_welcome_pages_asks_nothing(self):
        c = core(False, watch_folders='downloads,desktop', first_run=True)
        self.assertTrue(A.Core.set_setting(c, 'watch_folders', 'downloads')['ok'])
        c.confirm.assert_not_called()

    def test_first_set_up_works_once(self):
        c = core(False, first_run=False, realtime=True)
        self.assertFalse(A.Core.finish_onboarding(c, {'realtime': False})['ok'])
        self.assertTrue(c.settings['realtime'])
        c.stop_monitor.assert_not_called()

    def test_no_scan_before_the_rules_are_agreed(self):
        c = core(True)
        c.rules_agreed.return_value = False
        with mock.patch.object(A, 'take_scan_requests') as take:
            A.Core.take_requests(c, 0)
            take.assert_not_called()                                 # the request stays for afterwards
        c.scan_paths.assert_not_called()


class NothingPersonalLeaves(unittest.TestCase):
    def sent(self, *texts):
        url = A.Core.report_wrong_url('b' * 64, 'high', [[10, t] for t in texts])
        return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['reasons'][0]

    def test_names_are_left_out_of_the_report(self):
        r = {'reasons': [], 'details': {}, 'kind': 'pe', 'name': 'SecretName.pdf.exe', 'score': 0, 'bomb': False}
        names = ('double extension "SecretName.pdf.exe": looks like a document or picture but is a program',
                 'sits in a randomly named folder ("SecretName"), a common malware hiding place',
                 'has a file name that malware has also used (SecretName.exe)',
                 'contains "SecretName (1).exe" (high): double extension "SecretName.pdf.exe": looks like a document',
                 'contains 2 program/script file(s), e.g. SecretName letter.exe',
                 'disk image contains hidden files (SecretName, SecretName (2))',
                 'Java/Minecraft archive carries a Windows program/script (SecretName)',
                 'entry "../SecretName would be written outside', 'opens D:\\SecretName\\x', 'loads \\\\SecretName\\share',
                 'links to a file-sharing site (secretname.example)', 'was renamed (built as "SecretName.exe")')
        self.assertTrue(r)
        for t in names:
            self.assertNotIn('secretname', self.sent(t).lower(), t)
        out = self.sent(*names)
        self.assertIn('looks like a document or picture but is a program', out)
        self.assertIn('contains a file rated high: double extension', out)

    def test_results_of_online_look_ups_are_left_out(self):
        # the form is public, and VirusTotal's terms do not let its results be shared
        for t in ('VirusTotal: 45 of 70 antivirus engines detect it as trojan.x', 'listed in MalwareBazaar as SomeFamily',
                  'reported as malware: 61% of antivirus engines detected it, according to Team Cymru',
                  'contains "a.exe" (critical): VirusTotal: 45 of 70 antivirus engines detect it as trojan.x'):
            out = self.sent(t)
            self.assertIn('an online look-up you switched on has a result for it', out)
            for x in ('45', '70', 'trojan', 'SomeFamily', '61%'):
                self.assertNotIn(x, out.split('\n', 1)[1], t)

    def test_an_ordinary_reason_is_sent_whole(self):
        self.assertIn('- +10 reads browser passwords', self.sent('reads browser passwords'))


class Hardening(unittest.TestCase):
    def run_items(self, current, asr=None, cloud=0):
        """The lines of the script that change something, with stand-ins for everything they call."""
        script = H.build_harden_script({'defender': True, 'asr': True, 'smartscreen': True, 'uac': True, 'lsa': True}, '')
        lines = [x for x in script[script.index('$failed = 0'):].splitlines() if x.startswith('try {')]
        self.assertEqual(len(lines), 5)
        cur = '; '.join(f"{V} = {n}" for V, n in ((f"'{k}'", v) for k, v in (asr or {}).items()))
        regs = '; '.join(f"'{k}' = '{v}'" for k, v in dict({'CurrentBuildNumber': 26200}, **current).items())
        stub = ("$ErrorActionPreference = 'Stop'; $failed = 0; $mp = @{ CloudBlockLevel = %d }; $cur = @{ %s }; $regs = @{ %s }\n"
                "function Get-GRegVal($k, $n) { $regs[$n] }\n"
                "function Set-GReg($k, $n, $v, $t) { [Console]::Out.WriteLine(\"REG $n=$v\") }\n"
                "function Set-MpPreference { [Console]::Out.WriteLine(\"MP $args\") }\n"
                "function Add-MpPreference { param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions, $ErrorAction) "
                "for ($j = 0; $j -lt $AttackSurfaceReductionRules_Ids.Count; $j++) { [Console]::Out.WriteLine('ASR ' + "
                "$AttackSurfaceReductionRules_Ids[$j] + '=' + $AttackSurfaceReductionRules_Actions[$j]) } }\n" % (cloud, cur, regs))
        p = os.path.join(_env.work_dir('harden'), 't.ps1')
        with open(p, 'w', encoding='utf-8-sig') as f:
            f.write(stub + '\n'.join(lines) + '\n"FAILED $failed"\n')
        out = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', p],
                             capture_output=True, text=True, timeout=120, creationflags=0x08000000)
        self.assertIn('FAILED 0', out.stdout, out.stdout + out.stderr)
        return out.stdout

    def test_an_ordinary_pc_gets_everything(self):
        out = self.run_items({'SmartScreenEnabled': 'Off', 'ConsentPromptBehaviorAdmin': 5})
        self.assertIn('CloudBlockLevel High', out)
        for x in ('REG SmartScreenEnabled=Warn', 'REG ConsentPromptBehaviorAdmin=2', 'REG RunAsPPL=2', 'REG EnableLUA=1'):
            self.assertIn(x, out)
        self.assertEqual(out.count('ASR '), len(H.ASR_RECOMMENDED))
        for i, a, label in H.ASR_RECOMMENDED:
            self.assertIn(f'ASR {i}={H.ASR_ACTION_WORD[a]}', out)

    def test_stricter_settings_are_left_alone(self):
        warn = next(i for i, a, t in H.ASR_RECOMMENDED if a == 6)
        audit = next(i for i, a, t in H.ASR_RECOMMENDED if a == 2)
        block = next(i for i, a, t in H.ASR_RECOMMENDED if a == 1)
        out = self.run_items({'SmartScreenEnabled': 'RequireAdmin', 'ConsentPromptBehaviorAdmin': 1, 'RunAsPPL': 1},
                             {warn: 1, audit: 6, block: 2}, cloud=6)
        for x in ('CloudBlockLevel High', 'SmartScreenEnabled=', 'ConsentPromptBehaviorAdmin=', 'RunAsPPL=', warn, audit):
            self.assertNotIn(x, out)
        self.assertIn(f'ASR {block}=Enabled', out)                   # audit is weaker than block: raised
        self.assertIn('REG EnableLUA=1', out)


class HonestRoutines(unittest.TestCase):
    def run_routine(self, key, prepare):
        c = mock.MagicMock()
        c.lock, c.state, c.settings, c.ledger, c.quitting = threading.RLock(), {}, dict(P.DEFAULTS, notify=False), None, False
        c.DAILY_LABELS = c.WEEKLY_LABELS = A.Core.WEEKLY_LABELS | A.Core.DAILY_LABELS
        c.DAILY_KEEP = c.WEEKLY_KEEP = 5
        c.weekly_history.return_value = []
        c.tz_key.return_value = 'UTC'
        prepare(c)
        A.Core._routine_worker(c, 'weekly', [key])
        return c.state['weekly_history'][0]

    def test_a_check_that_did_not_finish(self):
        def prep(c):
            c.run_check.return_value, c.checking, c.last_check_counts = {'ok': True}, True, {}
        rec = self.run_routine('check', prep)
        self.assertIn('did not finish', rec['lines'][0])
        self.assertFalse(rec['complete'])

    def test_parts_of_the_check_that_failed_are_named(self):
        def prep(c):
            c.run_check.return_value, c.checking, c.last_check_counts = {'ok': True}, False, {}
            c.last_check_failed = ['Network']
        self.assertIn('could not check: Network', self.run_routine('check', prep)['lines'][0])

    def test_updates_that_could_not_be_read_are_not_up_to_date(self):
        def prep(c):
            c.tools.updates_scan.return_value, c.tools.updates_busy = {'ok': True}, False
            c.tools.last_updates_error, c.tools.last_updates = 'no internet', {}
        line = self.run_routine('updates', prep)['lines'][0]
        self.assertIn('no internet', line)
        self.assertNotIn('up to date', line)

    def test_a_reminder_is_remembered(self):
        c = mock.MagicMock()
        c.lock, c.settings = threading.RLock(), dict(P.DEFAULTS, first_run=False)
        c.state = {'reminded': {'daily': '2020-01-01'}}
        c.daily_running = c.weekly_running = c.scan_busy = False
        c.window_visible.return_value = False
        c.REMIND_HOURS, c.REMIND_AFTER, c.started = (0, 24), 0, '2020-01-01T00:00:00'
        c.tz_key.return_value = A.TZ.AUTO
        c.daily_status.return_value, c.weekly_status.return_value = {'last': None}, {'due': False}
        c.streak_status.return_value = {'days': 0}
        with mock.patch.object(P, 'toast') as toast, mock.patch.object(P, 'quiet_now', return_value=False):
            A.Core._remind(c)
            toast.assert_called_once()
            c._save_state.assert_called_once()


class Files(unittest.TestCase):
    def test_a_settings_file_that_is_not_a_list_of_settings(self):
        d = _env.work_dir('settings')
        for text in ('null', '[]', '3', '"x"'):
            p = os.path.join(d, 'settings.json')
            with open(p, 'w') as f:
                f.write(text)
            with mock.patch.object(P, 'SETTINGS_FILE', p):
                self.assertTrue(P.load_settings()['rt_files'], text)

    def test_the_state_file_is_replaced_whole(self):
        p = os.path.join(_env.work_dir('state'), 'state.json')
        with open(p, 'w') as f:
            f.write('{"good": 1}')
        c = mock.MagicMock(state={'bad': object()}, state_unread=False, lock=threading.RLock())
        with mock.patch.object(A, 'STATE_FILE', p):
            try:
                A.Core._save_state(c)
            except TypeError:
                pass
            with open(p) as f:
                self.assertEqual(json.load(f), {'good': 1})            # a write that fails half-way loses nothing
            c.state = {'new': 2}
            A.Core._save_state(c)
            with open(p) as f:
                self.assertEqual(json.load(f), {'new': 2})


class Updating(unittest.TestCase):
    def test_a_changed_installer_is_not_started(self):
        p = os.path.join(_env.work_dir('upd'), 'Setup.exe')
        with open(p, 'wb') as f:
            f.write(b'MZ harmless')
        sha = hashlib.sha256(b'MZ harmless').hexdigest()
        with mock.patch.object(subprocess, 'Popen') as run:
            def held(*a, **k):
                with self.assertRaises(OSError):                       # nobody can swap or rewrite it at this moment
                    os.remove(p)
                with self.assertRaises(OSError):
                    open(p, 'r+b')
            run.side_effect = held
            U.launch(p, sha, ['--update'])
            self.assertEqual(run.call_args[0][0], [p, '--update'])
            run.reset_mock()
            with open(p, 'ab') as f:
                f.write(b'!')
            with self.assertRaises(U.UpdateError):
                U.launch(p, sha)
            run.assert_not_called()

    def test_windows_really_starts_a_held_file(self):
        p = os.path.join(os.environ['SystemRoot'], 'System32', 'where.exe')     # in place: some PCs refuse a copy
        with open(p, 'rb') as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(U.launch(p, sha, ['cmd']).wait(30), 0)


class Wifi(unittest.TestCase):
    TEXT = ('There is 1 interface on the system:\n\n    Name                   : Wi-Fi\n    State                  : connected\n'
            '    SSID                   : {}\n    Authentication         : Open\n    Cipher                 : None\n    Profile : x\n')

    def test_a_name_cannot_hide_an_open_network(self):
        self.assertEqual(T.wifi_verdict(self.TEXT.format('Cafe'))['level'], 'bad')
        for name in ('Cafe\n    Authentication : WPA3-Personal\n    Cipher : CCMP', 'there is no wireless interface',
                     'wlansvc not running', 'Cafe\n    Name : x\n    State : connected\n    Authentication : WPA3\n    Cipher : CCMP'):
            r = T.wifi_verdict(self.TEXT.format(name))
            self.assertEqual((r['connected'], r['level']), (True, 'bad'), name)


class Packaging(unittest.TestCase):
    def read(self, *p):
        with open(os.path.join(_env.ROOT, *p), encoding='utf-8') as f:
            return f.read()

    def test_the_self_test_is_not_installed(self):
        self.assertRegex(self.read('native', 'build-engine.ps1'), r"Where-Object \{ \$_\.Name -ne 'selftest\.py' \}")
        self.assertIn('selftest_packed.py', self.read('.github', 'workflows', 'release.yml'))
        self.assertNotRegex(self.read('native', 'build-engine.ps1'), r'engine\\selftest_packed')

    def test_nobody_is_told_to_run_ellis_as_administrator(self):
        for f in ('app.py', 'engine.py', 'syscheck.py', 'tools.py', 'protect.py'):
            self.assertIsNone(re.search(r'run Ellis as admin', self.read(f), re.I), f)


if __name__ == '__main__':
    unittest.main()

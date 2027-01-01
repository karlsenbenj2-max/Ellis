# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The system check on PCs that are not like the one it was written on: another language, another antivirus, a PC of a company, and
answers that do not come. Nothing on this PC is changed; what Windows would say is made up here."""
import json
import os
import re
import unittest
from unittest import mock

from tests import _env                          # noqa: F401  (points Ellis at a temporary data folder; import it first)
import elevate as V
import engine as E
import hardening as H
import syscheck as S
import tools as T
from tests import test_review_results as RR
from tests.test_deep_system_check import SecuritySettings

P = lambda s: s.replace('~~', '')
SHELL = P('\\system32\\Windows~~Power~~Shell\\v1.0\\')
SMB1 = (r'\Microsoft\Windows\SMB\UninstallSMB1ClientTask',
        '%windir%' + SHELL + P('power~~shell.exe -Execution~~Policy Unrestr~~icted -NonInter~~active -NoPro~~file -Window~~Style Hid~~den '
                               '"& %windir%') + SHELL + 'Modules\\SmbShare\\DisableUnusedSmb1.ps1 -Scenario Client"')
WIN = V.windows_dir()


def checked(rows, tasks_known=True):
    ent = S.Entries({str(i): r for i, r in enumerate(rows)})
    ent.tasks_known = tasks_known
    with mock.patch.object(S, 'autostart_entries', return_value=ent), mock.patch.object(S, 'audit_wmi_and_misc', return_value=[]), \
            mock.patch.object(E, 'scan_files', return_value=[]):
        return [f for f in S.audit_persistence() if f['level'] != 'info']


def posture(**change):
    return SecuritySettings().posture(**change)


class AnswersThatEndTheList(unittest.TestCase):
    def test_a_key_with_a_zero_in_its_name(self):
        """Any program can make one in the part of the registry that belongs to the user, and no ordinary tool can open it."""
        bad = '{0}\0{1}'
        self.assertEqual(S.reg_values(S.HKCU, bad), {})
        self.assertEqual(S.reg_subkeys(S.HKCU, bad), [])
        self.assertEqual(S.reg_get(S.HKCU, bad, 'x', 7), 7)
        with mock.patch.object(E, 'run_ps_file', return_value='[]'), mock.patch.object(E, 'scan_files', return_value=[]), \
                mock.patch.object(S, 'reg_subkeys', side_effect=lambda h, s, *a: [bad] if s.endswith('CLSID') else []):
            self.assertIsInstance(S.audit_wmi_and_misc(), list)

    def test_a_service_with_an_odd_type(self):
        rows = {'odd': {'ImagePath': 'C:\\x\\a.exe', 'Start': 2, 'Type': None}, 'text': {'ImagePath': 'C:\\x\\b.exe', 'Start': 2, 'Type': '16'},
                'driver': {'ImagePath': 'C:\\x\\c.sys', 'Start': 2, 'Type': 1}}
        with mock.patch.object(S, 'reg_subkeys', side_effect=lambda h, s, *a: list(rows) if s.endswith('Services') else []), \
                mock.patch.object(S, 'reg_values', side_effect=lambda h, s, *a: S.RegValues(rows.get(s.rsplit('\\', 1)[-1], {}))), \
                mock.patch.object(S, 'reg_get', side_effect=lambda h, s, n, d=None, *a: d), mock.patch.object(S, 'startup_dirs', return_value=[]):
            got = {k: v[0] for k, v in S.autostart_entries(include_tasks=False).items()}
        self.assertEqual(got, {'Service\\odd': 'Service', 'Service\\text': 'Service', 'Service\\driver': 'Driver'})


@unittest.skipUnless(os.name == 'nt', 'PowerShell')
class OtherLanguages(unittest.TestCase):
    def test_answers_come_in_every_letter(self):
        text = 'Jos\u00e9 \u6a5f\u80fd \u041a'              # (the second half of \u80fd is a backslash in the code page of a Japanese console)
        ask = "ConvertTo-Json -Compress @{ a = '" + text + "' }"
        self.assertEqual(json.loads(E.run_ps_file(ask, timeout=60)), {'a': text})
        self.assertEqual(T.json_from(T.run_ps(ask, 60)[1]), {'a': text})

    def test_nothing_to_update_is_no_error(self):
        said = []
        t = T.Tools(lambda kind, **f: said.append(f), '')
        for rc, words, error in ((0x8A15002B - (1 << 32), 'Es wurde kein verf\u00fcgbares Upgrade gefunden.', ''), (0x8A150014, 'Aucun package', ''),
                                 (0x8A150044 - (1 << 32), 'Fehler beim Suchen', 'Fehler beim Suchen')):
            with mock.patch.object(T, 'find_winget', return_value='w'), mock.patch.object(T, 'run_hidden', return_value=(rc, words.encode(), b'')):
                t._scan_worker()
            self.assertEqual(said[-1]['error'], error, words)

    def test_the_security_chip_is_known_by_its_driver(self):
        self.assertIn("$_.Service -eq 'TPM'", T.DEVICE_PS)


class OrdinaryPrograms(unittest.TestCase):
    def running(self, path):
        name = path.rsplit('\\', 1)[-1]
        return [f['level'] for f in S.check_process({'pid': 9, 'ppid': 8, 'name': name, 'path': path, 'cmd': ''}, {})]

    def test_programs_of_windows_and_short_names(self):
        for path in (S.WINDIR + '\\SysWOW64\\explorer.exe', 'C:\\Program Files\\PlasticSCM5\\client\\cm.exe', 'D:\\Tools\\cad.exe',
                     'C:\\Program Files\\Microsoft SQL Server Management Studio 20\\Common7\\IDE\\Ssms.exe', 'C:\\Program Files\\x\\service.exe'):
            self.assertEqual(self.running(path), [], path)

    def test_imitations_still_warn(self):
        for path, level in (('C:\\Users\\example\\explorer.exe', 'critical'), (S.WINDIR + '\\Temp\\explorer.exe', 'critical'),
                            ('C:\\Users\\example\\svchosts.exe', 'high'), ('C:\\Program Files\\x\\scvhost.exe', 'high'), ('C:\\Users\\example\\isass.exe', 'high'),
                            ('C:\\Users\\example\\cmdd.exe', 'high')):
            self.assertEqual(self.running(path), [level], path)

    def test_the_usual_start_of_windows_in_every_spelling(self):
        for name, cmd in (('Userinit', WIN + '\\system32\\userinit.exe,'), ('Userinit', '%SystemRoot%\\system32\\userinit.exe,'),
                          ('Userinit', f'"{WIN}\\System32\\userinit.exe"'), ('Userinit', 'userinit.exe'), ('Shell', WIN + '\\Explorer.exe'),
                          ('Shell', '%windir%\\explorer.exe'), ('Shell', 'explorer.exe')):
            self.assertEqual(checked([('Winlogon', name, cmd)]), [], cmd)
        with mock.patch.object(V, 'windows_dir', return_value='D:\\Windows'), mock.patch.object(V, 'system_dir', return_value='D:\\Windows\\system32'):
            self.assertEqual(checked([('Winlogon', 'Userinit', 'D:\\Windows\\system32\\userinit.exe,')]), [])
            self.assertEqual(checked([('Winlogon', 'Userinit', 'C:\\Windows\\system32\\userinit.exe,')])[0]['level'], 'critical')

    def test_another_start_of_windows_still_warns(self):
        with mock.patch.dict(os.environ, windir='C:\\x', SystemRoot='C:\\x'):       # any program can set these for the user
            for name, cmd in (('Userinit', WIN + '\\system32\\userinit.exe,C:\\x\\a.exe'), ('Userinit', 'C:\\x\\system32\\userinit.exe'),
                              ('Shell', 'C:\\x\\explorer.exe'), ('Shell', f'"{WIN}\\explorer.exe" C:\\x\\a.exe'), ('Shell', 'explorer.exe,a.exe'),
                              ('Shell', ''), ('Userinit', '')):
                self.assertEqual(checked([('Winlogon', name, cmd)])[0]['level'], 'critical', cmd)

    def test_the_task_that_removes_the_old_file_sharing(self):
        name, cmd = SMB1
        self.assertEqual(checked([('Scheduled task', name, cmd)]), [])
        for n, c in ((name, cmd + '; C:\\x\\a.exe'), (name.replace('SMB1Client', 'X'), cmd), (name, cmd.replace('"& %windir%', '"& C:\\x')),
                     (name, cmd[:-1] + '; & C:\\x\\a.ps1"'), (name, cmd.replace('%windir%', 'C:\\x', 1)), (name, cmd + ' -File C:\\x\\a.ps1')):
            self.assertTrue(checked([('Scheduled task', n, c)]), c[-60:])

    def test_the_driver_of_newer_hardware_monitors_is_not_called_weak(self):
        self.assertEqual(S.weak_driver('pawnio.sys', ''), '')               # on no list of weak drivers, and made to replace this one:
        self.assertTrue(S.weak_driver('winring0x64.sys', ''))

    def test_avast_has_a_repaired_driver(self):
        sys32 = S.WINDIR + '\\system32\\drivers\\aswArPot.sys'
        for path, version, signed, weak in ((sys32, '22.1.6921.0', 'Valid', False), (sys32, '26.10.1.0', 'Valid', False), (sys32, '21.1.187.0', 'Valid', True),
                                            (sys32, '26.10.1.0', 'NotSigned', True), (sys32, '', 'Valid', True), ('C:\\x\\aswArPot.sys', '26.1.1.0', 'Valid', True)):
            r = {'signed_valid': signed == 'Valid', 'level': 'low', 'original_name': 'aswArPot.sys'}
            with mock.patch.object(S, '_built_as', return_value=version), \
                    mock.patch.object(E, 'check_signatures', return_value={path: (signed, 'x', '', 'r')}):
                self.assertEqual('known-weak' in S.new_driver(r, path)[1], weak, (path, version, signed))
        self.assertIn('known-weak', S.new_driver({'signed_valid': True, 'level': 'low'}, S.WINDIR + '\\system32\\drivers\\rtcore64.sys')[1])

    def test_extensions_that_a_company_adds(self):
        def level(value, managed, label='HKLM'):
            with mock.patch.object(H, 'managed_pc', return_value=managed):
                return checked([(f'Edge force-installed extension (policy, {label})', '1', value)])[0]['level']
        store, eid = ';https://clients2.google.com/service/update2/crx', 'abcdefghijklmnop' * 2
        self.assertEqual((level(eid, 'domain'), level(eid + store, 'entra')), ('medium', 'medium'))
        for value, managed, label in ((eid + store, '', 'HKLM'), (eid + store, 'domain', 'HKCU'), (eid + ';https://a.example.invalid/x', 'domain', 'HKLM'),
                                      (eid + ';https://edge.microsoft.com@a.example.invalid/', 'domain', 'HKLM'),
                                      (eid + ';https://edge.microsoft.com.a.example.invalid/', 'domain', 'HKLM')):
            self.assertEqual(level(value, managed, label), 'high', value)


class NoAnswer(unittest.TestCase):
    """What could not be looked at is said."""
    def test_scheduled_tasks(self):
        self.assertEqual([f['title'] for f in checked([], tasks_known=False)], ['the scheduled tasks could not be checked'])
        self.assertEqual(checked([]), [])

    def test_wmi(self):
        def said(answer):
            with mock.patch.object(E, 'run_ps_file', return_value=answer), mock.patch.object(S, 'reg_subkeys', return_value=[]), \
                    mock.patch.object(S, 'reg_values', return_value=S.RegValues()):
                return [f['level'] for f in S.audit_wmi_and_misc() if 'WMI' in f['title']]
        usual = {'n': 'SCM Event Log Consumer', 'c': 'NTEventLogEventConsumer', 't': ''}
        self.assertEqual(said(json.dumps([usual])), [])
        self.assertEqual(said('[]'), [])
        self.assertEqual(said(''), ['low'])
        self.assertEqual(said(json.dumps([usual, dict(usual, c='CommandLineEventConsumer', t='C:\\x\\a.exe')])), ['high'])     # only its name is the same

    def test_updates_and_encryption(self):
        _, got, _ = posture()
        self.assertEqual(got.get('Windows updates installed recently - could not check'), 'info')
        self.assertIn('BitLocker drive encryption - could not check', got)
        self.assertIn('BitLocker drive encryption is off', posture(Bitlocker=2)[1])
        self.assertIn('BitLocker drive encryption is ON', posture(Bitlocker=1)[1])


class SecuritySettingsElsewhere(unittest.TestCase):
    ON, OFF = ['Domain=True', 'Private=True', 'Public=True'], ['Domain=False', 'Private=False', 'Public=False']

    def firewall(self, **change):
        return [(f['level'], f['title']) for f in posture(**change)[2] if 'irewall' in f['title']]

    def test_the_firewall_of_a_security_suite(self):
        self.assertEqual(self.firewall(Firewall=self.OFF, FW3=['Other Firewall=61010']),
                         [('ok', 'Other Firewall is your firewall (the one of Windows is off)')])
        for other in ([], None, ['Other Firewall=60010'], ['Other Firewall=62010'], ['Windows Firewall=61010']):
            self.assertEqual(self.firewall(Firewall=self.OFF, FW3=other), [('high', 'Firewall is OFF for: Domain, Private, Public')], other)
        self.assertEqual(self.firewall(Firewall=self.ON, FW3=['Other Firewall=61010'], FwService='Running'), [('ok', 'Firewall is on for all networks')])

    def test_a_firewall_that_only_seems_to_be_on(self):
        self.assertEqual(self.firewall(Firewall=self.ON, FwService='Stopped'), [('high', 'The Windows Firewall service is not running, so the firewall is OFF')])
        self.assertEqual(self.firewall(Firewall=['Domain=NotConfigured'] * 3), [('info', 'Firewall is on for all networks - could not check')])
        self.assertIn("PolicyStore = 'ActiveStore'", S.POSTURE_PS)          # a policy can switch it off, and then the setting on the PC still says "on"

    def test_memory_integrity_that_runs(self):
        def said(running, wish):
            real = S.reg_get
            with mock.patch.object(S, 'reg_get', side_effect=lambda h, s, n, *a: wish if 'HypervisorEnforced' in s else real(h, s, n, *a)):
                return next(f['title'] for f in posture(SecSvc=running)[2] if f['title'].startswith('Memory integrity'))
        self.assertEqual(said([2, 7], 0), 'Memory integrity (core isolation) is on')                                # switched on by a policy
        self.assertEqual(said([0], 1), 'Memory integrity (core isolation) is off: it is switched on but does not run')
        self.assertEqual(said([1], 0), 'Memory integrity (core isolation) is off')
        for unknown in (None, [], [None]):
            self.assertEqual((said(unknown, 1), said(unknown, 0)), ('Memory integrity (core isolation) is on', 'Memory integrity (core isolation) is off'))

    def test_advice_that_locks_nobody_out(self):
        _, _, out = posture(BuiltinAdmin=True, Guest=True)
        fix = {f['title']: f['fix'] for f in out}
        self.assertIn('another administrator account', fix['built-in Administrator account is enabled'])
        for t in ('built-in Administrator account is enabled', 'Guest account is enabled'):
            self.assertIn('Windows Home does not have that', fix[t])


@unittest.skipUnless(os.name == 'nt', 'PowerShell')
class RemoteDesktop(unittest.TestCase):
    def test_not_switched_off_under_the_feet_of_its_user(self):
        h, d = RR.Hardening(), _env.work_dir('harden')
        where = r'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server|'
        script = h.script(H.build_harden_script({'rdp': True}, d))
        for session, want in (('((Get-Process -Id $PID).SessionId + 1)', '0'), ('(Get-Process -Id $PID).SessionId', '1'), ('$null', '1')):
            out = h.run_ps(f"$global:R['{where}GlassSessionId'] = {session}; $global:R['{where}fDenyTSConnections'] = 0", script,
                           f"Write-Host ('RDP=' + $global:R['{where}fDenyTSConnections'])")
            self.assertIn('RDP=' + want, out, session)
            self.assertEqual('through Remote Desktop now' in re.sub(r'\s+', ' ', out), want == '0', session)


if __name__ == '__main__':
    unittest.main()

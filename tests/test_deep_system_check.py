# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The System check: security settings, start-up entries and browser extensions. Harmless files made by the tests;
nothing is started, and Windows' answers are made up."""
import json
import os
import re
import subprocess
import time
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import syscheck as S

SYS32 = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
PS = 'power' + 'shell'
# A start-up command that is rated high wherever it is found: hidden, with an encoded command (the letter A, 40 times)
HIDDEN = f'/c start {PS} -w hid' + 'den -en' + 'c ' + 'A' * 40


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(data)
    return path


class SecuritySettings(unittest.TestCase):
    ALL_ON = {'RealTimeProtectionEnabled': True, 'IsTamperProtected': True, 'BehaviorMonitorEnabled': True,
              'AntivirusSignatureAge': 0, 'AMRunningMode': 'Normal', 'PUAProtection': 1, 'EnableNetworkProtection': 1,
              'EnableControlledFolderAccess': 1, 'MAPSReporting': 2, 'CloudBlockLevel': 2,
              'AsrIds': list(S.ASR_NAMES)[:9], 'AsrActions': [1] * 9, 'AV': ['Windows Defender=61100']}

    def posture(self, **change):
        answer = {k: v for k, v in dict(self.ALL_ON, **change).items() if v != 'missing'}
        with mock.patch.object(E, 'run_ps_file', return_value='\r\n' + json.dumps(answer)):
            score, out = S.posture()
        return score, {f['title']: f['level'] for f in out}, out

    def test_no_attack_surface_rule_was_ever_set(self):
        for ids, actions in (([None], [None]), ([], []), ([None], None)):
            score, got, _ = self.posture(AsrIds=ids, AsrActions=actions, RealTimeProtectionEnabled=False)
            self.assertEqual(got.get('Defender real-time protection is OFF'), 'critical', ids)
            self.assertIn(f'Only 0 of {len(S.ASR_NAMES)} attack-surface-reduction rules are active', got)

    def test_actions_stay_with_their_rules(self):
        first, second = list(S.ASR_NAMES)[:2]
        _, _, out = self.posture(AsrIds=[None, first.upper(), second], AsrActions=[1, 0, 1])
        detail = next(f['detail'] for f in out if 'rules are active' in f['title'])
        self.assertEqual(detail, 'Active: ' + S.ASR_NAMES[second])

    def test_unknown_rules_are_not_counted_as_none(self):
        _, got, _ = self.posture(AsrIds='missing', AsrActions='missing')
        self.assertIn('Attack-surface-reduction rules - could not check', got)
        self.assertFalse([t for t in got if t.startswith('Only 0')])

    def test_another_antivirus_is_active(self):
        off = dict(RealTimeProtectionEnabled=False, IsTamperProtected=False, BehaviorMonitorEnabled=False,
                   AntivirusSignatureAge=65535, PUAProtection=0, MAPSReporting=0, CloudBlockLevel=0,
                   EnableNetworkProtection=0, AsrIds=[], AsrActions=[])
        for mode in ('Not running', 'Passive Mode', 'EDR Block Mode', 'Normal'):
            score, got, out = self.posture(AMRunningMode=mode, AV=['Windows Defender=60100', 'Other AV=61000'], **off)
            self.assertEqual(got.get('Other AV is your main real-time antivirus (Defender is on standby)'), 'ok', mode)
            wrong = [t for t, lvl in got.items() if re.search('Defender real-time|Tamper|behaviour monitoring is|definitions|'
                                                              'PUA|Cloud|Network protection|rules are', t)]
            self.assertEqual(wrong, [], mode)
            self.assertFalse(any('Always register' in f['fix'] for f in out))       # a setting of one product only
        _, _, out = self.posture(AMRunningMode='Passive Mode', AV=['Malwarebytes=61000'], **off)
        self.assertTrue(any('Always register' in f['fix'] for f in out))

    def test_defender_off_with_nothing_in_its_place_stays_critical(self):
        for av in ([], ['Windows Defender=60100'], ['Other AV=60100'], ['Other AV=63000'], ['Other AV='], ['Odd']):
            _, got, _ = self.posture(RealTimeProtectionEnabled=False, IsTamperProtected=False, AMRunningMode='Not running', AV=av)
            self.assertFalse([t for t in got if 'main real-time antivirus' in t], av)
            self.assertEqual(got.get('Defender real-time protection is OFF'), 'critical', av)
            self.assertEqual(got.get('Tamper protection is OFF'), 'high', av)

    def test_no_answer_from_defender_is_not_good_news(self):
        none = dict.fromkeys(('RealTimeProtectionEnabled', 'IsTamperProtected', 'AMRunningMode'), 'missing')
        _, got, _ = self.posture(AV=['Other AV=61000'], **none)
        self.assertIn('Defender real-time protection is on - could not check', got)
        self.assertIn('Tamper protection is on (makes it harder for malware to switch Defender off) - could not check', got)


class ExtensionsFromAFolder(unittest.TestCase):
    ID = 'abcdefghijklmnopabcdefghijklmnop'
    SPY = {'name': 'Helper', 'version': '1.0', 'permissions': ['cookies', 'proxy', 'debugger'], 'host_permissions': ['<all_urls>']}

    def setUp(self):
        self.d = _env.work_dir('unpacked')
        self.local = os.path.join(self.d, 'Local')
        self.folder = os.path.join(self.d, 'my extension')

    def check(self, eid=None, **entry):
        write(os.path.join(self.local, 'Google', 'Chrome', 'User Data', 'Default', 'Preferences'),
              json.dumps({'extensions': {'settings': {eid or self.ID: entry}}}))
        with mock.patch.object(S, 'LOCAL', self.local), mock.patch.object(S, 'APPDATA', os.path.join(self.d, 'Roaming')):
            return S.audit_extensions()

    def test_only_the_folder_is_known(self):
        write(os.path.join(self.folder, 'manifest.json'), '\ufeff' + json.dumps(self.SPY))
        for loc, level in ((4, 'high'), (8, 'high')):
            (f,) = self.check(location=loc, path=self.folder)
            self.assertEqual((f['level'], f['path']), (level, self.folder), f)
            self.assertIn('Helper', f['title'])
        (f,) = self.check(location=4, path=self.folder, state=0)
        self.assertEqual(f['level'], 'low')
        self.assertIn('[disabled]', f['title'])

    def test_the_folder_counts_more_than_an_old_copy(self):
        write(os.path.join(self.folder, 'manifest.json'), json.dumps(self.SPY))
        (f,) = self.check(location=4, path=self.folder, manifest={'name': 'Old', 'version': '0'})
        self.assertEqual(f['level'], 'high')

    def test_borrowed_well_known_id(self):
        write(os.path.join(self.folder, 'manifest.json'), json.dumps({'name': 'x', 'version': '1'}))
        (f,) = self.check(eid=next(iter(S.GOOD_EXT)), location=8, path=self.folder)
        self.assertIn('uses the ID of a well-known extension', f['detail'])

    def test_what_cannot_be_read_is_said(self):
        for text in ('not json', '[]', '{}', '[' * 50000, '{"a": "' + 'x' * (1 << 20) + '"}',
                     json.dumps(dict(self.SPY, permissions=None))):
            write(os.path.join(self.folder, 'manifest.json'), text)
            (f,) = self.check(location=4, path=self.folder)
            self.assertEqual(f['level'], 'medium', text[:40])
            self.assertIn('could not be checked', f['title'])
            self.assertIn(self.ID, f['detail'])
            (f,) = self.check(location=4, path=self.folder, disable_reasons=[1])
            self.assertEqual(f['level'], 'low')
        for path in (None, 7, '', 'relative\\folder', '\\\\server.invalid\\share\\x', '//server.invalid/share/x',
                     '\\\\?\\UNC\\server.invalid\\share\\x', '\\\\.\\pipe\\x'):
            with mock.patch.object(S, 'small_json', side_effect=AssertionError('opened'), create=True):
                (f,) = self.check(location=4, path=path)
            self.assertEqual((f['level'], f['path']), ('medium', ''), path)
        (f,) = self.check(location=4, path=os.path.join(self.d, 'gone'))
        self.assertEqual(f['level'], 'low')
        self.assertIn('is gone', f['detail'])

    def test_a_mapped_network_drive_is_not_opened(self):
        with mock.patch.object(S, 'k32') as k:
            k.GetDriveTypeW.return_value = 4
            self.assertEqual(S.local_path('Z:\\x'), '')
            k.GetDriveTypeW.return_value = 3
            self.assertEqual(S.local_path('Z:/x/../y'), 'Z:\\y')

    def test_name_from_a_language_file(self):
        man = {'name': '__MSG_title__', 'version': '1', 'default_locale': 'nl'}
        write(os.path.join(self.folder, 'manifest.json'), json.dumps(man))
        write(os.path.join(self.folder, '_locales', 'en', 'messages.json'), '[]')
        write(os.path.join(self.folder, '_locales', 'nl', 'messages.json'), json.dumps({'Title': {'message': 'Mijn hulp'}}))
        (f,) = self.check(location=4, path=self.folder)
        self.assertIn('Mijn hulp', f['title'])
        write(os.path.join(self.d, 'outside', 'messages.json'), json.dumps({'Title': {'message': 'from elsewhere'}}))
        for loc in (os.path.join(self.d, 'outside'), '..\\..\\outside', 5):
            write(os.path.join(self.folder, 'manifest.json'), json.dumps(dict(man, default_locale=loc)))
            (f,) = self.check(location=4, path=self.folder)
            self.assertNotIn('from elsewhere', f['title'])

    def test_store_extensions_as_before(self):
        man = {'name': 'Notes', 'version': '2', 'permissions': ['storage']}
        write(os.path.join(self.local, 'Google', 'Chrome', 'User Data', 'Default', 'Extensions', self.ID, '2_0', 'manifest.json'),
              json.dumps(man))
        (f,) = self.check(location=1, path=self.ID + '\\2_0')
        self.assertEqual(f['level'], 'low')
        self.assertIn('Notes', f['title'])
        self.assertEqual(self.check(eid='p' * 32, location=1, path='x'), [])


class ScheduledTasks(unittest.TestCase):
    def tasks(self, raw):
        with mock.patch.object(S.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw, b'')):
            return S.scheduled_tasks()

    @staticmethod
    def xml(command):
        return ('<?xml version="1.0" encoding="UTF-16"?>\r\n<Tasks>\r\n<!-- \\Caf\u00e9 job -->\r\n<Task><Actions><Exec><Command>'
                + command + '</Command></Exec></Actions></Task>\r\n</Tasks>')

    def test_accented_path_in_the_code_page_of_the_console(self):
        prog = 'C:\\Data\\Jos\u00e9\\tool.exe'
        try:
            oem = self.xml(prog).encode('oem')
        except UnicodeEncodeError:
            oem = b''
        if not oem or oem.decode('oem') != self.xml(prog):
            self.skipTest('this Windows has no accented letters in its console code page')
        for raw in (oem, self.xml(prog).encode('utf-8'), self.xml(prog).encode('utf-16')):
            got = self.tasks(raw)
            self.assertEqual([(n, v[0]) for n, v in got.items()], [('\\Caf\u00e9 job', prog)])

    def test_unreadable_path_is_not_called_missing(self):
        for path in ('C:\\Data\\????\\tool.exe', 'C:\\Data\\Jos\ufffd\\tool.exe', 'C:\\Data\\nobody-here\\gone.exe'):
            with mock.patch.object(S, 'autostart_entries', return_value={'t': ('Scheduled task', '\\job', path)}), \
                    mock.patch.object(S, 'audit_wmi_and_misc', return_value=[]):
                f = S.audit_persistence()[0]
            gone = 'nobody' in path
            self.assertEqual('no longer exists' in f['title'], gone, f)
            self.assertEqual('safe to remove' in f['fix'], gone, f)
            self.assertEqual('could not be checked' in f['title'], not gone, f)


def scanned(marked):
    """Stands in for E.scan_files: files called *marked* are rated high, all others low and properly signed."""
    def scan(files, settings, **k):
        for p in files:
            r = E.new_result(p)
            r['signed_valid'] = marked not in p
            r['level'], r['verdict'] = ('high', 'High risk') if marked in p else ('low', 'Nothing found')
            yield r
    return scan


class StartUpCommands(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('start up')
        self.js = write(os.path.join(self.d, 'app data', 'marked.js'), '// nothing')
        self.runtime = write(os.path.join(self.d, 'node.exe'), 'not a program')

    def audit(self, where, cmd, name='x'):
        with mock.patch.object(S, 'autostart_entries', return_value={'e': (where, name, cmd)}), \
                mock.patch.object(S, 'audit_wmi_and_misc', return_value=[]), \
                mock.patch.object(E, 'scan_files', scanned('marked')):
            return S.audit_persistence()

    def test_script_behind_a_windows_tool_named_by_its_full_path(self):
        js = self.js
        for cmd in (f'{SYS32}\\wscript.exe "{js}"', f'"{SYS32}\\wscript.exe" //B "{js}"', f'wscript.exe "{js}"', f'wscript "{js}"',
                    f'%SystemRoot%\\System32\\cscript.exe //nologo "{js}"', f'"{SYS32}\\cmd.exe" /c "wscript.exe {js}"',
                    f'{SYS32}\\cmd.exe /c {SYS32}\\wscript.exe "{js}"'):
            self.assertEqual(S.target_of(cmd), js, cmd)
        slashed = js.replace('\\', '/')
        self.assertEqual(S.target_of(f'{SYS32}\\wscript.exe "{slashed}"'), slashed)
        self.assertEqual(S.target_of(f'{SYS32}\\rundll32.exe C:\\x\\a.dll,Start'), 'C:\\x\\a.dll')
        self.assertEqual(S.target_of('wscript.exe C:\\x\\a.jse'), 'C:\\x\\a.jse')
        self.assertEqual(S.target_of('wscript.exe C:\\x.js\\a.vbs.'), 'C:\\x.js\\a.vbs')
        self.assertEqual(S.target_of('wscript.exe C:\\x\\set.json C:\\x\\a.js'), 'C:\\x\\a.js')

    def test_other_commands(self):
        for cmd, want in ((r'"C:\Program Files\App\app.exe" --minimized', r'C:\Program Files\App\app.exe'),
                          (r'C:\Program Files\App\app.exe /tray', r'C:\Program Files\App\app.exe'),
                          (r'explorer.exe', os.path.join(S.WINDIR, 'explorer.exe')),
                          (f'{SYS32}\\cmd.exe /c echo x', f'{SYS32}\\cmd.exe'),
                          (f'{SYS32}\\mshta.exe https://example.invalid/a.hta', f'{SYS32}\\mshta.exe'),
                          (f'{SYS32}\\cmd.exe /c {SYS32}\\{PS}.exe -x', f'{SYS32}\\{PS}.exe'), ('', ''), (None, '')):
            self.assertEqual(S.target_of(cmd).lower(), want.lower(), cmd)
        mine = os.path.join(self.d, 'wscript.exe')                  # a copy in a user folder: that program is the target
        self.assertEqual(S.target_of(f'"{mine}" "{self.js}"'), mine)
        self.assertEqual(S.startup_files(f'"{mine}" "{self.js}"'), [mine, self.js])

    def test_files_named_after_a_runtime(self):
        js, data = self.js, write(os.path.join(self.d, 'data.bin'), 'x')
        for rt in ('node.exe', 'pythonw.exe', 'AutoIt3.exe', 'javaw.exe', 'py.exe'):
            rt = 'C:\\Program Files\\Runtime\\' + rt
            self.assertEqual(S.startup_files(f'"{rt}" "{js}" --port 1'), [rt, js])
            self.assertEqual(S.startup_files(f'"{rt}" --file="{data}"'), [rt, data])
        app = 'C:\\Program Files\\App\\app.exe'
        self.assertEqual(S.startup_files(f'"{app}" "{js}"'), [app, js])         # a script, whoever runs it
        self.assertEqual(S.startup_files(f'"{app}" "{data}"'), [app])           # but not any document
        self.assertEqual(S.startup_files(f'"{app}" marked.js \\\\server.invalid\\s\\a.js'), [app])
        self.assertEqual(S.startup_files(f'"{SYS32}\\rundll32.exe" "{data}",Start')[1:], [data])
        self.assertEqual(S.startup_files(js, 'Startup folder'), [js])
        self.assertEqual(S.startup_files(''), [])

    def test_a_script_behind_a_signed_runtime_is_reported(self):
        cmd = f'"{self.runtime}" "{self.js}"'
        for where, name in (('HKCU Run', 'x'), ('Scheduled task', '\\Microsoft\\Windows\\x'), ('Service', 'x')):
            out = self.audit(where, cmd, name)
            self.assertEqual([(f['level'], f['path']) for f in out if 'marked.js' in f['title']], [('high', self.js)], where)
        clean = write(os.path.join(self.d, 'fine.js'), '// nothing')
        for where in ('HKCU Run', 'Service'):
            self.assertEqual({f['level'] for f in self.audit(where, f'"{self.runtime}" "{clean}"')}, {'info'})

    def test_every_action_of_a_task_and_every_script_it_names(self):
        first = write(os.path.join(self.d, 'first.exe'), 'MZ')
        cmd = f'"{first}" /a; "{self.runtime}" "{self.js}"'
        self.assertEqual(S.startup_files(cmd, 'Scheduled task'), [first, self.runtime, self.js])
        self.assertEqual(S.startup_files(f'explorer.exe,"{self.runtime}" "{self.js}"', 'Winlogon Shell')[-2:], [self.runtime, self.js])

    def test_a_list_read_as_one_command_is_no_missing_file(self):
        a, b = (write(os.path.join(self.d, n), 'MZ') for n in ('one.exe', 'two.exe'))
        self.assertEqual(S.startup_files(f'{a}; {b}', 'Scheduled task'), [a, b])
        gone = 'C:\\Ellis-not-there\\'
        self.assertEqual(S.startup_files(f'{gone}one.exe; {gone}two.exe', 'Scheduled task'), [gone + 'one.exe', gone + 'two.exe'])

    def test_threat_scan_reads_the_script_too(self):
        import app
        with mock.patch.object(S, 'autostart_entries', return_value={'e': ('HKCU Run', 'x', f'"{self.runtime}" "{self.js}"')}):
            self.assertEqual(app.startup_target_paths(), sorted([self.runtime, self.js], key=str.lower))

    def test_monitor_judges_the_script_too(self):
        m = P.Monitor.__new__(P.Monitor)
        m.settings, m.chains, said = {}, mock.Mock(), []
        m.say = lambda *a, **k: said.append(a)
        clean = write(os.path.join(self.d, 'fine.js'), '// nothing')
        with mock.patch.object(E, 'scan_files', scanned('marked')):
            m.judge_entry('added', 'HKCU Run', 'x', f'"{self.runtime}" "{self.js}"')
            m.judge_entry('added', 'HKCU Run', 'x', f'"{self.runtime}" "{clean}"')
            m.judge_entry('added', 'HKCU Run', 'x', f'"{self.d}\\gone.exe" "{clean}"')
        self.assertEqual([(a[0], a[3]) for a in said], [('high', self.js), ('info', self.runtime), ('medium', self.d + '\\gone.exe')])
        self.assertEqual(said[0][4]['path'], self.js)                   # what the Quarantine button would act on
        self.assertIn(mock.call(self.js, 'HKCU Run'), m.chains.persisted.mock_calls)

    def test_service_with_a_suspicious_command(self):
        for cmd in (f'%COMSPEC% {HIDDEN}', f'"{SYS32}\\cmd.exe" {HIDDEN}'):
            out = [f for f in self.audit('Service', cmd) if f['level'] != 'info']
            self.assertEqual([f['level'] for f in out], ['high'], cmd)
            self.assertIn('Service "x"', out[0]['title'])
        for cmd in (f'{SYS32}\\svchost.exe -k netsvcs -p', r'"C:\Program Files\App\service.exe" --run-as-service',
                    f'{SYS32}\\cmd.exe /c "C:\\Program Files\\App\\start.bat"'):
            self.assertEqual({f['level'] for f in self.audit('Service', cmd)}, {'info'}, cmd)

    def test_clean_up_of_an_updater_is_not_a_missing_program(self):
        old = os.path.join(self.d, 'OldSetup.exe')
        for verb in ('del /q', 'rd /s /q', '"erase'):
            cmd = f'{SYS32}\\cmd.exe /q /c {verb} "{old}"'
            self.assertEqual(S.target_of(cmd), f'{SYS32}\\cmd.exe')
            self.assertEqual({f['level'] for f in self.audit('HKCU RunOnce', cmd)}, {'info'}, cmd)
        self.assertEqual(S.target_of(f'{SYS32}\\cmd.exe /c del x & "{self.js}"'), self.js)          # the rest still counts
        out = self.audit('HKCU Run', f'{SYS32}\\cmd.exe /c start "" "{old}"')
        self.assertTrue(any('no longer exists' in f['title'] for f in out))

    def test_folder_or_program_with_two_endings(self):
        for path in (r'C:\x\foo.com\tool.exe', r'C:\x\setup.dll.exe', r'C:\x\node.js\node.exe'):
            self.assertEqual(S.target_of(path + ' /x'), path)
        self.assertEqual(S.target_of(r'C:\x\tool.exe,'), r'C:\x\tool.exe')

    def test_script_with_an_unreadable_path_is_said(self):
        for bad in ('Jos?', 'Jos\ufffd'):
            cmd = f'"{self.runtime}" "C:\\Data\\{bad}\\a.js"'
            out = [f for f in self.audit('Scheduled task', cmd, '\\job') if f['level'] != 'info']
            self.assertEqual([(f['level'], 'could not be checked' in f['title']) for f in out], [('medium', True)])
        self.assertEqual(S.startup_files(f'"{self.runtime}" https://example.invalid/a?b=c.js'), [self.runtime])

    def test_active_setup_with_a_script_behind_a_runtime(self):
        for script, listed in ((self.js, True), (f'{SYS32}\\nothing.js', False)):
            stub = f'"C:\\Program Files\\Runtime\\node.exe" "{script}"'
            with mock.patch.object(S, 'reg_values', return_value={}), mock.patch.object(S, 'startup_dirs', return_value=[]), \
                    mock.patch.object(S, 'reg_subkeys', side_effect=lambda h, s, *a: ['{x}'] if 'Active Setup' in s else []), \
                    mock.patch.object(S, 'reg_get', side_effect=lambda h, s, n, d=None, *a: stub if n == 'StubPath' else d):
                self.assertEqual(list(S.autostart_entries(include_tasks=False)), ['ActiveSetup\\{x}'] if listed else [])

    def test_quoted_command_tool(self):
        self.assertTrue(S.lolbin_cmd(f'"{SYS32}\\cmd.exe" /c "C:\\x\\a.bat"'))
        self.assertFalse(S.lolbin_cmd(r'"C:\Program Files\cmdr\app.exe" /console'))

    def test_long_command_lines_do_not_stall(self):
        t = time.time()
        for piece in ('a', ' ', '(', '"', '\n', 'c:\\', 'c:\\a', 'c:/a;', "c:\\a.js'", 'wscript.exe ', 'c:\\a.', ',', ':'):
            for start in ('', 'wscript.exe ', 'node.exe "'):
                S.startup_files(start + piece * (200000 // len(piece)))
        self.assertLess(time.time() - t, 30)


if __name__ == '__main__':
    unittest.main()

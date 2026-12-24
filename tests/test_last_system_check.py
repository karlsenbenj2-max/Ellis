# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The System check and Device security: Opera's profiles, dates on a PC with another calendar, start-up commands
without an ending, and the two rare Winlogon values. Harmless files made by the tests; nothing is started and nothing
on this PC is read or changed."""
import datetime
import json
import os
import re
import sys
import unittest
from unittest import mock

from tests import _env
import engine as E
import syscheck as S
import tools as T
from tests import test_deep_system_check as DS
from tests.test_deep_system_check import scanned, write

EID = 'abcdefghijklmnopabcdefghijklmnop'


class Opera(unittest.TestCase):
    def found(self, *places, key='opsettings', **change):
        """The findings of the check for one risky extension that is in each of these profile folders."""
        local = os.path.join(_env.work_dir('opera [1]'), 'Local')
        os.makedirs(local)
        ext = {'location': 1, 'manifest': {'name': 'Fixture', 'version': '1', 'permissions': ['debugger', 'proxy', 'management'],
                                           'host_permissions': ['<all_urls>'], 'update_url': change.pop('upd', '')}, **change}
        for p in places:
            write(os.path.normpath(os.path.join(local, p, 'Preferences')), json.dumps({'extensions': {'settings' if 'Chrome' in p else key: {EID: ext}}}))
        with mock.patch.object(S, 'LOCAL', local), mock.patch.object(S, 'APPDATA', os.path.join(local, 'none')):
            return [(f['title'], f['level']) for f in S.audit_extensions()]

    def test_profile_in_a_default_folder(self):
        for name in ('Opera', 'Opera GX'):
            self.assertEqual(self.found(rf'..\Roaming\Opera Software\{name} Stable\Default'), [(f'{name} (Default): Fixture', 'high')])

    def test_profile_in_the_folder_itself(self):
        for key in ('settings', 'opsettings'):          # older and newer versions of Opera
            self.assertEqual(self.found(r'..\Roaming\Opera Software\Opera Stable', key=key), [('Opera (Opera Stable): Fixture', 'high')])

    def test_what_came_with_opera_is_no_alarm(self):
        gx, own = r'..\Roaming\Opera Software\Opera GX Stable\Default', 'https://extension-updates.opera.com/api/omaha/update/'
        for level, change in (('low', {}), ('high', {'location': 4, 'path': 'x'}), ('high', {'was_installed_by_default': False}),
                              ('high', {'upd': 'https://opera.invalid/'}), ('high', {'upd': own, 'location': 3})):
            got = self.found(gx, **dict({'was_installed_by_default': True, 'upd': own}, **change))
            self.assertEqual([x[1] for x in got if 'could not' not in x[0]], [level], change)

    def test_oddly_shaped_lists(self):
        for odd in ([1], 'x', 5, None):
            local = os.path.join(_env.work_dir('opera'), 'Local')
            os.makedirs(local)
            for name, ext in (('Secure Preferences', odd), ('Preferences', {'settings': odd, 'opsettings': {EID: {
                    'location': 1, 'manifest': {'name': 'Fixture'}}}})):
                write(os.path.normpath(os.path.join(local, r'..\Roaming\Opera Software\Opera Stable\Default', name)), json.dumps({'extensions': ext}))
            with mock.patch.object(S, 'LOCAL', local), mock.patch.object(S, 'APPDATA', os.path.join(local, 'none')):
                self.assertEqual([f['title'] for f in S.audit_extensions()], ['Opera (Default): Fixture'])

    def test_every_profile_once(self):
        gx = r'..\Roaming\Opera Software\Opera GX Stable'
        self.assertEqual(self.found(gx + r'\Default', gx + r'\_side_profiles\one', gx + r'\_side_profiles\two\Default',
                                    r'Google\Chrome\User Data\Default', r'Google\Chrome\User Data'),
                         [('Chrome (Default): Fixture', 'high'), ('Opera GX (Default): Fixture', 'high'),
                          ('Opera GX (one): Fixture', 'high'), ('Opera GX (Default): Fixture', 'high')])


class Dates(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'win32', 'PowerShell')
    def test_the_region_of_the_pc_does_not_change_the_date(self):
        iso = '\n'.join(re.findall(r'(?m)^function Iso\w+\(.*$', T.DEVICE_PS))
        hotfix = re.search(r'(?m)^try \{ \$o\.LastHotfix = .*$', S.POSTURE_PS).group(0)
        out = E.run_ps_file('$o = @{}\nfunction Get-HotFix { [pscustomobject]@{ InstalledOn = $d } }\n' + iso + r'''
$d = New-Object datetime 2025, 2, 3, 12, 34, 56, ([DateTimeKind]::Utc)
foreach ($c in 'en-AU', 'th-TH', 'ar-SA', 'fa-IR', 'fi-FI', 'id-ID') {
  [Threading.Thread]::CurrentThread.CurrentCulture = New-Object Globalization.CultureInfo $c, $false
  $o.LastHotfix = ''
''' + hotfix + r'''
  Write-Output "$c $(IsoUtc $d) $(IsoLocal $d.ToLocalTime()) $($o.LastHotfix)"
}''', timeout=60)
        self.assertEqual([x.split() for x in out.splitlines() if x.strip()],
                         [[c, '2025-02-03T12:34:56Z', '2025-02-03T12:34:56Z', '2025-02-03']
                          for c in ('en-AU', 'th-TH', 'ar-SA', 'fa-IR', 'fi-FI', 'id-ID')])

    def device(self, when):
        d = {'wu_install': when, 'mp': {'updated': when, 'mode': 'Normal', 'av': True, 'ver': '1'}}
        items = T.device_items(d, 1, False, dict.fromkeys(('domain', 'private', 'public'), True))
        return {i['key']: (i['state'], i['detail']) for i in items if i['key'] in ('windowsupdate', 'defender')}

    def test_device_security_with_a_date_that_cannot_be(self):
        ahead = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%SZ')
        for when in ('2568-02-03T12:34:56Z', '1446-08-04T12:34:56Z', '1403-11-15T12:34:56Z', '9999-12-31T23:59:59Z', ahead):
            for state, detail in self.device(when).values():
                self.assertEqual(state, 'unknown', when)
                self.assertIn('could not be read', detail)

    def test_device_security_with_ordinary_dates(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        for hours, state in ((-3, 'ok'), (1, 'ok'), (400 * 24, 'bad')):         # -3: a clock that was a little ahead
            when = (now - datetime.timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')
            self.assertEqual({s for s, _ in self.device(when).values()}, {state}, hours)

    def test_security_settings(self):
        def said(date):
            _, _, out = DS.SecuritySettings().posture(LastHotfix=date)
            return [(f['level'], f['title']) for f in out if 'indows update' in f['title']]
        today = datetime.date.today()
        unread = [('info', 'Windows updates installed recently - could not check')]
        for date in ('2568-02-03', '1446-02-30', (today + datetime.timedelta(days=3)).isoformat()):
            self.assertEqual(said(date), unread, date)
        self.assertEqual(said(today.isoformat()), [('ok', f'Windows updates installed recently ({today})')])
        old = today - datetime.timedelta(days=688)
        self.assertEqual(said(old.isoformat()), [('medium', f'Last Windows update was 688 days ago ({old})')])


class StartUp(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('start up')
        self.tool = write(os.path.join(self.d, 'marked tool.exe'), 'not a program')
        self.bare = self.tool[:-4]

    def audit(self, where, cmd, name='x'):
        with mock.patch.object(S, 'autostart_entries', return_value={'e': (where, name, cmd)}), \
                mock.patch.object(S, 'audit_wmi_and_misc', return_value=[]), \
                mock.patch.object(E, 'scan_files', scanned('marked')):
            return [f for f in S.audit_persistence() if f['level'] != 'info']

    def test_program_named_without_its_ending(self):
        for cmd in (self.bare, f'"{self.bare}"', f'"{self.bare}" --tray', f'{self.bare} --tray', f'{self.bare} "C:\\x\\a.js"',
                    f'{self.bare} /config C:\\x\\b.exe', '\\\\?\\' + self.bare, self.bare.replace('\\', '/')):
            got = S.startup_files(cmd)
            self.assertEqual(os.path.normpath(got[0].removeprefix('\\\\?\\')), self.tool, cmd)
            out = self.audit('HKCU Run', cmd)
            self.assertEqual([f['level'] for f in out], ['high'], cmd)
            self.assertIn('marked tool.exe', out[0]['title'])
        out = self.audit('Service', f'"{self.bare}" -k')
        self.assertEqual([f['level'] for f in out], ['high'])

    def test_other_endings_and_a_folder_of_the_same_name(self):
        os.makedirs(self.bare)
        self.assertEqual(S.target_of(f'"{self.bare}"'), self.tool)
        for end in ('.bat', '.cmd', '.com'):
            f = write(os.path.join(self.d, 'other' + end), 'x')
            self.assertEqual(S.target_of(f[:-4]).lower(), f.lower())
            os.remove(f)

    def test_a_windows_tool_without_its_ending_still_names_the_script(self):
        js = write(os.path.join(self.d, 'marked.js'), '// nothing')
        host = os.path.join(S.WINDIR, 'system32', 'wscript')
        for cmd in (f'{host} "{js}"', f'"{host}" "{js}"'):
            self.assertEqual(S.target_of(cmd), js)

    def test_what_exists_or_is_gone_stays_as_it_was(self):
        gone = os.path.join(self.d, 'gone')
        self.assertEqual(S.target_of(f'"{gone}" /x'), gone)
        self.assertEqual(S.target_of(gone + '.exe /x'), gone + '.exe')
        self.assertIn('no longer exists', self.audit('HKCU Run', f'"{gone}" /x')[0]['title'])
        plain = write(os.path.join(self.d, 'plain'), 'x')           # Windows takes the file with exactly this name first
        write(plain + '.exe', 'x')
        self.assertEqual(S.target_of(f'"{plain}"'), plain)

    def test_nothing_is_looked_up_on_a_network_share(self):
        asked, real = [], os.path.isfile
        with mock.patch.object(os.path, 'isfile', lambda p: asked.append(p) or real(p)):
            for p in ('\\\\server.invalid\\s\\tool', '\\\\?\\UNC\\server.invalid\\s\\tool'):
                self.assertEqual(S.target_of(f'"{p}" /x'), p)
        self.assertEqual(asked, [])

    def test_rare_winlogon_values(self):
        for name in ('Taskman', 'AppSetup'):
            out = self.audit('Winlogon', self.tool, name)
            self.assertEqual([(f['level'], f['path']) for f in out], [('high', self.tool)] * 2)
            self.assertEqual(out[0]['title'], f'Winlogon {name} is set')
            self.assertIn('marked tool.exe', out[1]['title'])           # and the file itself was scanned
            for blank in ('', ' '):
                self.assertEqual(self.audit('Winlogon', blank, name), [])

    def test_shell_and_userinit(self):
        for name, cmd in (('Shell', 'explorer.exe'), ('Shell', 'Explorer.exe '), ('Userinit', r'C:\Windows\system32\userinit.exe,')):
            self.assertEqual(self.audit('Winlogon', cmd, name), [], cmd)
        out = self.audit('Winlogon', f'explorer.exe, {self.tool}', 'Shell')
        self.assertEqual([f['level'] for f in out], ['critical', 'high'])
        self.assertIn('marked tool.exe', out[1]['title'])
        out = self.audit('Winlogon (user)', os.path.join(self.d, 'gone.exe'), 'Shell')
        self.assertEqual([f['level'] for f in out], ['critical'])
        self.assertNotIn('safe to remove', out[0]['fix'])

    def test_names_of_values_in_other_letters(self):
        keys = {'Winlogon': {'TASKMAN': 'a.exe', 'shell': 'b.exe'}, 'sethc.exe': {'debugger': 'c.exe'}}
        values = lambda h, sub, *a: S.RegValues(keys.get(sub.rsplit('\\', 1)[-1], {}) if h == S.HKLM else {})
        with mock.patch.object(S, 'reg_values', values), mock.patch.object(S, 'startup_dirs', return_value=[]), \
                mock.patch.object(S, 'reg_get', side_effect=lambda h, s, n, d=None, *a: d), \
                mock.patch.object(S, 'reg_subkeys', side_effect=lambda h, s, *a: ['sethc.exe'] if 'Image File' in s else []):
            self.assertEqual({k: v[2] for k, v in S.autostart_entries(include_tasks=False).items()},
                             {'Winlogon\\Taskman': 'a.exe', 'Winlogon\\Shell': 'b.exe', 'IFEO\\sethc.exe': 'c.exe'})
        v = S.RegValues({'Name': 1})
        self.assertEqual((v.get('name'), v['NAME'], v.get('other'), v.get('other', 2)), (1, 1, None, 2))
        self.assertRaises(KeyError, lambda: v['other'])


if __name__ == '__main__':
    unittest.main()

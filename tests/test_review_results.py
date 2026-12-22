# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Results that looked better than they were, found in the third review (2026-12-22): scans that said "nothing found"
about folders they never opened, checks that never ran again, and changes nobody was told about."""
import collections
import datetime
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time
import unittest
from unittest import mock

from tests import _env
import aegis
import app as A
import elevate as V
import engine as E
import hardening as H
import protect as P
import seal
import tools as T
import updater as U
from tests.test_model_update import model_blob

BAT = b'@echo off\r\necho harmless\r\n'


def put(*parts, data=BAT):
    p = os.path.join(*parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(data)
    return p


class Base(unittest.TestCase):
    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def core(self, **k):
        self.patch(P, 'log_event')
        c = A.Core(smoke=True, **k)
        c._save_state = lambda: None
        c.events = []
        c.emit = lambda type, **e: c.events.append((type, e))
        return c


class Scans(Base):
    def scan(self, targets, kind='folder'):
        c = self.core()
        with mock.patch.dict(c.settings, defender=False, online=False, auto_quarantine=False):
            c.start_scan_targets(targets, 'x', kind)
            end = time.time() + 30
            while c.scan_busy and time.time() < end:
                time.sleep(0.02)
            while not c.events or c.events[-1][0] != 'scan_done':
                time.sleep(0.02)
        return c.events[-1][1], [e['text'] for t, e in c.events if t == 'notice']

    def test_folders_with_names_a_scan_passes_over(self):
        d = _env.work_dir('names')
        for n in ('assembly', 'node_modules', '.git', 'WinSxS', '__pycache__', 'servicing'):
            put(d, n, 'a.bat')
        done, said = self.scan([(d, 99, False)])
        self.assertEqual((done['files'], done['failed'], done['folders_unread'], said), (6, False, 0, []))

    def test_the_command_line_scan(self):
        d = _env.work_dir('cli')
        put(d, 'node_modules', 'a.bat')
        self.assertEqual(len(list(E.iter_files(d, picked=True))), 1)
        with open(os.path.join(os.path.dirname(E.__file__), 'ellis_scan.py'), encoding='utf-8') as f:
            self.assertIn('E.iter_files(r, unread=unread, picked=True)', f.read())

    def test_quick_scan_and_folder_watch_go_by_the_place(self):
        d = _env.work_dir('quick')
        for n in ('assembly', 'windowsapps', 'node_modules'):
            put(d, n, 'a.bat')
        want = [os.path.join(d, n, 'a.bat') for n in ('assembly', 'windowsapps')]
        self.assertEqual(sorted(E.iter_files(d, 5, True)), want)
        self.assertEqual(sorted(P.listing_sigs(d, 5)), want)

    def test_a_folder_that_is_not_there(self):
        d = os.path.join(_env.work_dir('gone'), 'old')
        done, said = self.scan([(d, 99, False)])
        self.assertTrue(done['failed'])
        self.assertIn('not there any more', said[0])

    def test_a_folder_windows_keeps_closed(self):
        d = _env.work_dir('closed')
        put(d, 'inner', 'a.bat')
        put(d, 'b.bat')
        real, shut = os.scandir, set()

        def scandir(p='.'):
            if str(p) in shut:
                raise PermissionError(13, 'Access is denied', p)
            return real(p)
        self.patch(os, 'scandir', scandir)
        shut.add(os.path.join(d, 'inner'))
        done, said = self.scan([(d, 99, False)])
        self.assertEqual((done['files'], done['failed'], done['folders_unread'], said), (1, False, 1, []))
        shut.add(d)
        done, said = self.scan([(d, 99, False)])
        self.assertTrue(done['failed'])
        self.assertIn('did not let Ellis open it', said[0])


class Lookups(Base):
    def test_no_answer_is_not_remembered_as_clean(self):
        class R:
            stdout, returncode = '', 0
        state = {'vt': (429, None), 'mb': (200, {'query_status': 'hash_not_found'})}
        asked = collections.Counter()

        def answer(url, headers=None, data=None, timeout=8):
            k = 'vt' if 'virustotal' in url else 'mb' if 'abuse' in url else 'other'
            asked[k] += 1
            return state.get(k, (404, None))
        self.patch(E, 'http_json', answer)
        self.patch(E.subprocess, 'run', lambda *a, **k: R())
        s = dict(P.DEFAULTS, defender=False, prevalence=False, online=True, vt_key='x' * 64, mb_key='y' * 32)
        p = put(_env.work_dir('vt'), 'a.ps1', data=b'Write-Host "harmless 1"\n')

        def scan():
            asked.clear()
            r = list(E.scan_files([p], s))[0]
            return r.get('not_asked', False), r['details'].get('VirusTotal', ''), asked['vt'], r['known_malware']
        self.assertEqual(scan(), (True, 'not asked: its limit of requests is reached', 1, False))
        state['vt'] = (0, None)
        self.assertEqual(scan(), (True, 'could not be reached', 1, False))
        state['vt'], state['mb'] = (404, None), (200, {'query_status': 'unknown_auth_key'})
        self.assertEqual(scan(), (True, '', 1, False))
        state['mb'] = (200, {'query_status': 'hash_not_found'})
        state['vt'] = (200, {'data': {'attributes': {'last_analysis_stats': {'malicious': 60, 'harmless': 5}}}})
        self.assertEqual(scan()[2:], (1, True))
        state['vt'] = (404, None)
        put(p, data=b'Write-Host "harmless 2"\n')
        self.assertEqual(scan(), (False, '', 1, False))
        self.assertEqual(scan()[2], 0, 'an answer is remembered')


class Clock(Base):
    def test_seconds_since(self):
        def at(**k):
            return (datetime.datetime.now() + datetime.timedelta(**k)).isoformat(timespec='seconds')
        self.assertAlmostEqual(A.seconds_since(at(hours=-3)), 10800, delta=5)
        self.assertEqual(A.seconds_since(at(minutes=30)), 0)
        for bad in (at(days=365), None, '', 5, 'soon', '9999-12-31T00:00:00', '0001-01-01T00:00:00'):
            self.assertGreaterEqual(A.seconds_since(bad), 1e9, bad)

    def test_nothing_waits_for_a_date_that_was_wrong(self):
        c = self.core()
        ahead = datetime.datetime.now() + datetime.timedelta(days=365)
        rec = {'date': ahead.date().isoformat(), 'utc': ahead.strftime('%Y-%m-%dT%H:%M:%SZ'), 'tz': c.tz_key(), 'complete': True}
        c.state['weekly_history'] = [rec]
        w = c.weekly_status()
        self.assertEqual((w['locked'], w['due']), (False, True))
        c.state['weekly_history'] = [dict(rec, date=datetime.date.today().isoformat(),
                                          utc=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))]
        self.assertTrue(c.weekly_status()['locked'], 'one of today still counts')
        for name, value in (('quiet_now', False), ('battery_saver_on', False), ('connection_state', 'ok')):
            self.patch(P, name, return_value=value)
        up = self.patch(E, 'intel_update', return_value={'ok': True})
        c.update_check = mock.Mock(return_value={'ok': False})
        c.settings.update(mb_key='a' * 32, auto_intel=True, update_check='notify')
        self.patch(E, '_intel', {'meta': {'checked': ahead.isoformat(timespec='seconds')}})
        c.state['update_checked'] = ahead.isoformat(timespec='seconds')
        c._auto_intel()
        c._auto_update()
        self.assertEqual((up.call_count, c.update_check.call_count), (1, 1))

    def test_the_lists_are_fetched_although_their_date_is_ahead(self):
        put(E.INTEL_FILE, data=json.dumps({'meta': {'fetched_ts': time.time() + 1e8, 'threatfox_ts': time.time() + 1e8}}).encode())
        self.addCleanup(E.intel_reload)
        self.addCleanup(os.remove, E.INTEL_FILE)
        self.patch(E, '_fetch', side_effect=OSError('no network in this test'))
        days = self.patch(E, '_threatfox', return_value=({}, {}, {}, {}))
        self.assertFalse(E.intel_update('a' * 32).get('skipped'))
        self.assertEqual(days.call_args[0][1], 7)


class Checks(Base):
    def run_with(self, broken):
        def boom():
            raise OSError('no answer')
        self.patch(A, 'log_crash')
        self.patch(A, 'CHECKS', {k: (v[0], boom if i < broken else list) for i, (k, v) in enumerate(A.CHECKS.items())})
        c = self.core()
        c.ledger, c.refresh_defender = None, lambda: None
        self.patch(P, 'toast')
        r = c._routine_worker('daily', ['check'])
        return r['complete'], r['lines'][0]

    def test_a_system_check_that_did_not_run(self):
        done, line = self.run_with(len(A.CHECKS))
        self.assertFalse(done)
        self.assertNotIn('no serious findings', line)

    def test_one_part_that_did_not_run(self):
        done, line = self.run_with(1)
        self.assertTrue(done)
        self.assertRegex(line, r'no serious findings \(could not check: ')

    def test_an_answer_that_was_cut_short(self):
        for e in (http.client.IncompleteRead(b'x'), http.client.BadStatusLine('x')):
            self.patch(U, '_open', side_effect=e)
            self.assertFalse(U.check('1.0.0')['ok'])
            self.assertFalse(U.update_model({'model': {'sums': 'x', 'url': 'x'}}, _env.work_dir('m'), '')['ok'])
            self.assertRaises(U.UpdateError, U.download, {'setup': {'sums': 'x', 'url': 'x', 'name': 'x'}}, _env.work_dir('u'))

    def test_defender_that_is_off(self):
        now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        def state(av, other=()):
            d = {'mp': {'updated': now, 'age': 0, 'mode': 'Normal' if av else 'Not running', 'av': av, 'ver': '1'}, 'av3': list(other)}
            return next(i['state'] for i in T.device_items(d, 1, False, dict.fromkeys(('domain', 'private', 'public'), True))
                        if i['key'] == 'defender')
        self.assertEqual((state(True), state(False)), ('ok', 'bad'))
        with mock.patch.object(T, '_products', lambda x: [('Other Antivirus', True)] if x else []):
            self.assertEqual(state(False, ['x']), 'ok')


class Told(Base):
    def setUp(self):
        self.patch(P, 'log_event')
        self.toast, self.hist = self.patch(P, 'toast'), self.patch(P, 'history_add')
        self.patch(seal, 'ENABLED', True)
        seal.take_events()
        self.addCleanup(seal.take_events)

    def tell(self, visible):
        core = mock.Mock()
        core.window_visible.return_value = visible
        A.tell_outside_changes(core)
        return core.notice.call_count, self.toast.call_count, self.hist.call_count

    def test_a_change_is_told_while_the_window_is_hidden(self):
        self.assertEqual(self.tell(False), (0, 0, 0))
        seal.note(P.SETTINGS_FILE, 'settings')
        seal.note(E.ALLOW_FILE, None)
        self.assertEqual(self.tell(False), (2, 1, 2))
        self.assertIn('1 more', self.toast.call_args[0][1])
        self.toast.reset_mock()
        self.hist.reset_mock()
        seal.note(P.SETTINGS_FILE, 'settings')
        self.assertEqual(self.tell(True), (1, 0, 1))

    def test_threat_lists_changed_by_something_else(self):
        self.addCleanup(E.intel_reload)
        d = _env.work_dir('lists')
        p = os.path.join(d, 'intel.json')
        self.patch(E, 'INTEL_FILE', p)

        def write(**k):
            put(p, data=json.dumps(dict({'meta': {}, 'sha256': {'ab' * 32: '2099-01-01'}}, **k)).encode())
        write()
        E.intel_reload()
        self.assertEqual((len(E.INTEL_HASHES), seal.take_events()), (1, []), 'from before they were sealed')
        write(sha256={'cd' * 32: '2099-01-01', 'ef' * 32: '2099-01-01'})
        E.intel_reload()
        self.assertEqual(len(E.INTEL_HASHES), 0)
        (path, what), = seal.EVENTS
        self.assertTrue(what.startswith('lists|') and os.path.exists(what[6:]))
        self.assertEqual(self.tell(False), (1, 1, 1))

    def test_lists_that_are_open_elsewhere(self):
        p = os.path.join(_env.work_dir('lists-open'), 'intel.json')
        self.patch(E, 'INTEL_FILE', p)
        put(p, data=b'{}')
        self.patch(E.seal, 'read_own', side_effect=PermissionError(13, 'in use'))
        E.INTEL_HASHES.add('ab' * 32)
        self.addCleanup(E.INTEL_HASHES.discard, 'ab' * 32)
        E.intel_reload()
        self.assertIn('ab' * 32, E.INTEL_HASHES)
        self.assertIn('open', E.intel_update('a' * 32)['error'])

    def test_a_model_ellis_did_not_put_there(self):
        d = _env.work_dir('model')
        self.addCleanup(setattr, aegis, '_active', aegis._active)
        aegis._active = None
        blob = model_blob('2099-01-01')
        sha = hashlib.sha256(blob).hexdigest()
        p = os.path.join(d, 'aegis_model.json')
        put(p, data=blob)
        put(p + '.sha256', data=sha.encode())
        self.assertFalse(aegis.use_downloaded(d), 'planted beside a fitting .sha256')
        self.assertIsNone(aegis.install_model(blob, sha, d))
        aegis._active = None
        self.assertTrue(aegis.use_downloaded(d), 'the one Ellis installed')
        blob = model_blob('2099-02-01')
        put(p, data=blob)
        put(p + '.sha256', data=hashlib.sha256(blob).hexdigest().encode())
        aegis._active = None
        self.assertFalse(aegis.use_downloaded(d), 'changed later')
        self.assertEqual([w for _, w in seal.EVENTS], ['model'])


class TempCleanUp(unittest.TestCase):
    def test_a_document_edited_in_the_temporary_folder(self):
        d = _env.work_dir('temp')
        now = time.time()
        for name, days in (('letter.docx', 3), ('photo.jpg', 20), ('old.docx', 40), ('cache.bin', 3), ('new.bin', 0.5)):
            p = put(d, 'Temp1_x.zip', name)
            os.utime(p, (now - days * 86400,) * 2)
        os.utime(os.path.join(d, 'Temp1_x.zip'), (now - 50 * 86400,) * 2)
        with mock.patch.object(T, '_recent', lambda st, cutoff: st.st_mtime >= cutoff):      # these were created just now
            T.temp_delete(d)
        self.assertEqual(sorted(os.listdir(os.path.join(d, 'Temp1_x.zip'))), ['letter.docx', 'new.bin', 'photo.jpg'])


FAKES = r'''
$global:R = @{}
$global:MP = [pscustomobject]@{ PUAProtection=0; EnableNetworkProtection=0; MAPSReporting=0; SubmitSamplesConsent=0; CloudBlockLevel=0; CloudExtendedTimeout=0; ScanAvgCPULoadFactor=0; DisableBlockAtFirstSeen=$false; DisableBehaviorMonitoring=$false; DisableIOAVProtection=$false; DisableScriptScanning=$false; EnableControlledFolderAccess=0; AttackSurfaceReductionRules_Ids=@('01443614-cd74-433a-b99e-2ecdc07bfc25'); AttackSurfaceReductionRules_Actions=@(1) }
$global:MpFails = 0
function Fake-GetItemProperty($LiteralPath, $Name, $ErrorAction) { $k = "$LiteralPath|$Name"; if (-not $global:R.ContainsKey($k)) { throw 'no such value' }; [pscustomobject]@{ $Name = $global:R[$k] } }
function Fake-SetItemProperty($LiteralPath, $Name, $Value, $Type, $ErrorAction) { $global:R["$LiteralPath|$Name"] = $Value }
function Fake-RemoveItemProperty($LiteralPath, $Name, $ErrorAction) { $global:R.Remove("$LiteralPath|$Name") }
function Fake-TestPath($LiteralPath) { $true }
function Fake-NewItem { }
function Fake-GetItem { $null }
function Fake-RemoveItem($LiteralPath) { foreach ($k in @($global:R.Keys)) { if ($k -like "$LiteralPath|*") { $global:R.Remove($k) } } }
function Fake-GetMpPreference { if ($global:MpFails -gt 0) { $global:MpFails--; throw 'service not ready' }; $global:MP }
function Fake-SetMpPreference { param([Parameter(ValueFromRemainingArguments=$true)]$rest) Write-Host "SET $rest" }
function Fake-AddMpPreference($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions, $ErrorAction) { Write-Host "ADD $AttackSurfaceReductionRules_Ids" }
function Fake-RemoveMpPreference($AttackSurfaceReductionRules_Ids, $ErrorAction) { Write-Host "REMOVE $AttackSurfaceReductionRules_Ids" }
function Fake-StartSleep { }
function Fake-GetNetFirewallProfile { $null }
function Fake-SetNetFirewallProfile { }
function Fake-GetWindowsOptionalFeature { $null }
function Fake-DisableWindowsOptionalFeature { }
function Fake-SetProcessMitigation { }
'''


@unittest.skipUnless(sys.platform == 'win32', 'PowerShell')
class Hardening(unittest.TestCase):
    """The real scripts, with every command that reads or changes the PC replaced by a stand-in."""
    NAMES = ('Get-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty', 'Test-Path', 'New-Item', 'Remove-Item', 'Get-Item',
             'Get-MpPreference', 'Set-MpPreference', 'Add-MpPreference', 'Remove-MpPreference', 'Start-Sleep',
             'Get-NetFirewallProfile', 'Set-NetFirewallProfile', 'Get-WindowsOptionalFeature', 'Disable-WindowsOptionalFeature',
             'Set-ProcessMitigation')
    SMART = r'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer|SmartScreenEnabled'

    def script(self, text):
        for n in sorted(self.NAMES, key=len, reverse=True):
            text = re.sub(re.escape(n) + r'(?![A-Za-z])', 'Fake-' + n.replace('-', ''), text)
        text = re.sub(r'(?m)^if \(-not \(\[Security\.Principal.*$', '', text)
        self.assertNotRegex(text, r'(?i)(?<!Fake-)\b(Set|Add|Remove|New|Disable|Enable)-(Item|Mp|Net|Windows|Process)\w*')
        return text

    def run_ps(self, *parts):
        r = subprocess.run([V.powershell_exe(), '-NoProfile', '-NonInteractive', '-Command', '-'],
                           input=FAKES + '\n'.join('& {\n' + p + '\n}\n\n' for p in parts), capture_output=True, text=True, timeout=90,
                           creationflags=E.NOWIN)
        return r.stdout

    def test_stricter_settings_stay_and_come_back(self):
        d = _env.work_dir('harden')
        undo = self.script(H.build_undo_script(d))
        show = f"Write-Host ('SMART=' + $global:R['{self.SMART}'])"
        out = self.run_ps(f"$global:R['{self.SMART}'] = 'Block'", self.script(H.build_harden_script({'smartscreen': True}, d)), show)
        self.assertIn('SMART=Block', out)
        asr = self.script(H.build_harden_script({'asr': True}, d))
        out = self.run_ps('$global:MpFails = 1', asr)
        self.assertIn('ADD', out)
        self.assertNotIn('01443614', out, 'its owner had this rule on Block: it is not turned down to Warn')
        out = self.run_ps('$global:MpFails = 9', asr, self.script(H.build_harden_script({'defender': True, 'cfa': True}, d)))
        self.assertNotRegex(out, r'(?m)^(SET|ADD)')
        self.assertIn('Defender did not say what is set now', out)
        out = self.run_ps(self.script(H.build_harden_script({'defender': True}, d)), "Write-Host 'UNDO'", undo)
        self.assertRegex(out.partition('UNDO')[2], r'ScanAvgCPULoadFactor:? 0')
        self.assertNotIn('Ignored saved values', out)


if __name__ == '__main__':
    unittest.main()

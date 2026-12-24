# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Undo of Windows hardening, the clean-up of temporary files, the Wi-Fi check and app updates: places where Ellis said
that something was done, on or in use although it was not."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

from tests import _env
import elevate as V
import engine as E
import hardening as H
import syscheck as SC
import tools as T
from tests import test_review_results as RR

TOOLS_VIEW = os.path.join('native', 'EllisNative', 'Views', 'ToolsView.cs')
BUILD = r'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion|CurrentBuildNumber'
PPL = r'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL'
KEY = H.HARDEN_KEY + '|Backup'
OWN = '01443614-cd74-433a-b99e-2ecdc07bfc25'            # the one rule that is on in the stand-in Defender


def source(*p):
    with open(os.path.join(_env.ROOT, *p), encoding='utf-8') as f:
        return f.read().replace('\r\n', '\n')


def js_function(name):
    return re.search(r'^(?:async )?function %s\(.*?^\}$' % name, source('ui', 'app.js'), re.S | re.M).group(0)


@unittest.skipUnless(sys.platform == 'win32', 'PowerShell')
class Hardening(unittest.TestCase):
    """The real scripts with the stand-ins of test_review_results: nothing on this PC is read or changed."""
    script, NAMES = RR.Hardening.script, RR.Hardening.NAMES
    STOP = 'function global:Stop-G($n) { Write-Host "STOP=$n"; throw "stopped" }'       # ends one script, not all of them
    SAVED = f"Write-Host ('SAVED=' + $global:R['{KEY}'])"

    def setUp(self):
        self.dir = _env.work_dir('deep-harden')
        self.undo = self.script(H.build_undo_script(self.dir))

    def run_ps(self, *parts):
        return RR.Hardening.run_ps(self, self.STOP, *parts)

    def harden(self, *items):
        return self.script(H.build_harden_script(dict.fromkeys(items, True), self.dir))

    def saved(self, out):
        return [json.loads(x) if x else None for x in re.findall(r'(?m)^SAVED=(.*?)\r?$', out)]

    def test_undo_while_defender_does_not_answer(self):
        for items in (('asr',), ('asr', 'defender')):
            out = self.run_ps(self.harden(*items), '$global:MpFails = 9', "Write-Host 'FIRST'", self.undo, self.SAVED,
                              '$global:MpFails = 0; $global:MP.AttackSurfaceReductionRules_Ids = @(' +
                              ','.join(V.ps_quote(i) for i, a, l in H.ASR_RECOMMENDED) + ')', "Write-Host 'SECOND'", self.undo, self.SAVED)
            first, _, second = out.partition('FIRST')[2].partition('SECOND')
            self.assertIn('Undo did not finish', first)
            self.assertIn('STOP=4', first)
            self.assertNotIn('Previous settings restored', first)
            self.assertEqual(first.count('Defender did not say'), 1)
            kept, gone = self.saved(out)
            self.assertEqual(list(kept['asr'].values()).count(-1), len(H.ASR_RECOMMENDED) - 1)
            self.assertEqual(second.count('REMOVE '), len(H.ASR_RECOMMENDED) - 1)
            self.assertNotIn('REMOVE ' + OWN, second)
            self.assertIn('Previous settings restored', second)
            self.assertIsNone(gone)

    def test_undo_waits_for_defender_and_finishes(self):
        rule = H.ASR_RECOMMENDED[0][0]
        out = self.run_ps(self.harden('asr'), f"$global:MpFails = 2; $global:MP.AttackSurfaceReductionRules_Ids = @('{rule}')", self.undo)
        self.assertIn('REMOVE ' + rule, out)
        self.assertIn('Previous settings restored', out)
        for none in ('@()', '$null'):                       # "no rules are on" is an answer too
            out = self.run_ps(self.harden('asr'), f'$global:MP.AttackSurfaceReductionRules_Ids = {none}', self.undo)
            self.assertIn('Previous settings restored', out)
        out = self.run_ps(self.harden('smartscreen'), '$global:MpFails = 9', self.undo)      # no rules to undo: no answer needed
        self.assertIn('Previous settings restored', out)

    def test_rules_are_not_saved_as_unset_without_an_answer(self):
        out = self.run_ps('$global:MpFails = 9', self.harden('asr'), self.SAVED, '$global:MpFails = 0', self.harden('asr'), self.SAVED)
        nothing, real = self.saved(out)
        self.assertIsNone(nothing, 'an empty backup would offer an Undo with nothing in it')
        self.assertEqual((real['asr'][OWN], len(real['asr'])), (1, len(H.ASR_RECOMMENDED)))
        out = self.run_ps('$global:MpFails = 9', self.harden('asr', 'smartscreen'), self.SAVED)
        (part,) = self.saved(out)
        self.assertEqual((part['asr'], list(part['s'])), ({}, ['reg.smartscreen']))

    def test_lsa_protection_needs_a_windows_that_uses_it(self):
        show = f"Write-Host ('PPL=' + $global:R['{PPL}'])"
        for build, value, said in (('19045', '', 'could not be applied'), ('22000', '', 'needs Windows 11 22H2'), ('22621', '2', 'Done.'),
                                   ('26200', '2', 'Done.')):
            out = self.run_ps(f"$global:R['{BUILD}'] = '{build}'", self.harden('lsa'), show)
            self.assertRegex(out, r'(?m)^PPL=%s\r?$' % value, build)
            self.assertIn(said, out, build)
        out = self.run_ps(f"$global:R['{BUILD}'] = '19045'; $global:R['{PPL}'] = 1", self.harden('lsa'), show)
        self.assertIn('already stricter', out)
        self.assertIn('Done.', out)


class Check(unittest.TestCase):
    def lsa(self, build, value):
        def reg(root, path, name, default=None):
            return {'RunAsPPL': value, 'CurrentBuildNumber': build}.get(name, default)
        with mock.patch.object(SC, 'reg_get', reg), mock.patch.object(E, 'run_ps_file', return_value='{}'):
            (f,) = [x for x in SC.posture()[1] if re.search('Local Security Authority protection is|LSA protection', x['title'])]
        return f['level']

    @unittest.skipUnless(sys.platform == 'win32', 'the registry')
    def test_lsa_protection_that_this_windows_ignores(self):
        got = {(b, v): self.lsa(b, v) for b in ('19045', '22000', '22621', '26200') for v in (0, 1, 2)}
        self.assertEqual({k for k, v in got.items() if v == 'ok'},
                         {(b, 1) for b in ('19045', '22000', '22621', '26200')} | {('22621', 2), ('26200', 2)})


class Updates(unittest.TestCase):
    def tools(self):
        ev = []
        t = T.Tools(lambda type, **k: ev.append((type, k)), _env.work_dir('winget'))
        for name, i in (('Good', 'Pub.Good'), ('Other', 'Pub.Other'), ('Long', 'Some.Very.Long.Id\u2026')):
            t.last_updates[i.lower()] = {'name': name, 'id': i, 'current': '1', 'available': '2', 'source': 'winget'}
        return t, ev

    def test_one_shortened_id_does_not_stop_the_others(self):
        t, ev = self.tools()
        with mock.patch.object(T, 'find_winget', return_value='winget'), \
                mock.patch.object(T, 'run_hidden', return_value=(0, b'Successfully installed\n', b'')) as run:
            r = t.updates_install(['Pub.Good', 'Some.Very.Long.Id\u2026', 'Pub.Other'])
            self.assertEqual(r, {'ok': True, 'count': 2})
            end = time.time() + 20
            while not (ev and ev[-1][0] == 'updates_done') and time.time() < end:
                time.sleep(0.01)
        self.assertEqual([c[0][0][3] for c in run.call_args_list], ['Pub.Good', 'Pub.Other'])
        self.assertEqual((ev[-1][1]['done'], ev[-1][1]['failed']), (2, 1))
        (said,) = [k['message'] for n, k in ev if n == 'update_progress' and k['state'] == 'failed']
        self.assertIn('by hand', said)

    def test_what_is_still_refused(self):
        t, ev = self.tools()
        with mock.patch.object(T, 'find_winget', return_value='winget'), mock.patch.object(T, 'run_hidden') as run:
            r = t.updates_install(['Some.Very.Long.Id\u2026'])
            self.assertFalse(r['ok'])
            self.assertIn('Long', r['error'])
            self.assertNotIn('scan again', r['error'])
            self.assertIn('scan again', t.updates_install(['Pub.Good', 'Never.Listed'])['error'])
        run.assert_not_called()
        self.assertEqual(ev, [])

    @unittest.skipUnless(sys.platform == 'win32', 'PowerShell')
    def test_the_last_windows_update(self):
        rows = [('2026-12-23', 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.2)', 1, 2),
                ('2026-12-22', 'Update for Microsoft Defender Antivirus antimalware platform - KB4052623', 1, 2),
                ('2026-12-21', 'Windows Malicious Software Removal Tool x64 - v5.1 (KB890830)', 1, 2),
                ('2026-12-20', '9NBLGGH4NNS1-Microsoft.DesktopAppInstaller', 1, 2),
                ('2026-12-19', 'Example Corp. - Net - 12.0.1.2', 1, 2),
                ('2026-12-18', '2026-12 Cumulative Update for Windows 11 (KB5000003)', 1, 4),           # failed
                ('2026-12-17', '2026-12 Cumulative Update for Windows 11 (KB5000003)', 2, 2),           # removed
                ('2026-10-09', '2026-10 Kumulatives Update (KB5000002)', 1, 2),
                ('2026-09-09', '2026-09 Kumulatives Update (KB5000001)', 1, 2)]

        def newest(rows):
            text = T.WU_PICK_PS + '\n$rows = @(' + ', '.join(
                f"[pscustomobject]@{{ Date = [datetime]'{d}'; Title = '{t}'; Operation = {o}; ResultCode = {c} }}" for d, t, o, c in rows
            ) + ")\n$e = Get-GLastUpdate $rows\nWrite-Output ('LAST=' + $(if ($e) { $e.Date.ToString('yyyy-MM-dd') }))"
            return re.search(r'LAST=(\S*)', T.run_ps(text, 60)[1]).group(1)
        self.assertEqual(newest(rows), '2026-10-09')
        self.assertEqual(newest([('2026-11-01', 'Windows 11, version 25H2', 1, 2)] + rows), '2026-11-01')
        self.assertEqual(newest(rows[:7]), '')
        self.assertIn(T.WU_PICK_PS, T.DEVICE_PS)
        self.assertNotIn('.LastInstallationSuccessDate', T.DEVICE_PS)


class Wifi(unittest.TestCase):
    GERMAN = ('Es ist 1 Schnittstelle auf dem System vorhanden:\n\n    Name                   : WLAN\n    Beschreibung           : Adapter\n'
              '    Status                 : Verbunden\n    SSID                   : Cafe\n    Authentifizierung      : Offen\n'
              '    Verschl\u00fcsselung         : Keine\n')

    def test_an_answer_ellis_cannot_read(self):
        r = T.wifi_verdict(self.GERMAN)
        self.assertEqual((r['state'], r['level']), ('unknown', 'unknown'))
        self.assertIn('Could not read the Wi-Fi state', r['detail'])

    def test_english_answers_stay(self):
        off = T.wifi_verdict('    Name : Wi-Fi\n    State : disconnected\n    Radio status : Hardware On\n        Software Off\n')
        self.assertEqual((off['connected'], off['state']), (False, 'disconnected'))
        self.assertIn('Wi-Fi is not connected', off['detail'])
        two = T.wifi_verdict('    Name : A\n    State : disconnected\n\n    Name : B\n    State : connected\n    SSID : Home\n'
                             '    Authentication : WPA2-Personal\n    Cipher : CCMP\n')
        self.assertEqual((two['connected'], two['level']), (True, 'ok'))


class TempFiles(unittest.TestCase):
    def old(self, root, *parts, data=b'x', days=3):
        p = os.path.join(root, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(data)
        while _env.TMP in p and p != root:
            os.utime(p, (time.time() - days * 86400,) * 2)
            p = os.path.dirname(p)

    def clean(self, root):
        with mock.patch.object(T, '_recent', lambda st, cutoff: st.st_mtime >= cutoff):         # these were created just now
            return T.temp_delete(root)

    def left(self, root):
        return sorted(n for _, _, names in os.walk(root) for n in names)

    @unittest.skipUnless(sys.platform == 'win32', 'Windows deletes them')
    def test_personal_files_stay_for_30_days(self):
        d = _env.work_dir('deep-temp')
        keep = ['budget.xlsm', 'form.docm', 'mail.eml', 'scan.tif', 'photo.webp', 'raw.CR2', 'leaflet.pub', 'notes.one', 'voice.wav',
                'film.mkv', 'plan.dwg', 'data.accdb', 'letter.pages', 'letter.docx', 'form.ott', 'logo.cdr', 'page.mht']
        for n in keep:
            self.old(d, 'Temp1_mail.zip', n)
            self.old(d, 'older', 'old-' + n, days=31)
        for n in ('cache.dat', 'a.tmp', 'b.bin', 'c.db', 'setup.exe', 'noending'):
            self.old(d, 'junk', n)
        self.clean(d)
        self.assertEqual(self.left(d), sorted(keep))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows holds libraries that are loaded')
    def test_a_program_running_from_the_folder(self):
        import ctypes
        d = _env.work_dir('deep-mei')
        lib = os.path.join(sys.base_prefix, 'DLLs', '_queue.pyd')
        if not os.path.isfile(lib):
            self.skipTest('no small library to load')
        with open(lib, 'rb') as f:
            blob = f.read()
        for top in ('_MEI1', '_MEI2'):
            self.old(d, top, 'inner', '_queue.pyd', data=blob)
            self.old(d, top, 'certs.dat')
        k = ctypes.WinDLL('kernel32')
        k.LoadLibraryW.restype, k.LoadLibraryW.argtypes, k.FreeLibrary.argtypes = ctypes.c_void_p, [ctypes.c_wchar_p], [ctypes.c_void_p]
        h = k.LoadLibraryW(os.path.join(d, '_MEI1', 'inner', '_queue.pyd'))
        if not h:
            self.skipTest('this PC does not load a copied library')
        try:
            r = self.clean(d)
            self.assertEqual(os.listdir(d), ['_MEI1'])
            self.assertEqual(self.left(d), ['_queue.pyd', 'certs.dat'])
            self.assertEqual((r['deleted'], r['skipped']), (2, 1))
        finally:
            k.FreeLibrary(h)
        self.clean(d)
        self.assertEqual(os.listdir(d), [], 'once it has ended, everything goes')


class Windows(unittest.TestCase):
    """What the two windows make of the engine's answers. The web window's functions are run; the native ones are read."""
    STUBS = '''
const S = { updProg: {}, updRun: new Set(), updSel: new Set(), updInstalling: false, updScanning: false };
const said = [], calls = [], els = {}, noop = () => {};
const node = (kids) => ({ kids, replaceChildren(...k) { this.kids = k.filter(Boolean); }, append(...k) { this.kids.push(...k); }, setAttribute: noop });
const $ = (id) => (els[id] = els[id] || node([]));
const h = (tag, a, ...kids) => node(kids.flat().filter((x) => x != null));
const text = (x) => typeof x === 'string' ? x : x.kids.map(text).join(' ');
const chipEl = (s, w) => h('chip', null, '[' + s + '/' + (w || '') + ']');
const notice = (level, t) => said.push(level + ': ' + t), mark = noop, paintUpd = noop, buildUpdRows = noop;
const num = String, human = (n) => n + ' B', plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's'), fmtWhen = String;
const updItems = () => S.upd ? S.upd.items : [], isOk = (r) => !!r && r.ok !== false, errText = (r) => r.error;
const updPending = () => updItems().filter((it) => !(S.updProg[it.id] && S.updProg[it.id].state === 'done'));
const devPage = noop, openSettings = noop;
let sheet = null, answers = {};
const confirmSheet = async (s) => { sheet = s; return true; };
const call = async (...a) => { calls.push(a); return answers[a[0]] || { ok: true }; };
'''

    def js(self, names, body):
        path = os.path.join(_env.work_dir('js'), 't.js')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(self.STUBS + '\n'.join(js_function(n) for n in names)
                    + '\n(async () => { const out = await (async () => {' + body + '})(); console.log(JSON.stringify(out)); })();\n')
        r = subprocess.run(['node', path], capture_output=True, text=True, encoding='utf-8', timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_wifi_chip(self):
        cases = [dict(T.wifi_verdict(Wifi.GERMAN))]
        for auth, cipher in (('Open', 'None'), ('WPA2-Personal', 'CCMP'), ('WPA-Personal', 'TKIP')):
            cases.append(T.wifi_verdict(f'    Name : a\n    State : connected\n    SSID : x\n    Authentication : {auth}\n    Cipher : {cipher}\n'))
        cases += [T.wifi_verdict('    Name : a\n    State : disconnected\n'), T.wifi_verdict('There is no wireless interface on the system.')]
        got = self.js(['renderWifi'], 'return %s.map((w) => { S.wifi = w; renderWifi(); return text(els["wifi-out"].kids[0]); });' % json.dumps(cases))
        self.assertEqual(got, ['[unknown/Unknown]', '[bad/Unsafe]', '[ok/Encrypted]', '[warn/Weak]', '[unknown/Not on Wi-Fi]', '[unknown/Not on Wi-Fi]'])

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_only_this_run_is_counted(self):
        got = self.js(['updInstallFlow', 'onUpdateProgress', 'onUpdatesDone', 'renderUpdates'], '''
          S.upd = { items: ['a', 'b'].map((id) => ({ id, name: id, current: '1', available: '2' })), when: '', winget: true, error: '' };
          await updInstallFlow(['a']);
          onUpdateProgress({ id: 'a', state: 'done' });
          onUpdatesDone({ done: 1, failed: 0 });
          await updInstallFlow(['b']);
          const status = text(els['upd-status']);
          onUpdateProgress({ id: 'b', state: 'failed', message: 'x' });
          onUpdatesDone({});
          return { said, status, pending: updPending().map((x) => x.id) };''')
        self.assertIn('Updating 1 of 1.', got['status'])
        self.assertEqual(got['said'], ['low: Updated 1 app.', 'medium: No apps were updated. 1 update failed; the list says why.'])
        self.assertEqual(got['pending'], ['b'])

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_check_again_asks_again(self):
        got = self.js(['loadDevice', 'renderDevice'], '''
          answers.device_security = { ok: true, items: [], warning: 'Some checks could not run.' };
          await loadDevice(); await loadDevice(true);
          return [calls, text(els['dev-list'])];''')
        self.assertEqual(got[0], [['device_security'], ['device_security', True]])
        self.assertIn('Some checks could not run.', got[1])
        self.assertIn("$('dev-check').addEventListener('click', () => loadDevice(true))", source('ui', 'app.js'))

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_the_clean_up_promises_what_it_does(self):
        got = self.js(['tempCleanFlow'], '''
          globalThis.loadTemp = globalThis.renderTemp = noop;
          S.temp = { ok: true, bytes: 700, files: 7 };
          answers.temp_clean = { ok: true, freed: 0, skipped: 7 };
          await tempCleanFlow();
          return [sheet.title, sheet.ok, sheet.body.map(text).join(' '), said[0]];''')
        self.assertEqual(got[:2], ['Delete up to 700 B of temporary files?', 'Delete up to 700 B'])
        self.assertIn('at least a day old and not in use', got[2])
        self.assertIn('stay for 30 days', got[2])
        self.assertEqual(got[3], 'low: Freed 0 B. 7 items were left: recent, personal or in use.')

    def test_the_native_window(self):
        cs = source(TOOLS_VIEW)
        self.assertIn('var s0 = J.Str(w, "level");', cs)
        self.assertIn('unread ? "Unknown" : "Not on Wi-Fi"', cs)
        self.assertIn('case "updates_done": OnUpdatesDone(ev); break;', cs)
        self.assertNotIn('_updProg.Values', cs)
        self.assertNotIn('" in use "', cs)
        self.assertIn('"Delete up to " + size', cs)
        for text in (cs, source('ui', 'index.html')):
            self.assertIn('only files that are at least a day old and not in use', text)


if __name__ == '__main__':
    unittest.main()

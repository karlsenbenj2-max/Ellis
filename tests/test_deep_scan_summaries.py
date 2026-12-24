# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What a finished, stopped or failed scan says: the engine's own result, the lines of the daily and weekly check, and
the texts of both windows. Several of them claimed more than the scan had done."""
import json
import os
import shutil
import subprocess
import threading
import time
import unittest
from unittest import mock

from tests import _env
import app as A
import engine as E
import protect as P
from tests.test_native_window import dotnet
from tests.test_review_results import Base, put

CLEAN = {'critical': 0, 'high': 0, 'medium': 0, 'low': 3}


def read(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class ScanBase(Base):
    def setUp(self):
        self.patch(P, 'history_add')
        self.patch(A, 'log_crash')

    def finish(self, c, start, **settings):
        """Starts a scan, waits for its end, and returns the scan_done event and the notices."""
        with mock.patch.dict(c.settings, dict({'defender': False, 'online': False, 'auto_quarantine': False}, **settings)):
            self.assertTrue(start()['ok'])
            end = time.time() + 30
            while not any(t == 'scan_done' for t, _ in c.events) and time.time() < end:
                time.sleep(0.02)
        done = [e for t, e in c.events if t == 'scan_done']
        self.assertEqual(len(done), 1)
        for k in ('files', 'scanned', 'stopped', 'failed', 'errors', 'folders_unread', 'counts'):       # what Home shows later
            self.assertEqual(c.state['last_scan'][k], done[0][k], k)
        return done[0], [e['text'] for t, e in c.events if t == 'notice']


class PickedFiles(ScanBase):
    def scan(self, p, moved=True, **result):
        real = E.scan_files

        def known(files, *a, **k):
            for r in real(files, *a, **k):
                r.update(result)
                yield r

        def quarantine(path, r):
            os.remove(path)
            return True, {}
        self.patch(E, 'scan_files', known)
        self.patch(P, 'should_auto_quarantine', lambda r, s: moved)
        self.patch(P, 'quarantine', quarantine)
        c = self.core()
        return self.finish(c, lambda: c.start_scan_targets([(p, 1, False)], 'x', 'files'))

    def test_a_file_the_scan_quarantined_was_checked(self):
        for name in ('a.bat', 'b.bat.'):                    # (the second is only opened by its \\?\ path)
            with self.subTest(name):
                p = os.path.join(_env.work_dir('moved'), name)
                if name.endswith('.'):
                    if os.name != 'nt':
                        continue
                    with open('\\\\?\\' + p, 'wb') as f:
                        f.write(b'@echo off\r\necho harmless\r\n')
                    p = '\\\\?\\' + p
                else:
                    put(p)
                done, said = self.scan(p, level='critical', known_malware=True)
                self.assertFalse(os.path.lexists(p))
                self.assertEqual((done['failed'], done['scanned'], done['counts']['critical']), (False, 1, 1))
                self.assertEqual([x for x in said if 'was not checked' in x], [])

    def test_a_file_that_vanished_before_it_was_read_was_not(self):
        p = os.path.join(_env.work_dir('vanished'), 'a.bat')
        done, said = self.scan(p, moved=False)
        self.assertTrue(done['failed'])
        self.assertIn('not there any more', said[0])
        p = put(_env.work_dir('unread'), 'a.bat')
        real = E.analyze_file

        def gone(path, ctx=None):
            os.remove(path)
            return real(path, ctx)
        self.patch(E, 'analyze_file', gone)
        done, said = self.scan(p, moved=False)
        self.assertTrue(done['failed'])
        self.assertIn('not there any more', said[0])


class WholeScans(ScanBase):
    """The threat scan's stages and the full scan's drives really reach the scanner."""

    def scan(self, kind, programs=None, startup=None, quick=None, drives=None):
        seen, real = [], E.scan_files

        def record(files, *a, **k):
            files = list(files)
            seen.extend(files)
            return real(files, *a, **k)

        def give(x):
            def f(*a):
                if isinstance(x, Exception):
                    raise x
                return x or []
            return f
        self.patch(E, 'scan_files', record)
        self.patch(A, 'reload_iocs', lambda: 0)
        self.patch(A, 'running_program_paths', give(programs))
        self.patch(A, 'startup_target_paths', give(startup))
        self.patch(A, 'quick_targets', give(quick))
        self.patch(A, 'drives', give(drives))
        c = self.core()
        done, said = self.finish(c, lambda: c.start_scan(kind))
        return done, said, sorted(seen)

    def test_the_threat_scan_checks_every_stage_once(self):
        d, other = _env.work_dir('threat'), _env.work_dir('elsewhere')
        a, b, f, twice = put(other, 'p.bat'), put(other, 's.bat'), put(d, 'f.bat'), put(d, 'twice.bat')
        done, said, seen = self.scan('threat', [a, twice], [b, twice], [(d, 5, False)])
        self.assertEqual(seen, sorted([a, b, f, twice]))
        self.assertEqual((done['files'], done['scanned'], done['failed'], said), (4, 4, False, []))

    def test_a_stage_that_broke_is_a_failed_scan(self):
        d = _env.work_dir('broken')
        f = put(d, 'f.bat')
        done, said, seen = self.scan('threat', [], OSError('x'), [(d, 5, False)])
        self.assertEqual(seen, [f])
        self.assertTrue(done['failed'])
        self.assertIn('was not checked', said[0])

    def test_the_full_scan_reads_every_drive(self):
        d, e = _env.work_dir('drive'), _env.work_dir('drive')
        want = [put(d, 'x', 'a.bat'), put(e, 'b.bat')]
        done, said, seen = self.scan('full', drives=[d, e])
        self.assertEqual(seen, sorted(want))
        self.assertEqual((done['files'], done['scanned'], done['failed'], said), (2, 2, False, []))

    def test_a_full_scan_without_a_drive_did_not_check_anything(self):
        done, said, seen = self.scan('full')
        self.assertEqual((seen, done['failed']), ([], True))
        self.assertIn('Nothing was checked', said[0])

    def test_a_folder_two_targets_meet_counts_once(self):
        d = _env.work_dir('closed')
        inner = os.path.dirname(put(d, 'inner', 'a.bat'))
        put(d, 'b.bat')
        real = os.scandir

        def scandir(p='.'):
            if str(p) == inner:
                raise PermissionError(13, 'Access is denied', p)
            return real(p)
        self.patch(os, 'scandir', scandir)
        done, _, _ = self.scan('quick', quick=[(d, 3, False), (d, 9, True)])
        self.assertEqual((done['files'], done['folders_unread'], done['failed']), (1, 1, False))

    def test_a_stopped_scan_tells_how_far_it_came(self):
        d = _env.work_dir('stop')
        for i in range(12):
            put(d, f'{i}.bat')
        real = E.analyze_file
        c = self.core()

        def stop_at_third(path, ctx=None, n=[0]):
            n[0] += 1
            if n[0] == 3:
                c.stop_scan()
            return real(path, ctx)
        self.patch(E, 'analyze_file', stop_at_third)
        done, _ = self.finish(c, lambda: c.start_scan_targets([(d, 9, False)], 'x'))
        self.assertEqual((done['files'], done['scanned'], done['stopped']), (12, 3, True))


class QuickTargets(Base):
    def test_unpacked_folders_are_followed_down(self):
        home = _env.work_dir('home')
        want = []
        for top in ('Downloads', 'Desktop'):
            want.append(put(home, top, 'app-1.0', 'app', 'bin', 'x.exe'))
            want.append(put(home, top, 'note.txt'))
            want.append(put(home, top, *'abcdefgh', 'deep.exe'))
            put(home, top, 'a', 'b', 'c', 'note.txt')                   # not a type that can carry an attack
            put(home, top, *'abcdefghi', 'deeper.exe')
            put(home, top, 'node_modules', 'a', 'b', 'x.exe')
        self.patch(E, 'HOME', home)
        self.patch(A.S, 'startup_dirs', lambda: [])
        with mock.patch.dict(os.environ, {k: '' for k in ('LOCALAPPDATA', 'APPDATA', 'TEMP', 'OneDrive')}):
            targets = A.quick_targets({})
        got = list(A.gather([t for t in targets if t[0].startswith(home)]))
        self.assertEqual(sorted(got), sorted(want))
        self.assertEqual(len(set(got)), len(got))


class Routines(ScanBase):
    def routine(self, last, key='threat', busy=False, stored=None, kind='daily'):
        """The record of a daily check whose scan ends with the result `last`; busy: it is still running at the limit."""
        c = self.core()
        c.ledger = None
        c.settings = dict(c.settings, notify=False)
        c.state.pop('daily_history', None)
        c.state.pop('weekly_history', None)
        c.state['last_scan'] = stored

        def start(k, *a):
            c.scan_busy = busy
            if not busy:
                c.state['last_scan'] = last
            return {'ok': True}
        c.start_scan = start
        if busy:
            c._daily_wait_until = lambda *a: None
        c._routine_worker(kind, [key])
        return c.state[f'{kind}_history'][-1]

    OLD = {'when': '2026-01-01T10:00:00', 'files': 1, 'scanned': 1, 'counts': dict(CLEAN, high=2), 'label': 'x',
           'stopped': False, 'failed': False, 'errors': 0, 'folders_unread': 0}

    def test_the_result_of_an_earlier_scan_is_not_todays(self):
        for old in (self.OLD, dict(self.OLD, counts=CLEAN), None):
            with self.subTest(old=old):
                rec = self.routine(None, busy=True, stored=old)
                self.assertEqual((rec['lines'], rec['complete'], rec['problems']), (['Threat scan: did not finish'], False, 0))

    def test_another_scan_right_after_it_changes_nothing(self):
        c = self.core()
        c.ledger = None
        c.state['last_scan'] = self.OLD

        def start(k, *a):                               # this scan has ended, and the user has started the next one
            c.state['last_scan'] = dict(self.OLD, counts=CLEAN)
            c.scan_busy = True
            return {'ok': True}
        c.start_scan = start
        with mock.patch.object(A.time, 'sleep', side_effect=AssertionError('it waited for the other scan')):
            c._routine_worker('daily', ['threat'])
        rec = c.state['daily_history'][-1]
        self.assertEqual((rec['lines'], rec['complete']), (['Threat scan: nothing risky'], True))

    def test_folders_that_stayed_closed_are_named(self):
        for n, words in ((0, ''), (1, ', 1 folder could not be opened'), (1234, ', 1,234 folders could not be opened')):
            rec = self.routine(dict(self.OLD, counts=CLEAN, folders_unread=n), 'full', kind='weekly')
            self.assertEqual((rec['lines'], rec['complete']), (['Full scan: nothing risky' + words], True))

    def test_a_scan_that_was_cut_short(self):
        new = dict(self.OLD, counts=CLEAN, files=500)
        for change, line in (({'stopped': True, 'scanned': 5}, 'nothing risky in what was checked (stopped early)'),
                             ({'stopped': True, 'scanned': 0}, 'nothing was checked (stopped early)'),
                             ({'failed': True, 'scanned': 5}, 'nothing risky in what was checked (did not finish: scanner error)')):
            rec = self.routine(dict(new, **change), stored=self.OLD)
            self.assertEqual((rec['lines'], rec['complete']), (['Threat scan: ' + line], False))

    def test_time_asleep_is_not_waiting_time(self):
        c = self.core()
        c.quitting = False
        clock, asked = [1e9], [0]

        def sleep(s):
            clock[0] += 10 * 3600                       # the PC slept for ten hours in the meantime
        fake = mock.Mock(wraps=time, time=lambda: clock[0], sleep=sleep)

        def done():
            asked[0] += 1
            return asked[0] > 5
        self.patch(A, 'time', fake)
        c._daily_wait_until(done, 60)
        self.assertEqual(asked[0], 6)
        asked[0] = -1000
        c._daily_wait_until(done, 60)                   # but there is still an end to it
        self.assertEqual(asked[0], -1000 + 61)


# One result, the line on the Scan page, and what the Home page says about the last scan. Both windows use these words.
TEXTS = [
    ({'files': 900, 'scanned': 900, 'seconds': 12, 'counts': CLEAN},
     'Full scan finished in 12 s: 900 files checked. Nothing risky found.', '900 files · nothing risky found', 'Nothing risky found'),
    ({'files': 900, 'scanned': 900, 'seconds': 180, 'counts': CLEAN, 'errors': 1, 'folders_unread': 7},
     'Full scan finished in 3 min: 900 files checked. Nothing risky found. 1 file could not be scanned. 7 folders could not be opened.',
     '900 files · nothing risky found · 1 file could not be scanned · 7 folders could not be opened', 'Nothing risky found'),
    ({'files': 52000, 'scanned': 120, 'stopped': True, 'counts': CLEAN},
     'Full scan stopped after 120 of the 52,000 files it had listed. Nothing risky in what was checked.',
     '120 files (stopped early) · nothing risky in what was checked', 'Nothing risky in what was checked'),
    ({'files': 12000, 'scanned': 0, 'stopped': True, 'counts': {}},
     'Full scan stopped before any file was checked.',
     '0 files (stopped early) · nothing was checked', 'Nothing was checked'),
    ({'files': 800, 'scanned': 5, 'failed': True, 'counts': dict(CLEAN, high=2), 'folders_unread': 1},
     'Full scan did not finish (scanner error) after 5 of the 800 files it had listed. 2 high. 1 folder could not be opened.',
     '5 files (did not finish: scanner error) · 2 high · 1 folder could not be opened', 'Nothing risky in what was checked'),
    ({'files': 0, 'scanned': 0, 'failed': True, 'counts': {'high': 2}, 'errors': 1},
     'Full scan did not finish (scanner error) before any file was checked. 2 high. 1 file could not be scanned.',
     '0 files (did not finish: scanner error) · 2 high · 1 file could not be scanned', 'Nothing was checked'),
    # every file is only online: none was opened
    ({'files': 0, 'scanned': 0, 'seconds': 1, 'counts': dict(CLEAN, low=0), 'errors': 5},
     'Full scan finished in 1 s: 0 files checked. Nothing was checked. 5 files could not be scanned.',
     '0 files · nothing was checked · 5 files could not be scanned', 'Nothing was checked'),
    # an empty folder
    ({'files': 0, 'scanned': 0, 'seconds': 1, 'counts': dict(CLEAN, low=0), 'errors': 0},
     'Full scan finished in 1 s: 0 files checked. Nothing risky found.', '0 files · nothing risky found', 'Nothing risky found'),
    # an older record: no "scanned"
    ({'files': 40, 'failed': True, 'counts': CLEAN},
     'Full scan did not finish (scanner error) after 40 files. Nothing risky in what was checked.',
     '40 files (did not finish: scanner error) · nothing risky in what was checked', 'Nothing risky in what was checked'),
]
WANT = [list(t[1:]) for t in TEXTS]


def run_node(js):
    d = _env.work_dir('node')
    with open(os.path.join(d, 't.js'), 'w', encoding='utf-8') as f:
        f.write(js)
    p = subprocess.run([shutil.which('node'), os.path.join(d, 't.js')], capture_output=True, text=True, encoding='utf-8', timeout=60)
    if p.returncode:
        raise AssertionError(p.stderr[-2000:])
    return json.loads(p.stdout)


@unittest.skipUnless(shutil.which('node'), 'needs Node.js')
class WebWindow(unittest.TestCase):
    def test_the_texts(self):
        js, out = read('ui', 'app.js'), []
        for start in ('const nf =', 'const num =', 'const plural ='):
            out.append(js[js.index(start):].split('\n', 1)[0])
        for name in ('countLine', 'scanReached', 'scanNothing', 'scanDoneText', 'lastScanText'):
            i = js.index(f'\nfunction {name}(')
            out.append(js[i:js.index('\n}\n', i) + 3])
        out.append('const cases = ' + json.dumps([t[0] for t in TEXTS]) + ';')
        out.append("console.log(JSON.stringify(cases.map((d) => [scanDoneText('Full scan', d), lastScanText(d), scanNothing(d)])));")
        self.assertEqual(run_node('\n'.join(out)), WANT)

    # A page stand-in: every element accepts everything and remembers its text.
    PAGE = '''
const el = () => { const e = { style: { setProperty() {} }, dataset: {}, children: [], classList: { toggle() {}, add() {}, remove() {} },
  hidden: false, words: '', get textContent() { return e.words; }, set textContent(t) { e.words = t; e.children.length = 0; }, append(...k) { e.children.push(...k); e.lastChild = k[k.length - 1]; },
  appendChild(k) { e.children.push(k); }, addEventListener() {}, setAttribute() {}, parts: {},
  querySelector(s) { return e.parts[s] = e.parts[s] || el(); }, querySelectorAll() {
    return [...e.innerHTML.matchAll(/data-sv="([a-zA-Z-]+)"/g)].map((m) => { const k = e.parts[m[1]] = el(); k.dataset.sv = m[1]; return k; }); },
  getContext() { return ctx; } }; return e; };
const ctx = new Proxy({}, { get: () => () => {}, set: () => true });
globalThis.window = globalThis;
globalThis.document = { hidden: true, createElement: el, addEventListener() {}, removeEventListener() {} };
globalThis.addEventListener = () => {}; globalThis.getComputedStyle = () => ({ getPropertyValue: () => '' });
globalThis.requestAnimationFrame = () => 0; globalThis.cancelAnimationFrame = () => {};
'''

    def test_the_threat_scan_screen(self):
        done = [{'scanned': 40, 'files': 40}, {'scanned': 40, 'files': 90, 'failed': True, 'errors': 3, 'folders_unread': 7},
                {'scanned': 500, 'files': 500, 'errors': 37, 'folders_unread': 1}, {'scanned': 5, 'files': 9, 'stopped': True, 'failed': True}]
        out = run_node(self.PAGE + read('ui', 'scanview.js') + '''
const host = el(), said = [];
ScanView.mount(host, { api: {}, onViewResults() {}, onClose() {} });
const all = (e) => [e, ...Object.values(e.parts || {}).flatMap(all), ...(e.children || []).flatMap(all)];
for (const d of ''' + json.dumps(done) + ''') {
  ScanView.onEvent({ type: 'scan_start', label: 'Threat scan', kind: 'threat' });
  ScanView.onEvent({ type: 'scan_stage', stage: 'a', stages: [{ key: 'a', label: 'A', state: 'run' }, { key: 'b', label: 'B', state: 'wait' }] });
  ScanView.onEvent({ type: 'scan_done', seconds: 65, counts: {}, ...d });
  const s = ScanView.getState();
  said.push([s.phase, s.stages.map((x) => x.state).join(), s.canvas.mode, all(host).map((e) => e.textContent).filter((t) => /scan|checked|threats/i.test(t))]);
}
console.log(JSON.stringify(said)); process.exit(0);
''')
        self.assertEqual([x[0] for x in out], ['done', 'failed', 'done', 'stopped'])
        self.assertEqual((out[0][1], out[1][1]), ('done,wait', 'skip,skip'))
        self.assertEqual(out[1][2], 'stopped')
        self.assertIn('Threat scan complete', out[0][3])
        self.assertIn('No threats found. 40 items scanned in 0:01:05.', out[0][3])
        self.assertIn('The scan did not finish', out[1][3])
        self.assertIn('The scan did not finish. Nothing risky in the 40 items it checked. 3 files could not be scanned. '
                      '7 folders could not be opened.', out[1][3])
        self.assertIn('No threats found. 500 items scanned in 0:01:05. 37 files could not be scanned. 1 folder could not be opened.', out[2][3])
        self.assertIn('Scan stopped', out[3][3])

    def test_closed_folders_reach_the_scan_page(self):
        js = read('ui', 'app.js')
        self.assertIn("plural(closed, 'folder') + ' could not be opened'", js)
        self.assertIn("plural(closed, 'folder') + ' not opened'", js)


class NativeWindow(unittest.TestCase):
    @unittest.skipUnless(dotnet(), 'needs Windows and the .NET 10 SDK')
    def test_the_texts(self):
        """The window's own Fmt.cs, called from a small program. (Built like native/tests/unit: without the packed engine.)"""
        d = _env.work_dir('fmt')
        proj = os.path.join(_env.ROOT, 'native', 'EllisNative', 'Ellis.csproj')
        with open(os.path.join(d, 'T.csproj'), 'w', encoding='utf-8') as f:
            f.write('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><UseWPF>true</UseWPF>'
                    '<UseWindowsForms>true</UseWindowsForms><TargetFramework>net10.0-windows</TargetFramework>'
                    '<UseAppHost>false</UseAppHost></PropertyGroup><ItemGroup>'
                    f'<ProjectReference Include="{proj}" SetConfiguration="Configuration=UnitTest" /></ItemGroup></Project>')
        with open(os.path.join(d, 'P.cs'), 'w', encoding='utf-8') as f:
            f.write('''using System;
using System.IO;
using System.Text.Json.Nodes;
using Ellis.Core;
Console.OutputEncoding = System.Text.Encoding.UTF8;
var o = new JsonArray();
foreach (var c in JsonNode.Parse(File.ReadAllText(args[0])).AsArray())
    o.Add(new JsonArray(Fmt.ScanDoneText("Full scan", c), Fmt.LastScanText(c), Fmt.ScanNothing(c)));
// the engine stops in a late stage of a threat scan: "done" counts within the stage, "scanned" from the start
var t = new System.Threading.Thread(() =>
{
    _ = new System.Windows.Application();
    var s = Store.I;
    s.HandleEvent((JsonObject)JsonNode.Parse("{\\"type\\":\\"scan_start\\",\\"label\\":\\"Threat scan\\"}"));
    s.HandleEvent((JsonObject)JsonNode.Parse("{\\"type\\":\\"scan_progress\\",\\"done\\":0,\\"total\\":0,\\"scanned\\":300,\\"path\\":\\"x\\"}"));
    s.EngineStopped();
    o.Add(Fmt.ScanDoneText(s.ScanLabel, s.ScanDone));
});
t.SetApartmentState(System.Threading.ApartmentState.STA);
t.Start();
t.Join();
Console.WriteLine(o.ToJsonString());
''')
        cases = os.path.join(d, 'cases.json')
        with open(cases, 'w', encoding='utf-8') as f:
            json.dump([t[0] for t in TEXTS], f)
        env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
        b = subprocess.run([dotnet(), 'build', os.path.join(d, 'T.csproj'), '-c', 'Debug', '-v', 'q', '--nologo',
                            '--disable-build-servers', '-p:UseSharedCompilation=false'], capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(b.returncode, 0, b.stdout[-3000:])
        p = subprocess.run([dotnet(), os.path.join(d, 'bin', 'Debug', 'net10.0-windows', 'T.dll'), cases],
                           capture_output=True, text=True, encoding='utf-8', env=env, timeout=60)
        self.assertEqual(json.loads(p.stdout or 'null'), WANT + [
            'Threat scan did not finish (scanner error) after 300 files. Nothing risky in what was checked.'], p.stderr[-2000:])

    def test_the_pages_use_them(self):
        self.assertIn('Fmt.ScanDoneText(', read('native', 'EllisNative', 'Views', 'ScanView.cs'))
        self.assertIn('Fmt.ScanNothing(S.ScanDone)', read('native', 'EllisNative', 'Views', 'ScanView.cs'))
        self.assertIn('Fmt.LastScanText(ls)', read('native', 'EllisNative', 'Views', 'OverviewView.cs'))


if __name__ == '__main__':
    unittest.main()

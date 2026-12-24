# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Quarantine and restore, and how the windows show it: paths written in an unusual way, links, interrupted copies, files
another program has open, and rows that did not follow what happened to the file. Harmless text fixtures only. The web
page's own functions run in node (skipped without it); the native window's part is in native/tests/unit."""
import contextlib
import json
import os
import re
import shutil
import subprocess
import time
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
from tests import test_quarantine
from tests.test_quarantine import get, items, put, sha

WIN = os.name == 'nt'
BODY = b'harmless test fixture'


@contextlib.contextmanager
def held(path, share=0):
    """The file open in "another program". share: 0 lets nobody else in, 1 lets others read."""
    import _winapi
    h = _winapi.CreateFile(path, 0x80000000, share, 0, 3, 0, 0)
    try:
        yield
    finally:
        _winapi.CloseHandle(h)


def quick():
    """Waits for locked files end after a moment, so a test that holds one the whole time stays short."""
    real, start = time.monotonic, time.monotonic()
    return mock.patch.object(P.time, 'monotonic', lambda: start + (real() - start) * 10)


def log_text():
    try:
        return get(P.LOG_FILE).decode('utf-8', 'replace')
    except OSError:
        return ''


class Base(test_quarantine.Base):
    def setUp(self):
        super().setUp()
        home = mock.patch.object(E, 'HOME', _env.work_dir('home'))      # a restore that goes astray must not reach the real Documents
        home.start()
        self.addCleanup(home.stop)


class Paths(Base):
    """The way back out of quarantine must exist before a file is taken in."""

    def there_and_back(self, written, real):
        put(real, BODY)
        ok, qid = P.quarantine(written, {'level': 'high'})
        self.assertTrue(ok, qid)
        self.assertFalse(os.path.exists(real))
        self.assertEqual(P.quarantine_restore(qid), real)
        self.assertEqual(get(real), BODY)
        os.remove(real)

    def test_dots_and_slashes(self):
        os.makedirs(os.path.join(self.d, 'bin'))
        real = os.path.join(self.d, 'tool.exe')
        for written in (os.path.join(self.d, 'bin', '..', 'tool.exe'), os.path.join(self.d, '.', 'tool.exe'),
                        real.replace('\\', '/'), self.d + '/tool.exe'):
            with self.subTest(written):
                self.there_and_back(written, real)

    @unittest.skipUnless(WIN, 'Windows paths')
    def test_a_device_style_path(self):
        real = os.path.join(self.d, 'tool.exe')
        self.there_and_back('\\\\.\\' + real, real)

    @unittest.skipUnless(WIN, 'Windows streams')
    def test_the_long_name_for_a_files_own_contents(self):
        real = os.path.join(self.d, 'tool.exe')
        self.there_and_back(real + '::$DATA', real)

    @unittest.skipUnless(WIN, 'Windows streams')
    def test_a_stream_is_not_a_file_to_move(self):
        host = put(os.path.join(self.d, 'notes.txt'), b'the notes')
        put(host + ':part.js', BODY)
        ok, info = P.quarantine(host + ':part.js', None)
        self.assertFalse(ok)
        self.assertIn(host, info)
        self.assertEqual((get(host), get(host + ':part.js'), items()), (b'the notes', BODY, {}))

    def test_items_older_versions_saved_with_slashes(self):
        real = put(os.path.join(self.d, 'old.txt'), BODY)
        ok, qid = P.quarantine(real, None)
        self.assertTrue(ok, qid)
        mp = os.path.join(E.QDIR, qid, 'meta.json')
        meta = json.loads(get(mp))
        meta['original_path'] = real.replace('\\', '/')
        put(mp, json.dumps(meta).encode())
        self.assertEqual(P.quarantine_restore(qid), real)
        self.assertEqual(get(real), BODY)

    def test_a_link_is_not_the_file(self):
        """Removing a link leaves the file it points to in place, so it must not be reported as moved."""
        real = put(os.path.join(self.d, 'real.exe'), BODY)
        link = os.path.join(self.d, 'link.exe')
        try:
            os.symlink(real, link)
            fake = contextlib.nullcontext()
        except OSError:                                 # this account may not make links: a file that says it is one
            put(link, BODY)
            islink, realpath = os.path.islink, os.path.realpath
            fake = mock.patch.multiple(P.os.path, islink=lambda p: p == link or islink(p),
                                       realpath=lambda p, **k: realpath(real if p == link else p, **k))
        with fake:
            ok, info = P.quarantine(link, {'level': 'high'})
        self.assertFalse(ok, info)
        self.assertIn(os.path.realpath(real), info)             # its full name, also where %TEMP% is a short 8.3 one
        self.assertTrue(os.path.lexists(link) and os.path.exists(real))
        self.assertEqual(items(), {})

    @unittest.skipUnless(WIN, 'Windows junctions')
    def test_a_junction_in_windows_temp_does_not_open_the_rest_of_windows(self):
        """With a stand-in Windows folder. The answer used to depend on the order of a set, so many names are tried."""
        import _winapi
        win = os.path.join(self.d, 'Windows')
        os.makedirs(os.path.join(win, 'System32'))
        os.makedirs(os.path.join(win, 'Temp'))
        _winapi.CreateJunction(os.path.join(win, 'System32'), os.path.join(win, 'Temp', 'j'))
        with mock.patch.object(P, 'windows_dir', return_value=win):
            for i in range(40):
                put(os.path.join(win, 'System32', f'x{i}.sys'), b'')
                self.assertTrue(P.quarantine_refused(os.path.join(win, 'Temp', 'j', f'x{i}.sys')))
            self.assertEqual(P.quarantine_refused(put(os.path.join(win, 'Temp', 'dropped.exe'), b'')), '')
        os.rmdir(os.path.join(win, 'Temp', 'j'))


class Interrupted(Base):
    def test_a_copy_cut_short_is_not_shown_as_the_file(self):
        """Ellis is closed in the middle of the copy: the original is untouched, and nothing half-done is listed."""
        p = put(os.path.join(self.d, 'big.bin'), BODY)
        with mock.patch.object(P.os, 'fsync', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                P.quarantine(p, None)
        self.assertEqual(get(p), BODY)
        self.assertEqual(items(), {})
        qid = os.listdir(E.QDIR)[0]
        P.quarantine_tidy()
        self.assertEqual(os.listdir(E.QDIR), [qid], 'a copy that may still be going on is left alone')
        old = time.time() - 3600
        for x in os.listdir(os.path.join(E.QDIR, qid)) + ['']:
            os.utime(os.path.join(E.QDIR, qid, x), (old, old))
        P.quarantine_tidy()
        self.assertEqual(os.listdir(E.QDIR), [])

    def test_tidying_never_touches_an_item(self):
        ok, qid = P.quarantine(put(os.path.join(self.d, 'a.txt'), BODY), None)
        self.assertTrue(ok, qid)
        damaged = '20260101-120000-abcdef'
        os.makedirs(os.path.join(E.QDIR, damaged))
        put(os.path.join(E.QDIR, damaged, 'payload.bin'), BODY)
        P.quarantine_tidy(age=-10)
        self.assertEqual(set(items()), {qid, damaged})
        self.assertIn('may be incomplete', items()[damaged]['verdict'])

    def test_a_missing_copy_is_said(self):
        ok, qid = P.quarantine(put(os.path.join(self.d, 'a.txt'), BODY), None)
        self.assertTrue(ok, qid)
        os.remove(os.path.join(E.QDIR, qid, 'payload.bin'))
        with self.assertRaisesRegex(ValueError, 'nothing is left'):
            P.quarantine_restore(qid)


class RestoreChecks(Base):
    def quarantined(self, name='tool.exe', zone=''):
        p = put(os.path.join(self.d, name), BODY)
        if zone:
            put(p + ':Zone.Identifier', zone.encode())
        ok, qid = P.quarantine(p, {'level': 'high'})
        self.assertTrue(ok, qid)
        return p, qid

    @unittest.skipUnless(WIN, 'Windows streams')
    def test_a_file_taken_away_at_once_stays_in_quarantine(self):
        """An antivirus removes it right after the rename: the only copy must not be erased."""
        rename = os.rename
        for zone in ('', '[ZoneTransfer]\r\nZoneId=3\r\n'):
            p, qid = self.quarantined(zone=zone)

            def gone(a, b):
                rename(a, b)
                os.remove(b)
            with mock.patch.object(P.os, 'rename', gone):
                with self.assertRaisesRegex(ValueError, 'in quarantine'):
                    P.quarantine_restore(qid)
            self.assertFalse(os.path.exists(p), 'an empty file was left under its name')
            self.assertIn(qid, items())
            self.assertFalse(P.was_restored(sha(BODY)))
            self.assertEqual(P.quarantine_restore(qid), p)
            self.assertEqual(get(p), BODY)
            os.remove(p)

    @unittest.skipUnless(WIN, 'Windows streams')
    def test_the_download_mark_comes_back(self):
        zone = '[ZoneTransfer]\nZoneId=3\n'
        p, qid = self.quarantined(zone=zone)
        P.quarantine_restore(qid)
        with open(p + ':Zone.Identifier', encoding='utf-8') as f:
            self.assertEqual(f.read(), zone)
        self.assertEqual(os.listdir(self.d), ['tool.exe'])

    @unittest.skipUnless(WIN, 'Windows file locks')
    def test_details_in_use_are_not_damage(self):
        p, qid = self.quarantined()
        with held(os.path.join(E.QDIR, qid, 'meta.json')), quick():
            self.assertIn(qid, items())
            self.assertFalse(items()[qid].get('damaged'))
            with self.assertRaisesRegex(ValueError, 'try again'):
                P.quarantine_restore(qid)
        self.assertEqual(items()[qid]['name'], 'tool.exe')
        self.assertEqual(P.quarantine_restore(qid), p)

    @unittest.skipUnless(WIN, 'Windows file locks')
    def test_a_copy_in_use_keeps_its_details(self):
        """The file is back, but its copy cannot be erased yet: it stays listed under its own name, not as damaged."""
        p, qid = self.quarantined()
        with held(os.path.join(E.QDIR, qid, 'payload.bin'), share=1), quick():
            self.assertEqual(P.quarantine_restore(qid), p)
            self.assertEqual(items()[qid]['name'], 'tool.exe')
            self.assertRaises(OSError, P.quarantine_delete, qid)
            self.assertEqual(items()[qid]['name'], 'tool.exe')
        P.quarantine_delete(qid)
        self.assertEqual(items(), {})

    @unittest.skipUnless(WIN, 'Windows file locks')
    def test_the_exemption_survives_a_busy_list(self):
        """restored.json is what stops automatic quarantine from taking the file straight back."""
        P.restored_add('a' * 64)
        path = P._restored_path()
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        real, tries = os.replace, []

        def busy(a, b):
            if b == path and len(tries) < 3:
                tries.append(b)
                raise PermissionError(13, 'in use')
            return real(a, b)
        with mock.patch.object(P.os, 'replace', busy):
            P.restored_add('b' * 64)
        self.assertTrue(P.was_restored('b' * 64) and P.was_restored('a' * 64))
        with held(path, share=1), quick():
            P.restored_add('c' * 64)
            P.restored_discard('a' * 64)                # must not raise: quarantine() has moved the file by then
            p, qid = self.quarantined()
            self.assertEqual(P.quarantine_restore(qid), p)
        self.assertFalse(P.was_restored('c' * 64))
        self.assertIn('could not note that a file was restored', log_text())


# ------------------------------------------------------------------------------------------ the web page, in node

def app_js():
    with open(os.path.join(_env.ROOT, 'ui', 'app.js'), encoding='utf-8') as f:
        return f.read()


NAMES = ('LEVEL_RANK', 'LEVEL_LABEL', 'rank', 'lvl', 'isFilePath', 'hasFile', 'samePath', 'parentOf', 'baseOf', 'isOk',
         'errText', 'plural', 'openThreats', 'seriousFindings', 'quarantineMoved', 'refreshState', 'refreshQuarantine',
         'quarantineFlow', 'applyQuarantineResults', 'repaintItems', 'markRestored', 'quarantineEvents', 'safeNote',
         'restoreFlow', 'handleEvent', 'setupRealtime')
STUBS = '''
const notes = [], calls = [], sheets = [], G = { q: { clear() {} } }, AKARI = {}, B = {}, SV = {};
const S = { results: new Map(), findings: new Map(), events: [], qitems: [], state: { quarantine_count: 0 }, seq: 0, reportCache: new Map() };
let answers = {};
const h = (tag, props, ...kids) => kids.flat(9).filter((x) => x != null).join('');
const riskEl = () => '', nameList = () => '', num = String;
const notice = (level, text) => notes.push(text);
const call = async (name, ...args) => { calls.push([name, ...args]); return answers[name]; };
const confirmSheet = async (o) => { sheets.push(o.body.join(' ')); return true; };
const nothing = () => {};
const mark = nothing, heard = nothing, scheduleLockTick = nothing, applyTheme = nothing, svRoute = nothing, buddyAlarm = nothing,
  buddyReview = nothing, buddySay = nothing, buddyTick = nothing;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
'''


def page_code():
    """The page's own functions, as they are in ui/app.js. One that is not there is left out."""
    js, out = app_js(), []
    for n in NAMES:
        m = re.search(rf'^(?:async )?function {n}\(.*?^}}$', js, re.M | re.S) or re.search(rf'^const {n} = .+;$', js, re.M)
        if m and n != 'setupRealtime':
            out.append(m.group(0))
    m = re.search(r"onDelete: (.+),$", js[js.index('G.rt = new Grid('):], re.M)
    return '\n'.join(out) + f'\nconst rtDelete = {m.group(1)};\n'


def run_js(body):
    script = STUBS + page_code() + '(async () => {\n' + body + '\n})().then((r) => console.log(JSON.stringify(r)));'
    p = subprocess.run(['node', '-'], input=script, capture_output=True, text=True, encoding='utf-8', timeout=60)
    if p.returncode:
        raise AssertionError(p.stderr[-2000:])
    return json.loads(p.stdout)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class WebPage(unittest.TestCase):
    def test_every_type_ellis_checks_is_a_file(self):
        exts = sorted(E.INTERESTING_EXT)
        not_files = ['C:\\Tools\\my.application-data', 'C:\\Tools\\org.eclipse.platform', 'HKCU\\Software\\Run', 'C:\\Tools']
        got = run_js(f'return [{json.dumps(exts)}.filter((x) => !isFilePath("C:\\\\Users\\\\x\\\\a." + x)), '
                     f'{json.dumps(not_files)}.filter(isFilePath)];')
        self.assertEqual(got, [[], []])

    def test_both_windows_have_the_same_list(self):
        web = re.search(r'const isFilePath = .+?\{1,6\}\|([a-z|-]+)\)', app_js()).group(1)
        with open(os.path.join(_env.ROOT, 'native', 'EllisNative', 'Core', 'Fmt.cs'), encoding='utf-8') as f:
            self.assertIn(f'LongTypes = "{web}"', f.read())

    def test_a_restored_file_is_open_again(self):
        got = run_js(r'''
            const row = (id, path, extra) => S.results.set(id, Object.assign({ id, path, level: 'high', sha256: 'aa', quarantined: true, verdict: 'Known - QUARANTINED' }, extra));
            row('r1', 'C:\\x\\bin\\..\\a.exe'); row('r2', 'C:\\x\\b.exe'); row('r3', 'C:\\x\\c.exe'); row('r4', '\\\\?\\C:\\x\\d.exe.');
            S.events.push({ id: 'e1', path: 'C:/x/a.exe', level: 'high', quarantined: true });
            S.findings.set('f1', { id: 'f1', path: 'c:\\X\\a.exe', level: 'high', quarantined: true });
            const back = async (dest, sha256) => { answers = { quarantine_restore: { ok: true, dest }, quarantine_list: [], get_state: { quarantine_count: 0 } }; await restoreFlow([{ id: 'q', name: 'n', level: 'medium', sha256 }]); };
            await back('C:\\X\\a.exe', 'AA');                       // back where it was
            await back('C:\\x\\b (restored).exe', 'aa');            // back under another name
            await back('C:\\x\\c.exe', 'bb');                       // another file at that place
            await back('\\\\?\\C:\\x\\d.exe.', 'aa');
            return [[...S.results.values(), ...S.events, ...S.findings.values()].filter((r) => !r.quarantined).map((r) => r.id), S.results.get('r1').verdict, openThreats(), seriousFindings()];''')
        self.assertEqual(got, [['r1', 'r4', 'e1', 'f1'], 'Known', 2, 1])

    def test_a_finding_whose_file_was_moved_is_dealt_with(self):
        got = run_js(r'''
            S.findings.set('f1', { id: 'f1', path: 'C:\\x\\a.exe', level: 'high' }); S.findings.set('f2', { id: 'f2', level: 'high' });
            answers = { quarantine_list: [], get_state: {} };
            applyQuarantineResults([{ id: 'f1', ok: true }], true);
            return [!!S.findings.get('f1').quarantined, seriousFindings()];''')
        self.assertEqual(got, [True, 1])

    def test_old_log_entries_are_not_sent_to_quarantine(self):
        got = run_js(r'''
            answers = { quarantine: [], quarantine_list: [], get_state: {} };
            const old = { path: 'C:\\x\\old.exe', level: 'high', past: true };
            await rtDelete([old]);
            const first = calls.filter((c) => c[0] === 'quarantine').length, told = notes.length;
            await rtDelete([old, { id: 'e1', path: 'C:\\x\\new.appinstaller', level: 'high' }, { id: 'e2', path: 'C:\\x\\plain', result_id: 'r2', level: 'high' }]);
            return [first, told, calls.filter((c) => c[0] === 'quarantine')];''')
        self.assertEqual(got, [0, 1, [['quarantine', ['e1', 'e2']]]])
        self.assertRegex(app_js(), r"!e\.past \? h\('button', .+'Quarantine the file'\)")

    def test_an_item_whose_details_are_in_use_is_not_called_harmless(self):
        """Without a word of its own, a level the page does not know is shown as "Info"."""
        got = run_js(re.search(r'^function qDetail\(.*?^}$', app_js(), re.M | re.S).group(0) + r'''
            const seen = [], pane = { replaceChildren: nothing, append: nothing }, $ = () => pane, copyBtn = nothing, fmtWhen = nothing, human = nothing, zoneFrom = nothing;
            { const riskEl = (level, label) => seen.push(label); eval('(' + qDetail + ')')([{ level: 'unknown', name: 'n', reasons: [] }]); }
            return seen;''')
        self.assertEqual(got, ['Unknown'])

    def test_an_open_list_follows_automatic_quarantine(self):
        got = run_js(r'''
            const lists = () => calls.filter((c) => c[0] === 'quarantine_list').length, seen = [];
            answers = { quarantine_list: [{ id: 'q1' }], get_state: { quarantine_count: 0 } };
            await refreshState(); await wait(300); seen.push(lists());
            answers.get_state = { quarantine_count: 1 };
            await refreshState(); await wait(300); seen.push(lists(), S.qitems.length);
            answers.get_state = { quarantine_count: 1 };
            await refreshState(); await wait(300); seen.push(lists());
            for (let i = 0; i < 5; i++) handleEvent({ type: 'rt_event', item: { id: 'e' + i, level: 'critical', title: 'x - QUARANTINED automatically', quarantined: true } });
            await wait(300); seen.push(lists());
            handleEvent({ type: 'scan_result', item: { id: 'r1', path: 'C:\\x\\a.exe', level: 'critical', quarantined: true } });
            await wait(300); seen.push(lists());
            return seen;''')
        self.assertEqual(got, [0, 1, 1, 1, 2, 3])

    def test_the_download_warning_is_only_promised_where_there_is_one(self):
        got = run_js(r'''
            answers = { quarantine_restore: { ok: true }, quarantine_list: [], get_state: {} };
            const it = (zone) => ({ id: 'q', name: 'n', level: 'high', original_path: 'C:\\x\\a.exe', zone });
            const web = '[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/';
            for (const z of [[web], [''], [web, web], ['', ''], [web, '']]) await restoreFlow(z.map(it));
            return sheets;''')
        still = 'Windows will still treat'
        self.assertEqual([still in x for x in got], [True, False, True, False, False])
        self.assertIn('will not warn', got[1])
        self.assertIn('may not warn about all', got[4])


if __name__ == '__main__':
    unittest.main()

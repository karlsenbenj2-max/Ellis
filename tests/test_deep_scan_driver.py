# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""How a scan goes through folders and which signatures it asks Windows about: folders that fail while they are listed,
folders named like Windows' own, online-only files, Windows' own scripts, and a library next to its program."""
import contextlib
import io
import os
import re
import tempfile
import time
import unittest
from unittest import mock

from tests import _env
import agreement
import ellis_scan
import engine as E
import spectre

BAT = b'@echo off\r\necho harmless\r\n'
OFF = {'defender': False, 'online': False}
PUBLISHER = ('Valid', 'Microsoft Windows', 'Catalog', 'rm')


def put(*parts, data=BAT):
    p = os.path.join(*parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(data)
    return p


class Entry:
    """A folder entry that is in the list but may not be looked at, as in a Linux folder without the "x" right."""

    def __init__(self, e, error):
        self.name, self.path, self._e, self._error = e.name, e.path, e, error

    def is_symlink(self):
        return self._e.is_symlink()

    def is_dir(self, follow_symlinks=True):
        return self._e.is_dir(follow_symlinks=follow_symlinks)

    def is_file(self, follow_symlinks=True):
        return self._e.is_file(follow_symlinks=follow_symlinks)

    def stat(self, follow_symlinks=True):
        raise self._error


class Listing:
    """os.scandir's answer for one folder: `good` entries, then a read error (unless error is None)."""

    def __init__(self, entries, good, error):
        self.left, self.error = entries[:good], error

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __iter__(self):
        return self

    def __next__(self):
        if self.left:
            return self.left.pop(0)
        if self.error:
            raise self.error
        raise StopIteration


class Base(unittest.TestCase):
    def setUp(self):
        self.d = _env.work_dir('driver')

    def patch(self, target, name, *new, **k):
        m = mock.patch.object(target, name, *new, **k)
        self.addCleanup(m.stop)
        return m.start()

    def breaks(self, folder, good, error=None):
        """Listing `folder` gives this many entries and then a read error."""
        real = os.scandir
        error = error or OSError(5, 'Input/output error')

        def scandir(p='.'):
            if str(p) != folder:
                return real(p)
            with real(p) as it:
                return Listing(sorted(it, key=lambda e: e.name), good, error)
        self.patch(os, 'scandir', scandir)

    def closed_entries(self, folder, error):
        real = os.scandir

        def scandir(p='.'):
            if str(p) != folder:
                return real(p)
            with real(p) as it:
                return Listing([Entry(e, error) for e in it], 99, None)
        self.patch(os, 'scandir', scandir)

    def cli(self, *args):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e), mock.patch('sys.stdin', io.StringIO('')):
            code = ellis_scan.main(['--accept-terms', *args])
        return code, o.getvalue(), e.getvalue()

    def app_scan(self, folder):
        if os.name != 'nt':
            self.skipTest('the app is for Windows')
        import app as A
        import protect as P
        self.patch(P, 'log_event')
        c = A.Core(smoke=True)
        c._save_state = lambda: None
        c.events = []
        c.emit = lambda type, **e: c.events.append((type, e))
        with mock.patch.dict(c.settings, defender=False, online=False, auto_quarantine=False):
            c.start_scan_targets([(folder, 99, False)], 'x', 'folder')
            end = time.time() + 30
            while time.time() < end and not (c.events and c.events[-1][0] == 'scan_done'):
                time.sleep(0.02)
        return c.events[-1][1], [e['text'] for t, e in c.events if t == 'notice']


class ListingErrors(Base):
    """One damaged folder ended the whole listing, so nothing on any drive was checked."""

    def test_a_read_error_half_way_leaves_the_other_folders_in(self):
        bad = os.path.join(self.d, 'b-damaged')
        for n in '123':
            put(bad, n + '.bat')
        put(self.d, 'a', 'x.bat')
        put(self.d, 'c', 'y.bat')
        self.breaks(bad, 2)
        unread = []
        found = sorted(os.path.basename(p) for p in E.iter_files(self.d, unread=unread, picked=True))
        self.assertEqual(found, ['1.bat', '2.bat', 'x.bat', 'y.bat'])
        self.assertEqual(unread, [bad])

    def test_without_a_list_for_such_folders(self):
        put(self.d, 'a.bat')
        self.breaks(self.d, 1)
        self.assertEqual(len(list(E.iter_files(self.d))), 1)

    def test_the_app_goes_on_and_counts_the_folder(self):
        bad = os.path.join(self.d, 'damaged')
        put(bad, '1.bat')
        put(self.d, 'good', 'x.bat')
        self.breaks(bad, 0)
        done, said = self.app_scan(self.d)
        self.assertEqual((done['files'], done['scanned'], done['failed'], done['folders_unread'], said), (1, 1, False, 1, []))

    def test_files_deleted_since_they_were_listed_do_not_count(self):
        """Setups, builds and browsers do that all the time: a check of this PC once ended with 490 files that "could not be scanned"."""
        kept, lost = put(self.d, 'kept.bat'), [put(self.d, f'temp{i}.bat') for i in range(3)]
        real = E.scan_files

        def later(files, *a, **k):
            for p in lost:
                os.remove(p)
            return real(files, *a, **k)
        with mock.patch.object(E, 'scan_files', later):
            last, notices = self.app_scan(os.path.dirname(kept))
        self.assertEqual(notices, [])
        self.assertEqual((last['files'], last['scanned'], last['errors'], sum(last['counts'].values())), (1, 1, 0, 1))

    @unittest.skipUnless(os.name == 'nt', 'the app is for Windows')
    def test_what_counts_as_deleted(self):
        with tempfile.TemporaryDirectory() as d:
            for p in (os.path.join(d, 'a.exe'), os.path.join(d, 'folder', 'a.exe')):
                self.assertTrue(E.analyze_file(p).get('gone'), p)
        free = next((x for x in 'QXYZBWV' if not os.path.exists(x + ':\\')), None)
        if free:                            # a stick that was pulled out: those files are not checked
            r = E.analyze_file(free + ':\\a.exe')
            self.assertFalse(r.get('gone'))
            self.assertTrue(r['error'])

    def test_the_picked_folder_itself_is_named_as_partly_checked(self):
        put(self.d, '1.bat')
        put(self.d, '2.bat')
        self.breaks(self.d, 1)
        done, said = self.app_scan(self.d)
        self.assertEqual((done['files'], done['failed'], done['folders_unread']), (1, True, 1))
        self.assertEqual(len(said), 1)
        self.assertIn(f'{self.d} was not fully checked', said[0])

    def test_the_picked_folder_that_gave_nothing_was_not_checked(self):
        put(self.d, '1.bat')
        self.breaks(self.d, 0)
        done, said = self.app_scan(self.d)
        self.assertTrue(done['failed'])
        self.assertIn(f'{self.d} was not checked', said[0])

    def test_the_command_line_shows_what_it_found_before_the_error(self):
        put(self.d, 'invoice.pdf.exe', data=b'just text')
        put(self.d, 'z.txt', data=b'just text')
        self.breaks(self.d, 1)
        code, o, e = self.cli(self.d)
        self.assertEqual(code, 1, o + e)
        self.assertIn('invoice.pdf.exe', o)
        self.assertIn(self.d, e)

    def test_the_command_line_says_4_when_the_rest_is_clean(self):
        put(self.d, 'a.txt', data=b'just text')
        put(self.d, 'z.txt', data=b'just text')
        self.breaks(self.d, 1)
        self.assertEqual(self.cli(self.d)[0], 4)

    def test_entries_that_may_not_be_looked_at_are_said_once(self):
        shut = os.path.join(self.d, 'shut')
        put(shut, 'a.bat')
        put(shut, 'b.bat')
        put(shut, 'sub', 'c.bat')
        put(self.d, 'open', 'd.txt', data=b'just text')
        self.closed_entries(shut, PermissionError(13, 'Permission denied'))
        unread = []
        self.assertEqual([os.path.basename(p) for p in E.iter_files(self.d, unread=unread, picked=True)], ['d.txt'])
        self.assertEqual(unread, [shut])
        code, _, e = self.cli(self.d)
        self.assertEqual(code, 4)
        self.assertIn(shut, e)

    def test_a_file_that_went_away_meanwhile_is_nothing_to_report(self):
        put(self.d, 'a.bat')
        self.closed_entries(self.d, FileNotFoundError(2, 'gone'))
        unread = []
        self.assertEqual(list(E.iter_files(self.d, unread=unread)), [])
        self.assertEqual(unread, [])

    @unittest.skipIf(os.name == 'nt' or getattr(os, 'geteuid', lambda: 0)() == 0, 'folder rights on Linux and macOS')
    def test_a_real_folder_without_the_x_right(self):
        shut = os.path.join(self.d, 'shut')
        put(shut, 'a.bat')
        os.chmod(shut, 0o444)
        self.addCleanup(os.chmod, shut, 0o755)
        code, _, e = self.cli(self.d)
        self.assertEqual(code, 4)
        self.assertIn(shut, e)


class WindowsNames(Base):
    NAMES = ('servicing', 'assembly', 'WinSxS', 'WindowsApps', 'SoftwareDistribution', '$RECYCLE.BIN',
             'System Volume Information')

    def test_off_windows_no_folder_is_left_out_for_its_name(self):
        self.patch(E, 'IS_WINDOWS', False)
        for n in self.NAMES:
            put(self.d, 'deep', n, 'a.bat')
            self.assertFalse(E.passed_over(n, os.path.join(self.d, 'deep', n), False), n)
        self.assertEqual(len(list(E.iter_files(self.d, picked=True))), len(self.NAMES))

    def test_off_windows_the_command_line_rates_what_is_in_them(self):
        self.patch(E, 'IS_WINDOWS', False)
        put(self.d, 'servicing', 'invoice.pdf.exe', data=b'just text')
        code, o, _ = self.cli(self.d)
        self.assertEqual(code, 1)
        self.assertIn('invoice.pdf.exe', o)

    def test_quick_scans_still_leave_out_project_folders_only(self):
        for win in (True, False):
            with mock.patch.object(E, 'IS_WINDOWS', win):
                self.assertTrue(E.passed_over('node_modules', os.path.join(self.d, 'node_modules'), True))
                self.assertFalse(E.passed_over('node_modules', os.path.join(self.d, 'node_modules'), False))

    @unittest.skipUnless(os.name == 'nt', 'Windows folders')
    def test_windows_own_folders_are_still_passed_over_on_windows(self):
        self.assertTrue(E.passed_over('WinSxS', os.path.join(os.environ['SystemRoot'], 'WinSxS'), False))
        self.assertFalse(E.passed_over('WinSxS', os.path.join(self.d, 'WinSxS'), False))


class Signatures(Base):
    """Which files a scan asks Windows about. The files here hold harmless text; the reasons are put in by the test."""

    def scan(self, files, answer=PUBLISHER):
        """files: {name: (kind, [reasons])}. Returns ({name: result}, names whose signature was asked for)."""
        asked = []

        def analyze(path, ctx=None):
            r = E.new_result(path, 1)
            r['kind'], reasons = files[os.path.basename(path)]
            for x in reasons:
                E.add(r, *x)
            return r

        def signatures(paths):
            asked.extend(os.path.basename(p) for p in paths)
            return {p: answer for p in paths}
        self.patch(E, 'analyze_file', analyze)
        self.patch(E, 'check_signatures', signatures)
        paths = [put(self.d, n) for n in files]
        res = {r['name']: r for r in E.scan_files(paths, OFF)}
        return res, sorted(asked)

    def test_online_only_files_are_never_opened_for_their_signature(self):
        names = ('setup.msi', 'app.msix', 'app.appx', 'run.ps1', 'mod.psm1', 'tool.exe')
        res, asked = self.scan({n: ('cloud', []) for n in names})
        self.assertEqual(asked, [])
        self.assertEqual({r['verdict'] for r in res.values()}, {'Not checked: only online'})

    @unittest.skipUnless(os.name == 'nt', 'Windows file marks')
    def test_online_only_as_windows_marks_it(self):
        p = put(self.d, 'setup.msi')
        real = os.stat

        class Stat:
            def __init__(self, st):
                self._st, self.st_file_attributes = st, 0x440000

            def __getattr__(self, k):
                return getattr(self._st, k)
        self.patch(os, 'stat', lambda q, *a, **k: Stat(real(q, *a, **k)) if q == p else real(q, *a, **k))
        verify = self.patch(E.WT, 'verify', return_value=('NotSigned', '', '', ''))
        r = next(iter(E.scan_files([p], OFF)))
        self.assertEqual((r['kind'], r['verdict']), ('cloud', 'Not checked: only online'))
        verify.assert_not_called()

    def test_programs_installers_and_ps1_are_asked_about_as_before(self):
        names = {'a.exe': 'pe', 'b.msi': 'ole', 'c.ps1': 'script', 'd.msix': 'zip', 'e.appx': 'zip'}
        _, asked = self.scan({n: (k, []) for n, k in names.items()})
        self.assertEqual(asked, sorted(names))

    def test_windows_own_scripts_are_trusted(self):
        why = [(25, 'one sign'), (22, 'another')]
        res, _ = self.scan({n: ('script', why) for n in ('m.psm1', 'd.psd1', 's.vbs', 'j.js', 'c.cmd')})
        for n, r in res.items():
            self.assertEqual((r['score'], r['level'], r['verdict']), (0, 'low', 'Trusted (signed)'), n)

    def test_only_scripts_that_would_be_reported_are_looked_up(self):
        _, asked = self.scan({'a.js': ('script', []), 'b.js': ('script', [(19, 'a sign')]), 'c.js': ('script', [(20, 'a sign')]),
                              'd.psm1': ('script', [(10, 'a sign'), (10, 'another')]),
                              'e.psm1': ('script', [(30, 'a sign'), (-15, 'a good sign')]),
                              'f.html': ('web', [(40, 'a sign')])})
        self.assertEqual(asked, ['c.js', 'd.psm1', 'e.psm1'])

    @unittest.skipUnless(os.name == 'nt', 'Windows streams')
    def test_what_is_hidden_in_a_stream_is_not_signed_away(self):
        # a copy of a Windows script stays "signed by Microsoft" whatever is put into a stream of it
        p = put(self.d, 's.vbs', data=b"' only a remark\r\n")
        self.patch(E, 'check_signatures', lambda paths: {q: PUBLISHER for q in paths})
        try:
            with open(p + ':extra.bin', 'wb') as f:
                f.write(b'MZ' + bytes(500))
        except OSError:
            self.skipTest('this disk has no streams')
        r = next(iter(E.scan_files([p], OFF)))
        self.assertIn('hidden in an alternate data stream', ' '.join(t for _, t, _ in r['reasons']))
        self.assertEqual((r['level'] != 'low', r['signed_valid']), (True, False), r['reasons'])

    def test_a_definite_finding_is_not_signed_away(self):
        res, _ = self.scan({'s.vbs': ('script', [(95, 'a definite finding', True)])})
        self.assertGreaterEqual(res['s.vbs']['score'], 70)

    def test_unsigned_scripts_gain_nothing(self):
        for st in ('NotSigned', 'NotTrusted', 'UnknownError'):
            res, _ = self.scan({'m.psm1': ('script', [(22, 'a sign')]), 's.vbs': ('script', [(22, 'a sign')])}, (st, '', '', ''))
            self.assertEqual([r['score'] for r in res.values()], [22, 22], st)

    def test_a_signed_module_changed_afterwards_counts_like_a_ps1(self):
        bad = ('HashMismatch', '', 'Authenticode', '')
        res, _ = self.scan({'m.psm1': ('script', [(22, 'a sign')]), 'p.ps1': ('script', [(22, 'a sign')])}, bad)
        self.assertEqual({r['score'] for r in res.values()}, {67})

    def test_other_scripts_only_by_windows_own_lists(self):
        # a signature written inside a .vbs or .js is not relied on, for or against the file
        for answer in (('Valid', 'Microsoft Corporation', 'Authenticode', 'rm'), ('HashMismatch', '', 'Authenticode', '')):
            res, _ = self.scan({'s.vbs': ('script', [(22, 'a sign')])}, answer)
            self.assertEqual((res['s.vbs']['score'], res['s.vbs']['sig_status']), (22, ''), answer)

    @unittest.skipUnless(os.name == 'nt', 'Windows signatures')
    def test_windows_really_knows_its_own_script(self):
        p = os.path.join(os.environ['SystemRoot'], 'System32', 'slmgr.vbs')
        if not os.path.isfile(p):
            self.skipTest('not on this Windows')
        st = E.check_signatures([p]).get(p)
        if st is None or st[0] != 'Valid':
            self.skipTest('its catalog is not on this Windows')
        self.assertEqual(st[2], 'Catalog')


@unittest.skipUnless(os.name == 'nt', 'Windows paths')
class NextToAProgram(Base):
    """sqlite3.dll and libcurl.dll, which many programs bring along, were called Windows libraries and rated Suspicious."""

    def rate(self, name, downloaded=False, status='NotSigned', files=('Knit.exe',)):
        r = E.new_result('D:\\Games\\Knit\\' + name, 1000)
        r['kind'], r['downloaded'] = 'pe', downloaded
        with mock.patch.object(E.os, 'listdir', return_value=[*files, name]):
            E.location_checks(r, r['path'])
        E.apply_signature(r, status, 'Someone' if status == 'Valid' else '')
        return E.finalize(r)

    def test_common_libraries_stay_low(self):
        for n in ('sqlite3.dll', 'libcurl.dll', 'SQLite3.DLL'):
            for downloaded in (False, True):
                r = self.rate(n, downloaded)
                self.assertEqual(r['level'], 'low', (n, downloaded, r['reasons']))
                E.add(r, spectre.NEW_POINTS, 'new on this PC')              # as on the day the app was unpacked
                self.assertEqual(E.finalize(r)['level'], 'low', (n, downloaded, r['reasons']))
            said = ' '.join(t for _, t, _ in r['reasons'])
            self.assertIn('lies next to a program', said)
            self.assertNotIn('Windows library', said)

    def test_they_still_add_up_with_other_signs(self):
        r = self.rate('libcurl.dll')
        E.add(r, 15, 'another sign')
        self.assertEqual(E.finalize(r)['level'], 'medium')

    def test_real_windows_names_count_as_before(self):
        for n in ('version.dll', 'winmm.dll', 'dbghelp.dll', 'vcruntime140.dll'):
            r = self.rate(n)
            self.assertEqual((r['score'], r['level']), (23, 'medium'), n)
            self.assertIn('has the name of a Windows library', ' '.join(t for _, t, _ in r['reasons']))

    def test_no_program_next_to_it(self):
        for n in ('version.dll', 'sqlite3.dll'):
            self.assertEqual(self.rate(n, files=('readme.txt',))['score'], 5, n)

    def test_a_program_that_arrives_later_is_noticed(self):
        # the library alone was remembered as harmless, and that answer was reused after the program came
        def analyze(path, ctx=None):
            r = E.new_result(path, os.path.getsize(path))
            r['kind'] = 'pe'
            E.location_checks(r, path)
            return r
        self.patch(E, 'analyze_file', analyze)
        self.patch(E, 'check_signatures', lambda paths: {p: ('NotSigned', '', '', '') for p in paths})
        p = put(self.d, 'version.dll')
        other = put(self.d, 'other.dll')

        def score():
            return [r for r in E.scan_files([p], OFF)][0]['score']
        first = score()
        list(E.scan_files([other], OFF))
        self.assertIn('Last full check', next(iter(E.scan_files([other], OFF)))['details'])      # the memory itself works
        put(self.d, 'app.exe')
        self.assertEqual(score(), first + 18)


class MakerNames(Base):
    """'Intelligent Systems' contains "intel", but does not claim to be Intel."""

    def claims(self, company):
        r = E.new_result('D:\\x\\tool.exe', 1000)
        r['kind'], r['company'] = 'pe', company
        E.apply_signature(r, 'NotSigned', '')
        return any('claims to be made by' in t for _, t, _ in r['reasons'])

    def test_names_that_only_contain_a_maker(self):
        for c in ('Intelligent Systems Ltd', 'INTELLIGENT SYSTEMS', 'Pineapple Studios', 'Valverde Software', 'Bivalve Labs',
                  'Discordia Games', 'Contoso Ltd', 'Applebaum GmbH'):
            self.assertFalse(self.claims(c), c)

    def test_names_that_are_a_maker(self):
        for c in ('Intel', 'Intel(R) Corporation', 'INTEL CORPORATION', 'Intel_Corp', 'Apple Inc.', 'Apple2', 'Valve Corp.',
                  'Adobe Systems Incorporated', 'Discord Inc.', 'Microsoft Corporation', 'MicrosoftCorp', 'GoogleLLC',
                  'NVIDIA Corporation', 'Mozilla Foundation', 'G.SKILL International'):
            self.assertTrue(self.claims(c), c)


class TerminalText(Base):
    """A file name may hold line breaks and terminal codes on Linux and macOS."""

    NAME = 'a\x1b[8m\nAllowed    0  b\u202e.pdf\x9b2K\x7f'

    def bad(self, text):
        return re.findall('[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]', text)

    def results(self, **k):
        r = dict(E.new_result('/tmp/' + self.NAME), kind='script', level='medium', score=30,
                 reasons=[(30, f'"{self.NAME}" has a sign', False)], **k)
        self.patch(E, 'scan_files', lambda *a, **kw: iter([r]))

    def test_names_in_results(self):
        self.results(error='could not read ' + self.NAME)
        code, o, e = self.cli(self.d)
        self.assertEqual(code, 1)
        self.assertEqual(self.bad(o + e), [])
        self.assertFalse([x for x in o.splitlines() if x.startswith('Allowed')], o)
        self.assertIn(r'a\x1b[8m\nAllowed    0  b\u202e.pdf\x9b2K\x7f', o)

    def test_names_of_folders_missing_paths_and_errors(self):
        def walk(root, unread=None, picked=False):
            unread.append('/tmp/' + self.NAME)
            return iter(())
        self.patch(E, 'iter_files', walk)
        _, o, e = self.cli(self.d, os.path.join(self.d, 'x\x1b[2K\ny'))
        self.assertEqual(self.bad(o + e), [])
        said = [x for x in e.splitlines() if 'named rules (YARA) are not in use' not in x]      # where yara-python is missing
        self.assertEqual(len(said), 2, e)
        self.patch(agreement, 'accepted', side_effect=OSError(5, 'broken', self.NAME))
        code, o, e = self.cli(self.d)
        self.assertEqual((code, self.bad(o + e), len(e.splitlines())), (2, [], 1), e)

    def test_ordinary_names_stay_as_they_are(self):
        for n in ('/tmp/Skjermbilde 10.12\u202fPM.png', 'C:\\new\\table.txt', 'blåbær 漢字\u3000.txt', 'می\u200cخواهم', '👩\u200d💻.txt'):
            self.assertEqual(ellis_scan.shown(n), n)
        self.assertEqual(ellis_scan.shown('a\udcff'), r'a\udcff')

    def test_json_is_left_to_json(self):
        import json
        self.results()
        _, o, _ = self.cli('--json', self.d)
        self.assertEqual(json.loads(o)['path'], '/tmp/' + self.NAME)


class WebWindow(unittest.TestCase):
    def test_it_also_says_which_folders_could_not_be_read(self):
        with open(os.path.join(_env.ROOT, 'ui', 'app.js'), encoding='utf-8') as f:
            js = f.read()
        done = js[js.index("case 'scan_done': {"):]
        self.assertIn('scanDoneText(', done[:done.index('break;')])
        text = js[js.index('function scanDoneText('):]
        self.assertIn("' could not be opened.'", text[:text.index('\n}')])
        self.assertGreaterEqual(js.count('folders_unread'), 2)          # in the line above the list as well


if __name__ == '__main__':
    unittest.main()

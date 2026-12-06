# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The smaller items from the review of 1.1.0 (M10, M12, L2-L8): where Setup may install, what the release workflow
may do, and a handful of file checks. Fixtures are harmless text built here; nothing is run, no network is used
(the online look-ups are replaced by fakes) and the only permissions changed are on a temporary test folder."""
import glob
import io
import os
import re
import subprocess
import sys
import unittest
import zlib
from unittest import mock

from tests import _env
import engine as E
import yararules as Y

INST = os.path.join(_env.ROOT, 'installer')
if INST not in sys.path:
    sys.path.insert(0, INST)
import pcommon as C  # noqa: E402
from tests.test_installer import SETUP  # noqa: E402

SETTINGS = {'defender': False, 'online': False}


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def scan(path):
    return list(E.scan_files([path], SETTINGS))[0]


def why(r):
    return ' | '.join(t for _, t, _ in r['reasons'])


class InstallFolder(unittest.TestCase):
    def test_new_folder_on_a_drive_without_permissions_is_refused(self):
        d = os.path.join(_env.work_dir('inst'), 'Ellis')
        with mock.patch.object(C, 'in_own_profile', return_value=False), \
                mock.patch.object(C, 'volume_has_permissions', return_value=False):
            self.assertIn('other accounts', C.install_dir_problem(d) or '')
        self.assertIsNone(C.install_dir_problem(d))                 # the same folder in the profile is fine

    def test_existing_install_there_can_still_be_upgraded(self):
        d = os.path.join(_env.work_dir('inst2'), 'Ellis')
        os.makedirs(d)
        write(os.path.join(d, C.EXE_NAME), b'x')
        with mock.patch.object(C, 'in_own_profile', return_value=False), \
                mock.patch.object(C, 'volume_has_permissions', return_value=False):
            self.assertIsNone(C.install_dir_problem(d))

    def test_folder_inside_the_profile_is_left_alone(self):
        d = _env.work_dir('inst3')
        # (the test folder itself is outside the profile on some build machines, so "inside" is stated, not assumed)
        with mock.patch.object(C, 'in_own_profile', return_value=True), \
                mock.patch.object(subprocess, 'run', side_effect=AssertionError('nothing should be run')):
            self.assertTrue(C.lock_down(d))
        home = os.path.expanduser('~')
        self.assertTrue(C.in_own_profile(os.path.join(home, 'AppData', 'Local', 'Programs', 'Ellis')))
        self.assertFalse(C.in_own_profile(os.path.splitdrive(home)[0] + '\\Ellis'))

    def test_folder_outside_the_profile_gets_permissions_of_its_own(self):
        d = os.path.join(_env.work_dir('inst4'), 'Ellis')
        os.makedirs(d)
        with mock.patch.object(C, 'in_own_profile', return_value=False):
            self.assertTrue(C.lock_down(d))
        out = subprocess.run([C._sys32('icacls.exe'), d], capture_output=True, text=True).stdout
        self.assertNotIn('(I)', out)                                 # nothing inherited from the folder above
        sids = subprocess.run([C._sys32('icacls.exe'), d, '/save', os.path.join(d, 'acl.txt')], capture_output=True)
        with open(os.path.join(d, 'acl.txt'), 'rb') as f:
            sddl = f.read().decode('utf-16-le', 'replace')
        aces = re.findall(r'\(A;[^;]*;[^;]*;;;([^)]+)\)', sddl)
        # Windows writes some accounts as two letters: SY SYSTEM, BA Administrators, LA the built-in Administrator
        # account (what a build machine runs as), OW "whoever owns the file". None of those is another user.
        me = C.current_user_sid()
        self.assertTrue({'SY', 'BA'} <= set(aces), sddl)
        self.assertTrue(me in aces or (me.endswith('-500') and 'LA' in aces), sddl)
        self.assertFalse(set(aces) - {'SY', 'BA', 'LA', 'OW', me}, sddl)   # no Users, Everyone or Authenticated Users
        self.assertNotIn('ID', ''.join(re.findall(r'\(A;([^;]*);', sddl)))  # and no entry is an inherited one
        write(os.path.join(d, 'still-mine.txt'), b'ok')              # the user keeps full control

    def test_unprotectable_folder_reports_failure(self):
        with mock.patch.object(C, 'in_own_profile', return_value=False), \
                mock.patch.object(C, 'volume_has_permissions', return_value=False):
            self.assertFalse(C.lock_down(_env.work_dir('inst5')))


class SetupPaths(unittest.TestCase):
    def test_names_that_start_at_the_drive_root_are_refused(self):
        for bad in ('/Users/Public/x.dll', '\\Users\\Public\\x.dll', '//server/share/x', '../x', 'C:/x', 'a/../../x'):
            self.assertIsNone(SETUP.safe_member(bad), bad)
        self.assertEqual(SETUP.safe_member('ui/app.js'), os.path.join('ui', 'app.js'))

    def test_manifest_lines_that_start_at_the_drive_root_are_ignored(self):
        d = _env.work_dir('manifest')
        write(os.path.join(d, C.MANIFEST), '# Ellis 1.1.0\nEllis.exe\n\\Users\\Public\\x.dll\n/Windows/x.dll\nui\\app.js\n')
        self.assertEqual(C.read_manifest(d)[1], ['Ellis.exe', os.path.join('ui', 'app.js')])


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.files = {}
        for p in glob.glob(os.path.join(_env.ROOT, '.github', 'workflows', '*.yml')):
            with open(p, encoding='utf-8') as fh:
                self.files[p] = fh.read()

    def test_every_action_is_pinned_to_a_commit(self):
        for p, t in self.files.items():
            for use in re.findall(r'^\s*(?:- )?uses:\s*(\S+)', t, re.M):
                self.assertRegex(use, r'^[\w.-]+/[\w./-]+@[0-9a-f]{40}$', f'{os.path.basename(p)}: {use}')

    def test_only_the_publishing_job_may_write(self):
        t = self.files[os.path.join(_env.ROOT, '.github', 'workflows', 'release.yml')]
        head, build, publish = re.split(r'^  build:\n|^  publish:\n', t, flags=re.M)
        self.assertRegex(head, r'(?m)^permissions:\n  contents: read\n')
        self.assertNotRegex(build, r':\s*write')
        self.assertNotIn('github.token', build)
        self.assertIn('persist-credentials: false', build)
        self.assertIn('ref: refs/tags/', build)
        for step in ('unittest', 'build.ps1', '--selftest', 'pip install', 'actions/checkout'):
            self.assertNotIn(step, publish, step)                   # the job with the rights runs none of the code
        self.assertIn('id-token: write', publish)


class Shortcuts(unittest.TestCase):
    def padded(self, pad):
        cmd = 'cmd.exe' + pad * 150 + '/c start notepad'
        r = E.new_result('x.lnk')
        E.analyze_lnk(r, b'L\x00\x00\x00' + b'\x01' * 72 + cmd.encode('utf-16-le'))
        return why(r)

    def test_padding_with_tabs_and_line_breaks_is_seen(self):
        for pad in (' ', '\t', '\n', '\r', '\x0b\x0c', ' \t\r\n'):
            w = self.padded(pad)
            self.assertIn('padded with a long run', w, repr(pad))
            self.assertIn('runs a command line', w, repr(pad))       # the command after the padding is read too

    def test_ordinary_shortcut_is_not_padded(self):
        r = E.new_result('x.lnk')
        E.analyze_lnk(r, b'L\x00\x00\x00' + b'\x01' * 72 + 'C:\\Program Files\\App\\app.exe  --profile  "Default"'.encode('utf-16-le'))
        self.assertEqual(r['reasons'], [])


class LauncherFiles(unittest.TestCase):
    def rate(self, name, text):
        return scan(write(os.path.join(_env.work_dir('launch-' + name.replace('.', '-')), name), text))

    def test_types_are_looked_at_inside_archives_too(self):
        for e in ('msc', 'rdp', 'iqy', 'slk', 'application', 'appref-ms', 'jnlp', 'theme', 'diagcab', 'wsc'):
            self.assertIn(e, E.INTERESTING_EXT)

    def test_console_file_with_script_is_flagged(self):
        bad = '<?xml version="1.0"?><MMC_ConsoleFile><StringTable><String>res://apds.dll/redirect.html?target=' \
              'javascript:eval(external.Document.ScopeNamespace)</String></StringTable></MMC_ConsoleFile>'
        self.assertIn('management console file', why(self.rate('bad.msc', bad)))
        ok = '<?xml version="1.0"?><MMC_ConsoleFile ConsoleVersion="3.0"><ConsoleFileID>x</ConsoleFileID>' \
             '<String ID="1">res://mmcndmgr.dll/views.htm</String></MMC_ConsoleFile>'
        self.assertEqual(self.rate('ok.msc', ok)['reasons'], [])

    def test_remote_desktop_file_that_shares_drives_is_flagged(self):
        bad = 'full address:s:rdp.example.invalid\r\ndrivestoredirect:s:*\r\nredirectclipboard:i:1\r\n'
        self.assertIn('shares this PC', why(self.rate('bad.rdp', bad)))
        ok = 'full address:s:server01\r\ndrivestoredirect:s:\r\nscreen mode id:i:2\r\n'
        self.assertEqual(self.rate('ok.rdp', ok)['reasons'], [])

    def test_spreadsheet_and_theme_tricks(self):
        self.assertIn('run a command', why(self.rate('a.slk', 'ID;P\r\nO;E\r\nNN;NAuto_open;ER1C1\r\nC;X1;Y1;EEXEC("calc")\r\nE\r\n')))
        self.assertEqual(self.rate('b.slk', 'ID;P\r\nC;X1;Y1;K"Total"\r\nC;X2;Y1;K42\r\nE\r\n')['reasons'], [])
        self.assertIn('network share', why(self.rate('a.theme', '[Theme]\r\nDisplayName=x\r\n[Control Panel\\Desktop]\r\nWallpaper=\\\\host.invalid\\s\\a.jpg\r\n')))
        self.assertEqual(self.rate('b.theme', '[Theme]\r\nDisplayName=x\r\n[Control Panel\\Desktop]\r\nWallpaper=%SystemRoot%\\web\\a.jpg\r\n')['reasons'], [])


class Pdf(unittest.TestCase):
    def reasons(self, body):
        r = E.new_result('x.pdf')
        E.analyze_pdf(r, b'%PDF-1.7\n' + body + b'\n%%EOF\n')
        return why(r)

    def test_plain_pdf_has_nothing(self):
        self.assertEqual(self.reasons(b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj'), '')

    def test_escaped_names_are_read(self):
        w = self.reasons(b'1 0 obj\n<< /Type /Catalog /Open#41ction 3 0 R >>\nendobj\n'
                         b'3 0 obj\n<< /S /J#61vaScript /J#53(app.alert(1)) >>\nendobj')
        self.assertIn('runs JavaScript automatically', w)

    def test_additional_actions_dictionary_without_a_space_counts(self):
        self.assertIn('runs JavaScript automatically', self.reasons(b'<< /AA<< /O 3 0 R >> >>\n<< /S /JavaScript /JS(x) >>'))

    def test_compressed_object_streams_are_unpacked(self):
        inner = zlib.compress(b'5 0 6 40 << /OpenAction 6 0 R >> << /S /JavaScript /JS (app.alert(1)) >>')
        w = self.reasons(b'4 0 obj\n<< /Type /ObjStm /N 2 /First 9 /Filter /FlateDecode /Length %d >>\nstream\n' % len(inner)
                         + inner + b'\nendstream\nendobj')
        self.assertIn('runs JavaScript automatically', w)

    def test_damaged_or_huge_object_streams_are_bounded(self):
        bomb = zlib.compress(b'A' * (40 * E.MB))
        body = b''.join(b'%d 0 obj\n<< /Type /ObjStm /Filter /FlateDecode >>\nstream\n' % i + bomb + b'\nendstream\nendobj\n'
                        for i in range(20))
        self.assertLessEqual(len(E.pdf_object_streams(body)), 8 * E.MB + 400)
        self.assertEqual(E.pdf_object_streams(b'<< /Type /ObjStm /Filter /FlateDecode >>\nstream\nnot zlib\nendstream'), b'')


class OnlineAnswers(unittest.TestCase):
    def check(self, hard):
        r = E.new_result('C:\\Users\\me\\Downloads\\tool.exe')
        r['kind'], r['sha256'], r['md5'] = 'pe', 'a' * 64, 'b' * 32
        if hard:
            E.add(r, 45, 'a definite finding', True)
        fake_dns = mock.Mock(stdout='text = "1700000000 80"')
        with mock.patch.object(E, 'http_json', return_value=(200, {'ProductName': 'Some Tool'})), \
                mock.patch.object(E.subprocess, 'run', return_value=fake_dns):
            E.online_checks(r, {})
        E.finalize(r)
        return r

    def test_database_listing_never_offsets_a_definite_finding(self):
        r = E.new_result('x.exe')
        r['kind'], r['sha256'], r['md5'] = 'pe', 'a' * 64, 'b' * 32
        E.add(r, 45, 'a definite finding', True)
        with mock.patch.object(E, 'http_json', return_value=(200, {'ProductName': 'Some Tool'})), \
                mock.patch.object(E.subprocess, 'run', return_value=mock.Mock(stdout='')):
            E.online_checks(r, {})
        self.assertFalse(any(p < 0 for p, _, _ in r['reasons']), r['reasons'])

    def test_dns_answer_alone_stops_at_high(self):
        r = self.check(hard=False)
        self.assertEqual(r['level'], 'high')
        self.assertFalse(r['known_malware'])


class NamedRules(unittest.TestCase):
    def test_failure_inside_the_rules_is_reported_not_swallowed(self):
        class Broken:
            def match(self, **k):
                raise TimeoutError('took too long')
        status = {}
        with mock.patch.object(Y, '_load', return_value=Broken()):
            self.assertEqual(Y.scan(b'some text', 'a.txt', status), [])
            self.assertTrue(status.get('error'))
            r = scan(write(os.path.join(_env.work_dir('yarafail'), 'a.ps1'), 'Write-Output "hi"\r\n'))
        self.assertTrue(r.get('incomplete'))
        self.assertNotEqual(r['verdict'], 'No threats found')

    def test_missing_rules_are_not_a_failure(self):
        status = {}
        with mock.patch.object(Y, '_load', return_value=None):
            self.assertEqual(Y.scan(b'some text', 'a.txt', status), [])
        self.assertFalse(status)


if __name__ == '__main__':
    unittest.main()


class TrustedLauncher(unittest.TestCase):
    """L1: a command started by a launcher the user trusts is lowered from Medium to Info, but never when it does
    something no developer tool has a reason to do. Ellis trusts no launcher unless the user lists it."""
    SIGNER = 'Example Tools, Inc.'

    def setUp(self):
        import syscheck as S
        self.addCleanup(S.set_trusted_launchers, '')
        S.set_trusted_launchers(self.SIGNER)

    def level(self, cmd, signer=SIGNER):
        import syscheck as S
        p = {'pid': 4242, 'ppid': 4000, 'name': 'powershell.exe', 'cmd': cmd,
             'path': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'}
        who = {'pid': 4000, 'name': 'claude.exe', 'path': r'C:\Users\me\AppData\Local\claude\claude.exe', 'signer': signer}
        with mock.patch.object(S, 'launcher', return_value=(who, 'claude.exe -> powershell.exe')), \
                mock.patch.object(E.V, 'own_child', return_value=False):
            out = [f for f in S.check_process(p, {4242: p}) if 'command' in f['title']]
        return out[0]['level'] if out else None

    def test_ordinary_developer_command_is_still_lowered(self):
        cmd = 'powershell -NoProfile -WindowStyle Hidden -EncodedCommand ' + 'QQBCAEMARABFAEYARwBIAEkASgBLAEwATQBOAE8AUABRAFIAUwBUAA=='
        self.assertEqual(self.level(cmd), 'info')
        self.assertEqual(self.level(cmd, signer='example tools, inc.'), 'info')     # Windows' case may differ
        self.assertEqual(self.level(cmd, signer='Somebody Else Ltd'), 'medium')
        self.assertEqual(self.level(cmd, signer='Example Tools, Inc. Fake'), 'medium')
        self.assertEqual(self.level(cmd, signer=''), 'medium')

    def test_no_launcher_is_trusted_by_default(self):
        import syscheck as S
        import protect as P
        self.assertEqual(P.DEFAULTS['trusted_launchers'], '')
        S.set_trusted_launchers(P.DEFAULTS['trusted_launchers'])
        cmd = 'powershell -NoProfile -WindowStyle Hidden -EncodedCommand ' + 'QQBCAEMARABFAEYARwBIAEkASgBLAEwATQBOAE8AUABRAFIAUwBUAA=='
        for signer in ('Anthropic, PBC', 'Microsoft Corporation', self.SIGNER):
            self.assertEqual(self.level(cmd, signer=signer), 'medium', signer)

    def test_setting_is_checked(self):
        import syscheck as S
        import protect as P
        self.assertEqual(S.parse_launchers('A, Inc.; B Ltd\nC'), ['A, Inc.', 'B Ltd', 'C'])
        self.assertTrue(P.valid_choice('trusted_launchers', ''))
        self.assertTrue(P.valid_choice('trusted_launchers', 'Example Tools, Inc.'))
        for bad in (None, 5, 'x' * 101, ';'.join('n%d' % i for i in range(11)), 'bad\x07name', 'y' * 513):
            self.assertFalse(P.valid_choice('trusted_launchers', bad), repr(bad)[:40])

    def test_antivirus_tampering_and_the_like_keep_their_level(self):
        for cmd in ('powershell -c "Set-MpPreference -DisableRealtimeMonitoring $true"',
                    'cmd /c vssadmin delete shadows /all /quiet',
                    'powershell -w hidden -c "wevtutil cl Security; wevtutil cl System"'):
            lv = self.level(cmd)
            self.assertIn(lv, ('medium', 'high', 'critical'), cmd)

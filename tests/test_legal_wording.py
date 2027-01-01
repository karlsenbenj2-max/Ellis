# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What Ellis tells people about itself has to be true and complete: what it does without asking, whose terms it
accepts for them, and how often it is wrong. A wrong statement here is a legal problem as well as an unkind one."""
import datetime
import json
import os
import re
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import agreement
import engine as E
import protect as P
import syscheck as S

ROOT = _env.ROOT


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return re.sub(r'\s+', ' ', f.read())


class ActsWithoutAsking(unittest.TestCase):
    """Ellis does two things without asking: it moves known malware to quarantine, and Gatekeeper pauses programs."""

    def test_gatekeeper_is_on_by_default(self):
        self.assertEqual(P.DEFAULTS['gatekeeper'], 'block', 'the texts below say it is on by default: change them too')

    def test_both_setups_name_both(self):
        for parts in (('native', 'EllisNative', 'Setup', 'Wizard.cs'), ('installer', 'wizard', 'setup.html')):
            t = read(*parts)
            self.assertNotIn('with one exception', t, parts)
            m = re.search(r'Only what you ask for, with two exceptions.{0,900}', t)
            self.assertTrue(m, parts)
            self.assertIn('moved into quarantine', m.group(0), parts)
            self.assertIn('Gatekeeper pauses each new program that starts from outside Windows and Program Files', m.group(0), parts)
            self.assertIn('or that could not be checked', m.group(0), parts)

    def test_first_run_page_says_programs_are_paused(self):
        for parts in (('native', 'EllisNative', 'Views', 'WelcomeView.cs'), ('ui', 'index.html')):
            self.assertRegex(read(*parts), r'It watches quietly.{0,400}is paused for up to 3 seconds while Ellis checks it, and a risky one stays paused', parts)

    def test_detections_page(self):
        t = read('DETECTIONS.md')
        self.assertNotIn("doesn't block programs from starting", t)
        self.assertRegex(t, r'Gatekeeper pauses, and asks\.\*\* It is on by default')

    def test_the_full_terms_say_it_too(self):
        t = read('TERMS.md')
        for x in ('without asking you each time', 'Automatic quarantine. Ellis moves a file', 'Gatekeeper. While real-time protection is on',
                  'for up to 3 seconds while it checks it', 'unsaved work in it is lost', 'you can switch both off'):
            self.assertIn(x, t)
        self.assertNotIn('Ellis asks before it changes anything important', t)

    def test_the_terms_say_what_gatekeeper_does_not_stop(self):
        import gatekeeper as G
        t = read('TERMS.md')
        for x in (f'not finished after {G.HOLD_DEADLINE:.0f} seconds, the program goes on', f'at most {G.MAX_HELD} programs at a time',
                  'does not keep a program with a valid digital signature paused', 'cannot pause programs that run as administrator'):
            self.assertIn(x, t)
        self.assertIn(f'for up to {G.HOLD_DEADLINE:.0f} seconds while it checks them', agreement.RULES[2])
        self.assertIn('Gatekeeper cannot pause every program or check each one in time', agreement.RULES[2])

    def test_the_terms_name_pages_that_exist(self):
        finder = read('native', 'EllisNative', 'Views', 'SettingsFinder.cs')
        for page in re.findall(r'Settings > (Data and about|[A-Z][a-z]+)', read('TERMS.md')):
            self.assertIn(f'"{page}"', finder)

    def test_gatekeeper_is_not_said_to_leave_installed_or_signed_programs_alone(self):
        for f in ('README.md', 'DETECTIONS.md', 'TERMS.md'):
            t = read(f)
            self.assertIn('outside Windows and Program Files', t, f)
            self.assertNotIn('never touches Windows, installed programs', t, f)
        # apps installed only for the user are in AppData: "your own folders" does not tell people they are covered
        for f in ('singularity.py', 'ui/index.html', 'ui/app.js', 'native/EllisNative/Views/SettingsExtras.cs', 'native/EllisNative/Views/BlockedView.cs'):
            t = read(*f.split('/'))
            self.assertIn('outside Windows and Program Files', t, f)
            self.assertNotRegex(t, r'[Pp]rograms? (in|that starts from)( one of)? your own folders', f)
            self.assertNotIn('or on programs with a valid signature', t, f)

    def test_no_promise_that_a_paused_program_loses_nothing(self):
        for f in ('app.py', 'gatekeeper.py'):
            self.assertNotRegex(read(f).lower(), r"nothing (is|it was doing is) lost", f)


class ReasonsNameTheirSource(unittest.TestCase):
    """A reason may say what was seen and who says so. It may not state a guess about somebody's program as a fact."""

    def reasons(self, path, iocs=None, **r):
        r = dict({'name': os.path.basename(path), 'reasons': [], 'details': {}, 'sha256': '', 'sha1': '', 'md5': '', 'known_malware': False}, **r)
        lists = {k: set(map(str.lower, v)) for k, v in E.DEFAULT_IOCS.items() if k != '_note'}
        for k, v in (iocs or {}).items():
            lists[k] = lists[k] | set(v)
        with mock.patch.object(E, 'IOCS', lists), mock.patch.object(E, 'user_writable', return_value=True):
            E.ioc_checks(r, path)
        return r

    def test_a_file_name_alone_is_no_proof(self):
        r = self.reasons(r'C:\Users\you\AppData\Local\Programs\Some Tool\picoor.exe')
        self.assertEqual([(p, t) for p, t, h in r['reasons']], [(20, 'has a file name that malware has also used (picoor.exe)')])
        self.assertFalse(r['reasons'][0][2], 'a valid signature must be able to lower it')
        self.assertFalse(r['known_malware'])
        r = self.reasons(r'C:\x\mine.exe', {'names': ['mine.exe']})           # the user's own list keeps its weight
        self.assertEqual([(p, t) for p, t, h in r['reasons']], [(45, 'has a file name on the list you added to Ellis (mine.exe)')])

    def test_a_listed_fingerprint_says_whose_list(self):
        with mock.patch.dict(E.DEFAULT_IOCS, {'sha1': ['d' * 40]}):
            r = self.reasons(r'C:\x\a.exe', sha1='d' * 40)
        self.assertIn("on Ellis's built-in list", r['reasons'][0][1])
        r = self.reasons(r'C:\x\a.exe', {'sha256': ['c' * 64]}, sha256='c' * 64)
        self.assertIn('on the list you added to Ellis', r['reasons'][0][1])

    def test_a_listed_site_says_whose_list(self):
        r = {'reasons': [], 'known_malware': False}
        E.judge_url(r, 'https://' + E.DEFAULT_IOCS['domains'][0] + '/a')
        self.assertTrue(any("on Ellis's built-in list of malware sites" in t for p, t, h in r['reasons']), r['reasons'])

    # What 1.7.8 and older wrote into every user's iocs.json the first time Ellis started.
    OLD_COPY = {
        '_note': 'Add your own known-bad hashes / names / domains here. Lower-case.',
        'sha1': ['97c2d7409886ec46946dcea80a4777f44467d43d', '7a04822ba59d877320a7f9d8ac4619286b8d4423'],
        'sha256': [], 'md5': [],
        'names': ['picoor.exe', 'twake.exe', 'omegaregist.exe', 'telixregistry.lnk'],
        'folders': ['uartcompiler', 'techmaxlitetechsoft', 'mtuedpsqngwomkzzsooewc'],
        'domains': ['gskill.cfd', 'files.skyrage.de'],
        'strings': ['cee79378', '035c4aa7', '85.217.144.130', '107.189.3.101', 'files.skyrage.de'],
    }

    def load(self, content):
        """load_iocs() with this iocs.json, and what the file holds afterwards."""
        d = _env.work_dir('iocs')
        p = os.path.join(d, 'iocs.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(content, f)
        with mock.patch.object(E, 'APP_DIR', d):
            lists = E.load_iocs()
        with open(p, encoding='utf-8') as f:
            return lists, json.load(f)

    def test_a_genuine_program_that_malware_misused_is_not_called_malware(self):
        """The G.SKILL attackers carried their code in with the genuine, signed Twake.exe. Ellis had its name and its
        fingerprint on the list, so it would have called Twake's own program reported malware."""
        for lists in (None, self.load(self.OLD_COPY)[0]):               # a new install, and one with the old copy
            for sha1 in self.OLD_COPY['sha1']:
                r = self.reasons(r'C:\Users\you\AppData\Local\Programs\Twake\twake.exe', lists, sha1=sha1)
                self.assertEqual((r['reasons'], r['known_malware']), ([], False))

    def test_an_old_copy_of_the_list_loses_only_what_ellis_took_back(self):
        lists, kept = self.load(self.OLD_COPY)
        self.assertEqual(lists, {k: set(v) for k, v in E.DEFAULT_IOCS.items() if k != '_note'})
        self.assertEqual(kept, self.OLD_COPY, "the user's file is theirs: read, never rewritten")
        mine = dict(self.OLD_COPY, sha1=self.OLD_COPY['sha1'] + ['e' * 40], names=['Mine.exe'], strings=['cee79378', 'my own marker'])
        lists, kept = self.load(mine)
        self.assertEqual((lists['sha1'], lists['names'], lists['strings']), ({'e' * 40}, {'mine.exe'}, {'my own marker'}))

    def test_no_built_in_marker_can_turn_up_by_chance(self):
        """Eight hex digits (the start of a random folder name) turn up by chance in long lists of fingerprints."""
        for s in E.DEFAULT_IOCS['strings']:
            self.assertNotRegex(s, r'^[0-9a-f]{1,31}$', s)
            self.assertGreaterEqual(len(s), 10, s)

    def test_every_built_in_entry_has_a_source_in_the_notices(self):
        notices = read('LICENSES.txt').lower()
        for k, v in E.DEFAULT_IOCS.items():
            for s in v if k != '_note' else ():
                self.assertIn(s, notices, f'{k}: say in LICENSES.txt where this comes from')

    def test_the_label_passes_on_a_report(self):
        r = {'reasons': [], 'known_malware': True, 'bomb': False, 'signed_valid': False, 'kind': 'pe', 'error': ''}
        self.assertIn("v = 'Reported as malware'", read('engine.py'))
        for f in ('engine.py', 'app.py', 'DETECTIONS.md', 'TERMS.md'):
            self.assertNotIn('Listed as known malware', read(f), f)
        self.assertTrue(r)

    def test_a_port_names_no_culprit(self):
        for port in S.BAD_PORTS:
            self.assertIn('other programs can use it too', S.port_note(port))

    def test_no_reason_calls_something_proven_malware_by_its_name_or_looks(self):
        for f in ('engine.py', 'syscheck.py', 'protect.py', 'aegis.py', 'app.py'):
            t = read(f)
            for bad in ('has the same name as known malware', 'imitates the name of', 'is not signed by them', 'treat the PC as infected',
                        'closely matches known malware', 'matches known malware', 'pretends to be a folder'):
                self.assertNotIn(bad, t, f)

    def test_the_page_about_ratings_admits_the_names_ellis_knows(self):
        t = read('DETECTIONS.md')
        self.assertNotIn('no lists of companies or products', t)
        m = re.search(r'about (\d+) drivers', t)
        self.assertTrue(m)
        self.assertLessEqual(abs(int(m.group(1)) - len(S.VULN_DRIVERS)), 3)


class Privacy(unittest.TestCase):
    def test_everything_that_is_kept_and_read_is_on_the_page(self):
        t = read('PRIVACY.md')
        for x in ('Ellis-setup.log', 'Ellis-uninstall.log', r'HKLM\SOFTWARE\Ellis', 'Ellis recovered', 'tripwire', 'sometimes contain a password',
                  'history, to find traces', 'administrator accounts', 'browser extensions', 'If other people use this PC', 'Windows may send an error report'):
            self.assertIn(x, t)
        self.assertNotIn('Everything Ellis keeps is in', t)
        self.assertNotIn('follows them as good practice', t)

    def test_no_page_says_that_only_fingerprints_are_sent(self):
        for parts in (('README.md',), ('LICENSES.txt',), ('ui', 'index.html'), ('native', 'EllisNative', 'Views', 'WelcomeView.cs'),
                      ('native', 'EllisNative', 'Views', 'SettingsView.cs'), ('native', 'EllisNative', 'Setup', 'Wizard.cs')):
            t = read(*parts)
            for bad in ('fingerprints only', 'only fingerprints', 'Only the fingerprint is sent', "only a file's fingerprint is sent", '(hashes) only', 'only file fingerprints'):
                self.assertNotIn(bad, t, parts)

    def test_terms_describe_the_cryptography_that_is_there(self):
        t = read('TERMS.md')
        self.assertNotIn('cryptography only for hashing', t)
        for x in ('check digital signatures', 'keep your service keys encrypted', 'connect securely'):
            self.assertIn(x, t)


class Licences(unittest.TestCase):
    """Ellis.exe carries other people's work. Their notices have to travel with it, and be true."""
    FILES = ('GPL-3.0.txt', 'LGPL-3.0.txt', 'Apache-2.0.txt', 'Ellis-additional-permission.txt', 'dotnet-MIT.txt', 'dotnet-library-license.txt',
             'dotnet-THIRD-PARTY-NOTICES.txt', 'wpf-THIRD-PARTY-NOTICES.txt', 'winforms-THIRD-PARTY-NOTICES.txt', 'python-incorporated-software.txt')

    def test_every_licence_text_is_there_and_named(self):
        with open(os.path.join(ROOT, 'LICENSES.txt'), encoding='utf-8') as f:
            t = f.read()
        for name in self.FILES:
            self.assertGreater(os.path.getsize(os.path.join(ROOT, 'licenses', name)), 900, name)
            self.assertIn(f'licenses\\{name}', t, name)
        for x in ('coreclr', 'PresentationNative_cor3.dll', 'wpfgfx_cor3.dll', 'vcruntime140_cor3.dll', 'D3DCompiler_47_cor3.dll',
                  'Avast Software', 'TLSH', 'The FreeType Project', 'Independent JPEG Group', 'Changes made to Python'):
            self.assertIn(x, t)

    def test_they_are_packed_with_the_app(self):
        self.assertIn("(Join-Path $Guardian 'licenses') -Destination $App -Recurse", read('native', 'build-engine.ps1'))
        self.assertIn('cp -r licenses ', read('build-scan.sh'))

    def test_the_notices_are_for_the_net_version_that_ships(self):
        """Another .NET needs its own notices: copy LICENSE.TXT and THIRD-PARTY-NOTICES.TXT from its runtime pack, read
        dotnet/core's license-information-windows.md again, change LICENSES.txt (A1), then this."""
        for parts in (('native', 'EllisNative', 'Ellis.csproj'), ('native', 'tests', 'unit', 'UnitTests.csproj')):
            self.assertIn('<TargetFramework>net10.0-windows', read(*parts), parts)
        self.assertIn('A1. .NET 10 runtime', read('LICENSES.txt'))
        self.assertIn('.NET 10 runtime', read('app.py'))
        self.assertTrue(json.loads(read('global.json'))['sdk']['version'].startswith('10.0.'), 'the build must not pick a newer SDK by itself')

    def test_the_net_inside_still_gets_security_fixes(self):
        """Windows Update can't fix the .NET packed into Ellis.exe. 1.7.7 still carried .NET 8 a month after Microsoft had
        stopped fixing it (10 November 2026). .NET 10 ends on 14 November 2028: move on before that, then change this."""
        proj = read('native', 'EllisNative', 'Ellis.csproj')
        self.assertRegex(proj, r"Condition=\"'\$\(SelfContained\)' == 'true'\"> <RuntimeFrameworkVersion>10\.0\.\d+</RuntimeFrameworkVersion>")
        self.assertGreaterEqual(int(re.search(r'<RuntimeFrameworkVersion>10\.0\.(\d+)<', proj).group(1)), 16)
        self.assertLess(datetime.date.today(), datetime.date(2028, 11, 14))

    def test_the_additional_permission_is_mentioned_where_the_licence_is(self):
        for f in ('README.md', 'CONTRIBUTING.md', 'LICENSES.txt'):
            self.assertIn('Ellis-additional-permission.txt', read(f), f)

    def test_nothing_says_the_documents_are_in_the_install_folder(self):
        for f in ('TERMS.md', 'app.py', 'native/EllisNative/Views/SettingsExtras.cs', 'ui/index.html'):
            t = read(*f.split('/'))
            self.assertNotIn('in the install folder', t, f)
        self.assertIn('OpenDoc("licence-texts")', read('native', 'EllisNative', 'Views', 'SettingsExtras.cs'))


class OtherPeoplesTerms(unittest.TestCase):
    def test_update_question_says_licence_terms_are_accepted(self):
        self.assertIn('--accept-package-agreements', read('tools.py'))
        for parts in (('native', 'EllisNative', 'Views', 'ToolsView.cs'), ('ui', 'app.js')):
            t = read(*parts)
            self.assertIn('Pressing Update accepts, for you, the licence terms of each app listed', t, parts)
            self.assertIn('accepts the terms of its sources', t, parts)


class MeasuredClaims(unittest.TestCase):
    def test_aegis_figures_name_what_they_were_measured_on(self):
        t = read('DETECTIONS.md')
        m = re.search(r'\*\*Measured mistakes\.\*\*.*?\*\*Limits', t)
        self.assertTrue(m)
        self.assertIn("wasn't trained on", m.group(0))
        self.assertIn('not a promise', m.group(0))

    def test_aegis_figures_are_for_the_model_that_ships(self):
        """A new model needs new figures: measure it, change DETECTIONS.md, then this date."""
        with open(os.path.join(ROOT, 'aegis_model.json'), encoding='utf-8') as f:
            head = f.read(4000)
        self.assertEqual(re.search(r'"released":\s*("[^"]+")', head).group(1), json.dumps('2026-12-13T11:47:52Z'))

    def test_it_is_not_described_as_a_lookup_of_known_programs(self):
        for f in ('README.md', 'DETECTIONS.md'):
            self.assertNotRegex(read(f), r'compares .{0,80}with millions of', f)


if __name__ == '__main__':
    unittest.main()

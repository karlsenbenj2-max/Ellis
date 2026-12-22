# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The main points of the terms, which everyone confirms first, and ellis-scan, the command-line file checker for
Linux and macOS. Every place that shows the points must show the same ones, and nothing is checked before that."""
import contextlib
import io
import json
import os
import re
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import agreement
import engine as E
import ellis_scan
import selftest as T

ROOT = _env.ROOT


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


def flat(s):
    """Text with HTML tags and entities removed and spaces collapsed, for comparing wording across files."""
    s = re.sub(r'<[^>]+>', ' ', s).replace('&quot;', '"').replace('&amp;', '&').replace('&#39;', "'")
    return re.sub(r'\s+', ' ', s)


class Rules(unittest.TestCase):
    def test_every_copy_shows_the_same_rules(self):
        for name, text in (('TERMS.md', read('TERMS.md')), ('setup.html', read('installer', 'wizard', 'setup.html')),
                           ('index.html', read('ui', 'index.html')), ('README.md', read('README.md')),
                           ('AgreeView.cs', read('native', 'EllisNative', 'Views', 'AgreeView.cs'))):
            t = flat(text)
            for i, r in enumerate(agreement.RULES, 1):
                self.assertIn(r, t, f'{name} lacks rule {i}')
            self.assertNotIn('Do you agree to these rules', t, name)

    def test_the_sentence_next_to_the_tick_box_is_the_same_everywhere(self):
        for parts in (('ui', 'index.html'), ('installer', 'wizard', 'setup.html'), ('native', 'EllisNative', 'Views', 'AgreeView.cs')):
            t = flat(read(*parts))
            for half in agreement.CONFIRM.split('. ', 1):
                self.assertIn(half.rstrip('.'), t, parts)
            self.assertIn(agreement.TITLE, t, parts)
        # Setup takes the title, the sentence, the points and the full terms from one file made from agreement.py
        self.assertIn("'confirm': A.CONFIRM", read('native', 'build-engine.ps1'))
        self.assertIn('Ui.T(Rules.Confirm', read('native', 'EllisNative', 'Setup', 'Wizard.cs'))

    def test_ellis_scan_version_matches_the_app(self):
        m = re.search(r"^VERSION = '([\d.]+)'", read('app.py'), re.M)
        self.assertEqual(ellis_scan.VERSION, m.group(1))

    def test_terms_version_matches(self):
        self.assertIn(f'Terms version {agreement.TERMS_VERSION},', read('TERMS.md'))

    def test_no_wording_that_could_be_unfair_or_misleading(self):
        # The user's rights come first and the rest is subject to them. An absolute "never responsible" or a promise to
        # pay for any damage is not used: see agreement.py.
        t = ' '.join(agreement.RULES).lower()
        self.assertTrue(agreement.RULES[0].startswith('Your legal rights come first.'))
        self.assertIn('australian consumer law', agreement.RULES[0].lower())
        self.assertIn('subject to this one', agreement.RULES[0])
        self.assertIn('subject to point 1, the authors do not accept responsibility', t)
        for bad in ('indemnif', 'any and all', 'under no circumstances', 'pay for any', 'compensate'):
            self.assertNotIn(bad, t)

    def test_what_ellis_does_by_itself_is_said_before_it_does_it(self):
        t = ' '.join(agreement.RULES)
        for x in ('without asking you each time', 'moves a file into quarantine', 'Gatekeeper pauses programs', 'unsaved work',
                  'You can switch both off', 'If other people use the computer, tell them', 'Never use it to watch anyone'):
            self.assertIn(x, t)

    def test_the_record_also_names_the_full_terms(self):
        import hashlib
        full = hashlib.sha256(read('TERMS.md').encode('utf-8')).hexdigest()
        self.assertTrue(agreement.stamp('test').endswith(f'|rules sha256 {agreement.digest()}|terms sha256 {full}'))
        with mock.patch.object(agreement, 'open', side_effect=OSError, create=True):    # not there: the rest still counts
            self.assertTrue(agreement.stamp('test').endswith(f'|rules sha256 {agreement.digest()}'))

    def test_record_keeps_history(self):
        d = _env.work_dir('agree')
        self.assertFalse(agreement.accepted(d))
        agreement.record(d, 'test 1')
        agreement.record(d, 'test 2')
        self.assertTrue(agreement.accepted(d))
        lines = open(agreement.record_path(d), encoding='utf-8').read().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn(agreement.digest(), lines[0])

    def test_older_version_must_be_agreed_again(self):
        d = _env.work_dir('agree-old')
        with open(agreement.record_path(d), 'w', encoding='utf-8') as f:
            f.write('2026-01-01|Ellis 1.1.3|terms version 2|rules sha256 x\n2026-12-20|Ellis 1.7.7|terms version 4|rules sha256 x\n')
        self.assertFalse(agreement.accepted(d))


class App(unittest.TestCase):
    def test_first_run_screen_needs_a_tick(self):
        html, js = read('ui', 'index.html'), read('ui', 'app.js')
        self.assertIn('id="agree"', html)
        self.assertIn(agreement.TITLE, html)
        self.assertIn('id="agreeTick"', html)
        self.assertIn('agree_rules', js)

    def test_core_records_agreement(self):
        import app
        d = _env.work_dir('agree-app')
        with mock.patch.object(app.E, 'APP_DIR', d):
            self.assertFalse(app.Core.rules_agreed())
            self.assertTrue(app.Core.agree_rules())
            self.assertTrue(app.Core.rules_agreed())


class SetupRecord(unittest.TestCase):
    def test_agreeing_in_setup_counts_for_the_app(self):
        from tests.test_installer import SETUP
        d = _env.work_dir('agree-setup')
        with mock.patch.object(SETUP.C, 'data_dir', return_value=d):
            SETUP.record_rules('test')
        self.assertTrue(agreement.accepted(d))

    def test_a_failure_does_not_stop_the_install(self):
        from tests.test_installer import SETUP
        with mock.patch.object(SETUP.agreement, 'record', side_effect=OSError('read-only')):
            SETUP.record_rules('test')                   # no exception


class Scan(unittest.TestCase):
    def setUp(self):
        try:
            os.remove(agreement.record_path(E.APP_DIR))
        except OSError:
            pass
        self.dir = _env.work_dir('scan')

    def run_cli(self, *args, stdin=''):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e), mock.patch('sys.stdin', io.StringIO(stdin)):
            code = ellis_scan.main(list(args))
        return code, o.getvalue(), e.getvalue()

    def clean_file(self):
        p = os.path.join(self.dir, 'notes.txt')
        with open(p, 'w') as f:
            f.write('shopping list\n')
        return p

    def test_nothing_is_checked_until_the_rules_are_agreed(self):
        code, o, e = self.run_cli(self.clean_file())
        self.assertEqual(code, 3)
        self.assertEqual(o, '')
        self.assertIn(agreement.TITLE.upper(), e)
        self.assertIn('--accept-terms', e)
        self.assertFalse(agreement.accepted(E.APP_DIR))

    def test_a_file_the_user_allowed_does_not_stop_the_check(self):
        # an allowed file comes back with the level 'clean', which is not one of LEVELS: the check stopped with
        # "ValueError: 'clean' is not in list"
        p = self.clean_file()
        allowed = {'path': p, 'level': 'clean', 'score': 0, 'verdict': 'Allowed by you', 'reasons': [], 'allowed': True}
        with mock.patch.object(E, 'scan_files', return_value=iter([allowed])):
            code, o, e = self.run_cli('--accept-terms', p)
        self.assertEqual(code, 0, e)
        self.assertIn('Checked 1 file(s): 0 rated Medium or above.', o)

    def test_clean_file_exits_0(self):
        code, o, _ = self.run_cli('--accept-terms', self.clean_file())
        self.assertEqual(code, 0)
        self.assertIn('Checked 1 file(s): 0 rated Medium or above.', o)
        self.assertTrue(agreement.accepted(E.APP_DIR))

    def test_samples_are_flagged_and_left_alone(self):
        T.D = os.path.join(self.dir, 'samples')
        exp = T.make_samples()
        before = sorted(os.listdir(T.D))
        code, o, _ = self.run_cli('--accept-terms', '--json', T.D)
        self.assertEqual(code, 1)
        rows = {os.path.basename(r['path']): r for r in map(json.loads, o.splitlines())}
        self.assertLessEqual(set(exp), set(rows))     # on Linux the Zone.Identifier stream is a separate file
        for name, want in exp.items():
            if want == 'low':
                self.assertEqual(rows[name]['level'], 'low', name)
            else:
                self.assertGreaterEqual(E.LEVELS.index(rows[name]['level']), E.LEVELS.index(want), name)
        self.assertEqual(sorted(os.listdir(T.D)), before)       # never moves or deletes anything

    def test_missing_path(self):
        code, _, e = self.run_cli('--accept-terms', os.path.join(self.dir, 'nope'))
        self.assertEqual(code, 2)
        self.assertIn('not found', e)

    def test_rules_flag_prints_rules(self):
        code, o, _ = self.run_cli('--rules')
        self.assertEqual(code, 0)
        self.assertIn('9. The full Terms of Use', o)
        self.assertIn('1. Your legal rights come first.', o)

    def test_offline(self):
        with mock.patch.object(E, 'scan_files', wraps=E.scan_files) as sf:
            self.run_cli('--accept-terms', self.clean_file())
        self.assertEqual(sf.call_args[0][1], {'defender': False, 'online': False})


if __name__ == '__main__':
    unittest.main()


class ReviewFixes(unittest.TestCase):
    """Bugs found in the 1.2 review, each pinned by a test."""

    def test_no_signature_verdict_off_windows(self):
        # Off Windows, Authenticode can't be checked: no verdict at all, never a false "untrusted certificate".
        p = os.path.join(_env.work_dir('sig'), 'a.exe')
        with open(p, 'wb') as f:
            f.write(b'MZ' + b'\0' * 64)
        with mock.patch.object(E, 'IS_WINDOWS', False), mock.patch.object(E, 'cache_get', return_value=None):
            self.assertEqual(E.check_signatures([p]), {})

    def test_no_data_migration_off_windows(self):
        with mock.patch.object(E, 'IS_WINDOWS', False), mock.patch.object(E.os.path, 'isdir', return_value=True):
            self.assertFalse(E.migrate_old_data())

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'named pipes are a Unix thing')
    def test_folder_with_a_pipe_does_not_hang(self):
        d = _env.work_dir('fifo')
        os.mkfifo(os.path.join(d, 'pipe'))
        with open(os.path.join(d, 'a.txt'), 'w') as f:
            f.write('x')
        self.assertEqual([os.path.basename(p) for p in E.iter_files(d)], ['a.txt'])

    def test_prompt_never_goes_to_stdout(self):
        d = _env.work_dir('prompt')
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e), mock.patch('sys.stdin', io.StringIO('yes\n')):
            self.assertTrue(ellis_scan.ask_agreement(d, False, True))
        self.assertEqual(o.getvalue(), '')
        self.assertIn('Type "yes" to confirm', e.getvalue())
        self.assertNotIn('point 3 says', e.getvalue().split('9. The full', 1)[1])       # point 3 is about Windows

    def test_unwritable_data_folder_is_an_error_not_a_finding(self):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e), \
                mock.patch.object(agreement, 'accepted', return_value=False), \
                mock.patch.object(agreement, 'record', side_effect=PermissionError('read-only')):
            self.assertEqual(ellis_scan.main(['--accept-terms', ROOT]), 2)
        self.assertIn('error', e.getvalue())

    @unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
    def test_app_does_nothing_on_its_own_until_agreed(self):
        import app

        class Fake:
            agreed = False
            rules_agreed = lambda self: self.agreed      # noqa: E731
        f, ran = Fake(), []
        app.Core.when_rules_agreed(f, lambda: ran.append(1))
        self.assertEqual(ran, [])                       # not agreed: nothing starts
        f.agreed = True
        with mock.patch.object(app.threading, 'Thread') as th:
            app.Core.rules_now_agreed(f)
        th.assert_called_once()
        th.call_args.kwargs['target']()
        self.assertEqual(ran, [1])
        f2, ran2 = Fake(), []
        f2.agreed = True
        app.Core.when_rules_agreed(f2, lambda: ran2.append(1))
        self.assertEqual(ran2, [1])                     # already agreed: starts at once

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The "Do you agree to these rules?" agreement, and ellis-scan, the command-line file checker for Linux and macOS.
Every place that shows the rules must show the same ones, and nothing is checked before they are agreed."""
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
                           ('index.html', read('ui', 'index.html')), ('README.md', read('README.md'))):
            t = flat(text)
            for i, r in enumerate(agreement.RULES, 1):
                self.assertIn(r, t, f'{name} lacks rule {i}')

    def test_ellis_scan_version_matches_the_app(self):
        m = re.search(r"^VERSION = '([\d.]+)'", read('app.py'), re.M)
        self.assertEqual(ellis_scan.VERSION, m.group(1))

    def test_terms_version_matches(self):
        self.assertIn(f'Terms version {agreement.TERMS_VERSION},', read('TERMS.md'))

    def test_no_wording_that_could_be_unfair_or_misleading(self):
        # An absolute "never responsible" or a promise to pay for any damage is not used: see agreement.py.
        t = ' '.join(agreement.RULES).lower()
        self.assertIn('to the extent the law allows', t)
        self.assertIn('consumer law', t)
        for bad in ('indemnif', 'any and all', 'under no circumstances', 'pay for any', 'compensate'):
            self.assertNotIn(bad, t)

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
            f.write('2026-01-01|Ellis 1.1.3|terms version 2|rules sha256 x\n')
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

    def test_offline(self):
        with mock.patch.object(E, 'scan_files', wraps=E.scan_files) as sf:
            self.run_cli('--accept-terms', self.clean_file())
        self.assertEqual(sf.call_args[0][1], {'defender': False, 'online': False})


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Trust signals: every rules version is in the public log, the "Report wrong rating" form carries no file names or
folders, and each threat list's last result is kept."""
import hashlib
import os
import subprocess
import sys
import unittest
import urllib.parse
from unittest import mock

from tests import _env
import coderules as C
import engine as E

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_PIN = ('2027-01-01.152', '550d56efaeb98a57fd859f99752dc561b01bb38fbad4a2c4a1a2eb7bb66cd7e0')


LOCAL = C.group_names('S-1-5-32-544', 'S-1-5-32-555')


def _plain(x):
    """A rule table as text that is the same on every run (sets have no fixed order; Near has no useful repr)."""
    if isinstance(x, (set, frozenset)):
        return 'set(' + ','.join(sorted(_plain(v) for v in x)) + ')'
    if isinstance(x, (list, tuple)):
        return '[' + ','.join(_plain(v) for v in x) + ']'
    if isinstance(x, E.Near) and type(x) is not E.Near:             # a kind of its own in coderules.py
        return type(x).__name__ + '(' + ','.join(k + '=' + _plain(getattr(v, 'pattern', v) if k != 'parts' else [p.pattern for p in v])
                                                 for k, v in sorted(vars(x).items())) + ')'
    if isinstance(x, E.Near):
        return 'Near(' + _plain([s.pattern for s in x.steps]) + _plain(x.gaps) + ')'
    if isinstance(x, str):
        for name in LOCAL:                                          # what Windows calls some groups depends on its language
            x = x.replace('|' + name, '')
    return repr(x)


def rules_fingerprint():
    """Worked out in a fresh Python with a fixed hash seed: some rules join a set into one pattern, and the order
    of a set of words changes from run to run otherwise."""
    out = subprocess.run([sys.executable, '-c', 'from tests import test_trust_signals as T; print(T._fingerprint())'],
                         cwd=ROOT, env=dict(os.environ, PYTHONHASHSEED='0'), capture_output=True, text=True, check=True)
    return out.stdout.split()[-1]


def _fingerprint():
    h = hashlib.sha256()
    for table in (E.API_RULES, E.STR_RULES, E.SCRIPT_RULES, E.JAR_RULES, E.COMMAND_RULES, C.RULES):
        h.update(_plain(table).encode())
    with open(os.path.join(ROOT, 'yara_rules', 'ellis.yar'), 'rb') as f:
        h.update(f.read().replace(b'\r\n', b'\n'))
    return h.hexdigest()


class DetectionLog(unittest.TestCase):
    def test_current_rules_version_is_logged(self):
        with open(os.path.join(ROOT, 'DETECTION-CHANGES.md'), encoding='utf-8') as f:
            log = f.read()
        self.assertIn(f'## {E.RULES_REV}\n', log, 'add an entry for the new RULES_REV to DETECTION-CHANGES.md')

    def test_rules_do_not_change_without_a_new_rules_version(self):
        """The check above only sees a new RULES_REV. This one sees rules that changed under the same RULES_REV: the
        YARA rules and the six rule tables are fingerprinted together with it. Rules written as code are not
        covered: for those, bumping RULES_REV is still up to whoever changes them."""
        self.assertEqual((E.RULES_REV, rules_fingerprint()), RULES_PIN,
                         'Detection rules changed. Bump RULES_REV in engine.py, add an entry to DETECTION-CHANGES.md, '
                         'then put the new pair in RULES_PIN in this file.')


class ReportWrong(unittest.TestCase):
    def test_form_has_only_fingerprint_rating_and_reasons(self):
        import app
        sha = 'ab' * 32
        url = app.Core.report_wrong_url(sha, 'medium', [[20, 'reads browser passwords'], [-5, 'signed'], 'junk'])
        u = urllib.parse.urlsplit(url)
        self.assertEqual((u.scheme, u.netloc, u.path), ('https', 'github.com', '/karlsenbenj2-max/Ellis/issues/new'))
        q = dict(urllib.parse.parse_qsl(u.query))
        self.assertEqual(q['template'], 'wrong-detection.yml')
        self.assertEqual(q['sha256'], sha)
        self.assertIn('+20 reads browser passwords', q['reasons'])
        self.assertEqual(set(q), {'template', 'title', 'sha256', 'reasons', 'version'})   # no name, no path

    def test_no_fingerprint_no_form(self):
        import app
        self.assertIsNone(app.Core.report_wrong_url('not-a-hash', 'low', []))

    def test_form_fields_exist(self):
        with open(os.path.join(ROOT, '.github', 'ISSUE_TEMPLATE', 'wrong-detection.yml'), encoding='utf-8') as f:
            form = f.read()
        for field in ('id: sha256', 'id: reasons', 'id: version'):
            self.assertIn(field, form)


class FeedStatus(unittest.TestCase):
    def setUp(self):
        try:
            os.remove(E.INTEL_FILE)
        except OSError:
            pass

    def tearDown(self):
        self.setUp()
        E.intel_reload()

    def test_each_list_reports_separately(self):
        def fetch(url, limit=0):
            if 'urlhaus' in url:
                raise OSError('timed out')
            return b'"x", "' + b'a' * 64 + b'"\n'
        with mock.patch.object(E, '_fetch', side_effect=fetch), \
                mock.patch.object(E, '_threatfox', return_value=({}, set(), {}, {})):
            E.intel_update('TEST-key-0123456789abcd', force=True)
        f = E.intel_status()['feeds']
        self.assertTrue(f['MalwareBazaar']['ok'])
        self.assertIn('timed out', f['URLhaus']['error'])
        self.assertTrue(f['ThreatFox']['ok'])


class NumberedFolders(unittest.TestCase):
    def points(self, *below):
        r = E.file_result('\\'.join(['C:', 'Users', 'someone', 'AppData', 'Local', 'Temp', *below]), 10)
        r['kind'] = 'script'
        with mock.patch.object(E, 'user_writable', return_value=True):
            E.location_checks(r, r['path'])
        return sum(p for p, t, _ in r['reasons'] if 'randomly named folder' in t)

    def test_a_number_counts_where_malware_lies_and_not_for_a_work_folder(self):
        self.assertEqual(self.points('123456789012', 'a.ps1'), 12)
        self.assertEqual(self.points('123456789012', 'bin', 'a.ps1'), 12)
        self.assertEqual(self.points('tool', '123456789012', 'work', 'video', 'a.py'), 0)
        self.assertEqual(self.points('tool', '12345678', 'a.py'), 0)
        for letters in ('QWRTPSDFGHKL', 'x7Kq2Zp9Lw4Rt8Vb3Nm6'):                         # letters: the same
            self.assertEqual(self.points(letters, 'a.ps1'), 12)
            self.assertEqual(self.points(letters, 'bin', 'a.ps1'), 12)
            self.assertEqual(self.points(letters, 'a', 'b', 'c', 'a.ps1'), 0)


if __name__ == '__main__':
    unittest.main()

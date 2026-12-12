# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the app and Setup claim. Ellis is a second opinion, so the words must not promise more than it checks, and
Setup must not record acceptance of terms it could not show."""
import os
import re
import unittest

from tests import _env  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class AppWording(unittest.TestCase):
    def test_no_overclaims_in_the_app(self):
        html, js = read('ui', 'index.html'), read('ui', 'app.js')
        for text in ('Nothing leaves this PC', 'nothing about this PC is sent'):
            self.assertNotIn(text, html)
        self.assertNotIn("'All clear'", js)
        self.assertNotIn("armed: 'Protected'", js)
        self.assertNotIn("'Protected. ", js)

    def test_threat_list_hint_says_what_abuse_ch_sees(self):
        html = read('ui', 'index.html')
        self.assertEqual(html.count('abuse.ch sees your key and internet address'), 2)


class SetupTerms(unittest.TestCase):
    def test_checkbox_keeps_the_legal_limit(self):
        self.assertIn('To the extent the law allows, the authors are not responsible for any damage or loss.',
                      read('installer', 'wizard', 'setup.html'))

    def test_acceptance_needs_the_terms_to_have_been_shown(self):
        js = read('installer', 'wizard', 'setup.js')
        self.assertRegex(js, r"function accepted\(\) \{ return termsShown && \$\('o-accept'\)\.checked; \}")
        m = re.search(r"termsShown = (.+?);\n\s*if \(!termsShown\) \{(.+?)\n    \}", js, re.S)
        self.assertTrue(m)
        self.assertIn("textContent.trim()", m.group(1))
        self.assertIn("$('o-accept').disabled = true", m.group(2))


class Documents(unittest.TestCase):
    def test_terms_keep_non_excludable_rights(self):
        terms = read('TERMS.md')
        self.assertIn('including under the Australian Consumer Law) that cannot lawfully be excluded or limited', terms)
        self.assertIn('published by an individual in Australia', terms)

    def test_no_vendor_is_trusted_by_name(self):
        import syscheck as S
        src = read('syscheck.py')
        self.assertNotRegex(src, r"TRUSTED_LAUNCH_SIGNERS = \{")
        self.assertEqual(S.parse_launchers(''), [])


if __name__ == '__main__':
    unittest.main()


class LegalRecord(unittest.TestCase):
    """Setup records which terms were accepted, and the app opens only its own documents."""
    def test_acceptance_records_date_version_and_hash(self):
        import hashlib
        from tests.test_installer import SETUP as S
        text = read('TERMS.md')
        stamp = S.terms_stamp(text)
        self.assertRegex(stamp, r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ')
        self.assertIn('Ellis ' + S.C.VERSION, stamp)
        self.assertIn('terms version 4, 12 December 2026', stamp)
        self.assertIn(hashlib.sha256(text.encode('utf-8')).hexdigest(), stamp)
        self.assertIn('terms version unknown', S.terms_stamp('no version line here'))

    def test_open_doc_only_opens_its_own_documents(self):
        from unittest import mock
        import app as A
        with mock.patch.object(A.os, 'startfile') as sf:
            for bad in ('../secret', r'C:\Windows\System32\calc.exe', 'TERMS', None, 'licenses'):
                self.assertFalse(A.Core.open_doc(bad)['ok'], bad)
            sf.assert_not_called()
            with mock.patch.object(A, 'HERE', ROOT):
                self.assertTrue(A.Core.open_doc('terms')['ok'])
            self.assertTrue(sf.call_args[0][0].endswith('TERMS.md'))


class TermsContent(unittest.TestCase):
    def test_terms_cover_quarantine_sanctions_age_and_changes(self):
        t = read('TERMS.md')
        for s in ('Automatic quarantine.', 'Australian or United Nations sanctions', 'Ellis is intended for adults',
                  'you may keep using an earlier release under the terms that came with it'):
            self.assertIn(s, t)

    def test_no_vendor_credit_and_microsoft_disclaimer(self):
        for f in ('README.md', 'TRADEMARKS.md'):
            text = read(f)
            self.assertIn('not affiliated with or endorsed by Microsoft', text, f)
            self.assertNotIn('Anthropic', text, f)
        self.assertNotIn('every change has an undo', read('installer', 'wizard', 'setup.html'))

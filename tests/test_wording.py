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
    def test_the_tick_box_asks_for_consent_and_waives_nothing(self):
        import agreement
        page = read('installer', 'wizard', 'setup.html')
        self.assertIn(agreement.CONFIRM.split('. ', 1)[1], page)
        label = page[page.index('id="o-accept"'):page.index('</label>', page.index('id="o-accept"'))]
        for bad in ('at my own risk', 'not responsible', 'agree'):         # a limit belongs in the terms, after the rights
            self.assertNotIn(bad, label)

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
        rights, limits = terms.index('1. YOUR LEGAL RIGHTS COME FIRST'), terms.index('5. WHAT THE AUTHORS DO NOT PROMISE')
        self.assertLess(rights, limits)                 # not taken back in small print further down
        self.assertIn('Nothing in these terms, in LICENSES.txt or in the app excludes, restricts or changes any right, remedy, '
                      'guarantee or liability that the law does not allow to be excluded', terms[rights:limits])
        self.assertIn('Australian Consumer Law', terms[rights:limits])
        self.assertTrue(terms[limits:].split('\n\n')[1].startswith('This section is subject to section 1.'))
        self.assertIn('published by an individual in Australia', terms)

    def test_no_vendor_is_trusted_by_name(self):
        import syscheck as S
        src = read('syscheck.py')
        self.assertNotRegex(src, r"TRUSTED_LAUNCH_SIGNERS = \{")
        self.assertEqual(S.parse_launchers(''), [])


class ReasonsAboutOthers(unittest.TestCase):
    """A reason says what Ellis saw. It does not say what somebody else is or meant: an address "uses the name" of a
    company, it does not "imitate" it, and a domain ending "often appears on threat lists", it is not "used for
    malware"."""

    def test_address_reasons_describe_what_was_seen(self):
        import engine as E
        r = E.new_result('x.exe')
        E.judge_url(r, 'https://paypal-login.xyz/get.exe', 'downloaded from', True)
        text = ' | '.join(t for p, t, h in r['reasons'])
        self.assertIn('an address that uses the name "paypal" on a ".xyz" site', text)
        self.assertIn('an ending that often appears on threat lists', text)
        for word in ('imitates', 'throw-away', 'heavily used', 'scams'):
            self.assertNotIn(word, text)

    def test_the_words_are_gone_from_the_engine_and_the_page(self):
        for name in ('engine.py', os.path.join('ui', 'app.js')):
            with open(os.path.join(ROOT, name), encoding='utf-8') as f:
                src = f.read()
            for phrase in ('imitates the brand', 'throw-away domain', 'heavily used for malware'):
                self.assertNotIn(phrase, src, name)


class UpdateLimit(unittest.TestCase):
    def test_the_setting_says_what_the_check_cannot_show(self):
        page = read('ui', 'index.html')
        self.assertIn('It cannot check who published that release, because Ellis is not code-signed', page)


class LowVerdict(unittest.TestCase):
    """"No threats found" is kept for a file nothing was noted about. A file with a reason against it that stays
    under Medium reads "Low risk"."""

    def verdict(self, *points):
        import engine as E
        r = E.new_result('x.bin')
        for p in points:
            E.add(r, p, f'reason worth {p}')
        return E.finalize(r)['verdict']

    def test_nothing_noted_reads_no_threats_found(self):
        self.assertEqual(self.verdict(), 'No threats found')

    def test_something_noted_under_medium_reads_low_risk(self):
        self.assertEqual(self.verdict(5), 'Low risk')
        self.assertEqual(self.verdict(10, 9), 'Low risk')
        self.assertEqual(self.verdict(20), 'Suspicious')

    def test_a_reason_cancelled_by_a_signature_leaves_no_threats_found(self):
        self.assertEqual(self.verdict(5, -25), 'No threats found')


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
        self.assertIn('terms version 5, 23 December 2026', stamp)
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
            with mock.patch.object(A, 'HERE', ROOT):            # the licences of Ellis and of what is inside it
                self.assertTrue(A.Core.open_doc('licence-texts')['ok'])
            self.assertEqual(os.path.basename(sf.call_args[0][0]), 'licenses')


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

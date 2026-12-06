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
        self.assertIn('not liable for any damage or loss, to the extent the law allows.',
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

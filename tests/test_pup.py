# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Potentially unwanted programs: labelled by behaviour, with small points, and never quarantined by themselves.
Fixtures are harmless text built here."""
import os
import unittest

from tests import _env
import engine as E

SETTINGS = {'defender': False, 'online': False}


def scan(name, text):
    p = os.path.join(_env.work_dir('pup'), name)
    with open(p, 'w', encoding='utf-8') as f:
        f.write(text)
    return next(iter(E.scan_files([p], SETTINGS)))


def pup_reasons(r):
    return [(p, t) for p, t, h in r['reasons'] if t.startswith('potentially unwanted')]


class Unwanted(unittest.TestCase):
    def test_homepage_hijack_script(self):
        r = scan('setup.ps1', "$p = \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default\\Secure Preferences\"\n"
                              "# set homepage_is_newtabpage false and restore_on_startup 4\n")
        self.assertTrue(r['pup'])
        self.assertTrue(any("homepage or search engine" in t for p, t in pup_reasons(r)))
        self.assertFalse(r['known_malware'])

    def test_browser_settings_words_alone_are_not_enough(self):
        # what a browser's own files say: setting names, but no other browser's profile folder
        r = scan('prefs.js', "var keys = ['default_search_provider', 'restore_on_startup', 'homepage_is_newtabpage'];\n")
        self.assertFalse(r['pup'])

    def test_forced_extension_policy(self):
        r = scan('ext.reg', 'Windows Registry Editor Version 5.00\n'
                            '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist]\n"1"="abc"\n')
        self.assertTrue(r['pup'])

    def test_scareware_wording(self):
        r = scan('cleaner.html', '<h1>2,431 registry errors found!</h1><p>Your PC is at risk.</p>'
                                 '<button>Buy now to fix</button>')
        self.assertTrue(r['pup'])
        self.assertLess(sum(p for p, t in pup_reasons(r)), 20)        # a label, not a Medium rating on its own

    def test_one_alarming_phrase_is_not_scareware(self):
        r = scan('notes.txt', 'Build log: 0 errors found.\n')
        self.assertFalse(r['pup'])

    def test_bundled_offers(self):
        r = scan('offer.js', "showPage('Special offer'); text = 'Recommended software: accept offer or decline offer';")
        self.assertTrue(r['pup'])


if __name__ == '__main__':
    unittest.main()

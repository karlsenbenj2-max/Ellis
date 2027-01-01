# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""What the documents and the window say about limits and places is what the code does."""
import os
import re
import unittest

from tests import _env
import gatekeeper as GK
import protect as P
import rewind as RW

SETTINGS = 'native/EllisNative/Views/SettingsExtras.cs'


def read(name):
    with open(os.path.join(_env.ROOT, *name.split('/')), encoding='utf-8') as f:
        return re.sub(r'\s+', ' ', f.read())


class Limits(unittest.TestCase):
    def test_a_slow_check_lets_the_program_go_on(self):
        says = re.compile(rf'takes longer than {GK.HOLD_DEADLINE:.0f} seconds,? the program (goes on|is let go)')
        for name in ('README.md', 'DETECTIONS.md', SETTINGS):
            self.assertRegex(read(name), says, name)

    def test_the_history_has_a_limit_in_the_privacy_page(self):
        self.assertIn(f'at most {P.HISTORY_MAX:,} entries', read('PRIVACY.md'))

    def test_rewind_says_how_many_versions(self):
        self.assertIn(f'it keeps {RW.KEEP_VERSIONS} versions, and more only while they are less than {RW.HOLD // 86400} days old', read(SETTINGS))
        self.assertIn(f'more than {RW.KEEP_VERSIONS} versions', read('PRIVACY.md'))


class Places(unittest.TestCase):
    def test_no_text_names_a_page_that_is_not_there(self):
        self.assertNotIn('log (Activity)', read(SETTINGS))
        self.assertNotIn('press Daily check', read('app.py'))
        self.assertNotIn('**Settings > About**', read('SECURITY.md'))

    def test_readme_says_what_the_simple_view_leaves_out_of_the_menu(self):
        t = read('README.md')
        for x in ('a new Ellis starts with a simple view', 'two pages of the menu', '**Show all pages**'):
            self.assertIn(x, t)

    def test_setup_says_what_is_read_while_ellis_watches(self):
        self.assertRegex(read('native/EllisNative/Setup/Wizard.cs'), r'\("Reads", "Files you ask it to scan.{0,200}While real-time protection is on, also new files')


if __name__ == '__main__':
    unittest.main()

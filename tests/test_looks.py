# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The looks and colours to choose from: the engine takes exactly what the window offers, and an older or newer version's
choice never stops the settings from loading. (That they can be read is checked in native/tests/unit/MoreWindow.cs.)"""
import os
import re
import unittest

from tests import _env
import protect as P


def read(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class Looks(unittest.TestCase):
    def test_the_engine_takes_what_the_window_offers(self):
        block = read('native', 'EllisNative', 'Core', 'Theme.cs').split('Accents =', 1)[1].split('};', 1)[0]
        self.assertEqual(tuple(re.findall(r'^\s*\("(\w+)", "', block, re.M)), P.CHOICES['ui_accent'])
        offered = re.search(r'foreach \(var \(key, name\) in new\[\] \{ (\("modern".*?) \}\)', read('native', 'EllisNative', 'Views', 'SettingsExtras.cs')).group(1)
        self.assertEqual(tuple(re.findall(r'\("(\w+)", "', offered)), P.CHOICES['ui_theme'])

    def test_nothing_changes_for_those_who_do_not_choose(self):
        self.assertEqual((P.DEFAULTS['ui_theme'], P.DEFAULTS['ui_accent']), ('modern', 'ember'))

    def test_unknown_choices_become_the_usual_ones(self):
        s = dict(P.DEFAULTS, ui_theme='neon', ui_accent='beige', notify=False)
        P.save_settings(s)
        self.addCleanup(lambda: os.path.exists(P.SETTINGS_FILE) and os.remove(P.SETTINGS_FILE))
        r = P.load_settings()
        self.assertEqual((r['ui_theme'], r['ui_accent'], r['notify']), ('modern', 'ember', False))

    def test_a_choice_is_kept(self):
        P.save_settings(dict(P.DEFAULTS, ui_theme='glass', ui_accent='sakura'))
        self.addCleanup(lambda: os.path.exists(P.SETTINGS_FILE) and os.remove(P.SETTINGS_FILE))
        r = P.load_settings()
        self.assertEqual((r['ui_theme'], r['ui_accent']), ('glass', 'sakura'))


if __name__ == '__main__':
    unittest.main()

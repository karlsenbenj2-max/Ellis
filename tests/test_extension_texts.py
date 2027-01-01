# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2027 Riza Karlsen
"""What the documents say about browser extensions, against the code."""
import os
import unittest

from tests import _env

import extwatch
import syscheck


def doc(name):
    with open(os.path.join(_env.ROOT, name), encoding='utf-8') as f:
        return f.read()


class ExtensionTexts(unittest.TestCase):
    def test_levels_of_an_extension_are_the_ones_named(self):
        text = doc('DETECTIONS.md').partition('### Browser extensions')[2].partition('\n### ')[0]
        self.assertTrue(text)
        medium, high = (next(p for p in range(101) if syscheck._extension_level(p, False, False) == x) for x in ('medium', 'high'))
        for said in (f'**Medium** from {medium} points', f'**High** from {high}', f'worth {extwatch.SURE} or more'):
            self.assertIn(said, text)

    def test_extensions_are_not_listed_as_potentially_unwanted(self):
        text = doc('DETECTIONS.md').partition('### Potentially unwanted programs')[2].partition('\n### ')[0]
        self.assertNotIn('a browser extension that sends', text)

    def test_privacy_says_how_long_a_removed_one_is_remembered(self):
        self.assertIn(f'forgotten after {extwatch.KEEP_GONE // 86400} days', doc('PRIVACY.md'))


if __name__ == '__main__':
    unittest.main()

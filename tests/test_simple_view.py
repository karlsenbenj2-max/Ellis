# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The simple view and the text size, the engine's half: who gets which, and that nothing else changes with them. The window's half
is in native/tests/unit/MoreWindow.cs."""
import os
import unittest
from unittest import mock

import protect as P
from tests.test_deep_scan_summaries import ScanBase

if os.name == 'nt':
    import app as A


class Values(unittest.TestCase):
    def test_an_ellis_that_was_there_before_shows_everything(self):
        self.assertEqual((P.DEFAULTS['ui_view'], P.DEFAULTS['ui_size']), ('full', 'normal'))

    def test_only_known_values(self):
        for key, good, bad in (('ui_view', ('simple', 'full'), ('', 'easy', None, 1)), ('ui_size', ('normal', 'large', 'xlarge'), ('', 'huge', None, 2))):
            for v in good:
                self.assertTrue(P.valid_choice(key, v), v)
            for v in bad:
                self.assertFalse(P.valid_choice(key, v), v)


@unittest.skipUnless(os.name == 'nt', 'the app itself is Windows-only')
class SetUp(ScanBase):
    def finish(self, first_run=True, **choices):
        c = self.core()
        c.settings = dict(P.DEFAULTS, first_run=first_run)
        with mock.patch.object(A.P, 'set_start_with_windows'), mock.patch.object(A, 'save_or_say', return_value=''), \
                mock.patch.object(c, 'start_monitor'), mock.patch.object(c, 'stop_monitor'):
            r = c.finish_onboarding(dict({'realtime': False}, **choices))
        return r, c.settings['ui_view']

    def test_set_up_chooses_the_view(self):
        self.assertEqual(self.finish(view='simple'), ({'ok': True}, 'simple'))
        self.assertEqual(self.finish(view='full'), ({'ok': True}, 'full'))

    def test_anything_else_shows_everything(self):
        for choices in ({}, {'view': 'x'}, {'view': None}, {'view': ['simple']}):
            self.assertEqual(self.finish(**choices), ({'ok': True}, 'full'), choices)

    def test_not_after_set_up(self):
        r, view = self.finish(first_run=False, view='simple')
        self.assertEqual((r['ok'], view), (False, 'full'))


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The looks and colours to choose from: the engine takes exactly what the window offers, and an older or newer version's
choice never stops the settings from loading. (That they can be read is checked in native/tests/unit/MoreWindow.cs.)"""
import os
import re
import unittest
from unittest import mock

from tests import _env
import app as A
import protect as P


def read(*parts):
    with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class Looks(unittest.TestCase):
    def test_the_engine_takes_what_the_window_offers(self):
        block = read('native', 'EllisNative', 'Core', 'Theme.cs').split('Accents =', 1)[1].split('};', 1)[0]
        self.assertEqual(tuple(re.findall(r'^\s*\("(\w+)", "', block, re.M)), P.CHOICES['ui_accent'])
        offered = re.search(r'foreach \(var \(key, name\) in new\[\] \{ (\("terminal".*?) \}\)', read('native', 'EllisNative', 'Views', 'SettingsExtras.cs')).group(1)
        self.assertEqual(tuple(re.findall(r'\("(\w+)", "', offered)), P.CHOICES['ui_theme'])

    def test_a_new_ellis_starts_with_the_terminal_look(self):
        self.assertEqual((P.DEFAULTS['ui_theme'], P.DEFAULTS['ui_accent'], P.DEFAULTS['ui_buddy']), ('terminal', 'ember', False))
        self.assertIn('const string Usual = "terminal"', read('native', 'EllisNative', 'Core', 'Theme.cs'))

    def start(self, state, unread=False, **settings):
        """One start of Ellis with this state and these settings."""
        core = mock.Mock(state=state, settings=dict(P.DEFAULTS, **settings), state_unread=unread)
        A.switch_to_new_look(core)
        return core

    def test_an_ellis_with_the_usual_look_of_its_time_gets_the_new_one_once(self):
        for state, old in (({'glass_offered': True}, 'glass'), ({'last_scan': 1}, 'glass'), ({'last_scan': 1}, 'modern'),
                           ({'windows_look_offered': True}, 'windows'), ({'last_scan': 1}, 'windows')):
            c = self.start(state, ui_theme=old)
            self.assertEqual((c.settings['ui_theme'], c._save_settings.call_count, c._save_state.call_count, c.notice.call_count), ('terminal', 1, 1, 1))
            self.assertIn(old.capitalize(), c.notice.call_args[0][1])       # where the old one is
            again = self.start(c.state, ui_theme=old)           # chosen after that
            self.assertEqual((again.settings['ui_theme'], again._save_settings.call_count, again.notice.call_count), (old, 0, 0))

    def test_a_look_that_was_chosen_stays(self):
        for chosen in ({'ui_theme': 'legacy'}, {'ui_theme': 'modern', 'ui_accent': 'sakura'}, {'ui_theme': 'glass', 'ui_accent': 'ocean'}, {'ui_theme': 'windows', 'ui_accent': 'violet'}):
            c = self.start({'last_scan': 1}, **chosen)
            self.assertEqual({k: c.settings[k] for k in chosen}, chosen)
            c._save_settings.assert_not_called()
            c.notice.assert_not_called()
        back = self.start({'glass_offered': True}, ui_theme='modern')       # put back to Modern after the change to Glass
        self.assertEqual((back.settings['ui_theme'], back.notice.call_count), ('modern', 0))
        for old in ('modern', 'glass'):                                     # and after the change to Windows
            back = self.start({'windows_look_offered': True}, ui_theme=old)
            self.assertEqual((back.settings['ui_theme'], back.notice.call_count), (old, 0))

    def test_an_ellis_that_was_hardly_used_gets_it_too(self):
        self.assertEqual(self.start({}, ui_theme='modern').settings['ui_theme'], 'terminal')           # nothing scanned: no state yet

    def test_nothing_is_switched_when_a_file_cannot_be_read(self):
        c = self.start({}, unread=True, ui_theme='modern')
        self.assertEqual((c.settings['ui_theme'], c.state), ('modern', {}))
        with mock.patch.dict(P._unread, settings=True):
            self.assertEqual(self.start({'last_scan': 1}, ui_theme='modern').settings['ui_theme'], 'modern')

    def test_a_switch_that_could_not_be_saved_is_tried_again(self):
        core = mock.Mock(state={'last_scan': 1}, settings=dict(P.DEFAULTS, ui_theme='modern'), state_unread=False)
        core._save_settings.side_effect = OSError
        A.switch_to_new_look(core)
        self.assertEqual((core.settings['ui_theme'], core.state), ('modern', {'last_scan': 1}))
        core.notice.assert_not_called()

    def test_the_engine_does_it_before_the_window_asks(self):
        host = read('native', 'engine', 'engine_host.py')
        self.assertLess(host.index('A.switch_to_new_look(core)'), host.index('A.start_checks(core)'))

    def test_loading_alone_changes_no_look(self):
        """Up to 1.8.8 the file held every setting, so also "modern" for those who never chose."""
        old = {k: v for k, v in P.DEFAULTS.items() if k != 'ui_accent'}
        P.save_settings(dict(old, ui_theme='modern'))
        self.addCleanup(lambda: os.path.exists(P.SETTINGS_FILE) and os.remove(P.SETTINGS_FILE))
        r = P.load_settings()
        self.assertEqual((r['ui_theme'], r['ui_accent']), ('modern', 'ember'))

    def test_unknown_choices_become_the_usual_ones(self):
        s = dict(P.DEFAULTS, ui_theme='neon', ui_accent='beige', notify=False)
        P.save_settings(s)
        self.addCleanup(lambda: os.path.exists(P.SETTINGS_FILE) and os.remove(P.SETTINGS_FILE))
        r = P.load_settings()
        self.assertEqual((r['ui_theme'], r['ui_accent'], r['notify']), ('terminal', 'ember', False))

    def test_a_choice_is_kept(self):
        P.save_settings(dict(P.DEFAULTS, ui_theme='modern', ui_accent='sakura'))
        self.addCleanup(lambda: os.path.exists(P.SETTINGS_FILE) and os.remove(P.SETTINGS_FILE))
        r = P.load_settings()
        self.assertEqual((r['ui_theme'], r['ui_accent']), ('modern', 'sakura'))


if __name__ == '__main__':
    unittest.main()

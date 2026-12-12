# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Actions that lower protection are confirmed in a Windows box outside the page, so the page alone cannot do them:
restoring or allowing a risky file, and switching a protection off."""
import inspect
import os
import threading
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import app as A

QID = '20260101-000000-abcdef'


def core(answer, **settings):
    c = mock.MagicMock()
    c.lock = threading.Lock()
    c.settings = dict(P.DEFAULTS, **settings)
    c.confirm = mock.Mock(return_value=answer)
    return c


class NativeBox(unittest.TestCase):
    def test_no_is_the_default_button_and_a_failure_means_no(self):
        src = inspect.getsource(A.native_confirm)
        self.assertIn('MB_DEFBUTTON2', src)
        with mock.patch.object(A.ctypes, 'windll', create=True) as w:
            w.user32.MessageBoxW.return_value = 7                      # IDNO
            self.assertFalse(A.native_confirm('t', 'x'))
            w.user32.MessageBoxW.return_value = 6                      # IDYES
            self.assertTrue(A.native_confirm('t', 'x'))
            w.user32.MessageBoxW.side_effect = OSError()
            self.assertFalse(A.native_confirm('t', 'x'))

    def test_without_a_window_there_is_nothing_to_ask(self):
        c = mock.MagicMock(window=None, smoke=False)
        with mock.patch.object(A, 'native_confirm') as box:
            self.assertTrue(A.Core.confirm(c, 't', 'x'))
            box.assert_not_called()
            c.window = object()
            box.return_value = False
            self.assertFalse(A.Core.confirm(c, 't', 'x'))
            box.assert_called_once()


class Restore(unittest.TestCase):
    def run_it(self, level, answer):
        c = core(answer)
        c._qid_ok.return_value = True
        item = {'id': QID, 'name': 'x.exe', 'level': level, 'original_path': r'C:\Users\me\Downloads\x.exe'}
        with mock.patch.object(P, 'quarantine_list', return_value=[item]), \
                mock.patch.object(P, 'quarantine_restore', return_value=item['original_path']) as restore:
            return A.Core.quarantine_restore(c, QID), restore, c

    def test_a_risky_file_is_not_restored_without_a_yes(self):
        r, restore, c = self.run_it('Critical', False)
        self.assertEqual(r, {'ok': False, 'error': 'cancelled'})
        restore.assert_not_called()
        self.assertIn('x.exe', c.confirm.call_args[0][1])

    def test_yes_restores_it(self):
        r, restore, _ = self.run_it('High', True)
        self.assertTrue(r['ok'])
        restore.assert_called_once_with(QID)

    def test_a_low_file_is_restored_without_a_second_question(self):
        r, restore, c = self.run_it('Low', False)
        self.assertTrue(r['ok'])
        c.confirm.assert_not_called()


class Settings(unittest.TestCase):
    def test_switching_a_protection_off_needs_a_yes(self):
        for key in A.PROTECTIVE_SETTINGS:
            self.assertIn(key, P.DEFAULTS)
            c = core(False, **{key: True})
            self.assertEqual(A.Core.set_setting(c, key, False), {'ok': False, 'error': 'cancelled'}, key)
            self.assertIs(c.settings[key], True)
            c._save_settings.assert_not_called()

    def test_switching_it_on_or_leaving_it_off_does_not_ask(self):
        c = core(False, auto_quarantine=False)
        A.Core.set_setting(c, 'auto_quarantine', True)

        c.confirm.assert_not_called()
        self.assertIs(c.settings['auto_quarantine'], True)

    def test_a_new_trusted_signer_needs_a_yes(self):
        c = core(False)
        self.assertEqual(A.Core.set_setting(c, 'trusted_launchers', 'Example Corp'), {'ok': False, 'error': 'cancelled'})
        self.assertEqual(c.settings['trusted_launchers'], '')

    def test_real_time_off_from_the_page_needs_a_yes(self):
        api = mock.MagicMock()
        api._c.settings = {'realtime': True}
        api._c.confirm.return_value = False
        self.assertEqual(A.Api.set_realtime(api, False), {'ok': False, 'error': 'cancelled'})
        api._guard.assert_not_called()
        A.Api.set_realtime(api, True)
        api._guard.assert_called_once()


class Allow(unittest.TestCase):
    def run_it(self, r, answer):
        d = _env.work_dir('allow')
        path = os.path.join(d, 'x.exe')
        with open(path, 'wb') as f:
            f.write(b'x')
        c = core(answer)
        c.get_item.return_value = {'id': 1}
        c._path_and_result.return_value = (path, dict(r, sha256='ab' * 32))
        with mock.patch.object(E, 'allow_add', return_value={}) as add, mock.patch.object(E, 'allow_items', return_value=[]):
            return A.Core.allow_item(c, 1), add, c

    def test_a_known_malware_match_is_not_allowed_without_a_yes(self):
        r, add, _ = self.run_it({'level': 'Critical', 'known_malware': True}, False)
        self.assertEqual(r, {'ok': False, 'error': 'cancelled'})
        add.assert_not_called()

    def test_a_medium_file_is_allowed_as_before(self):
        r, add, c = self.run_it({'level': 'Medium', 'known_malware': False}, False)
        self.assertTrue(r['ok'])
        c.confirm.assert_not_called()
        add.assert_called_once()


if __name__ == '__main__':
    unittest.main()

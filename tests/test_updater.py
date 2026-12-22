# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The "Update Ellis" feature: only official, hash-checked installers run, and nothing happens unless asked."""
import contextlib
import hashlib
import io
import os
import threading
import unittest
from unittest import mock

from tests import _env

import updater as U

V = '9.8.7'
DL = f'https://github.com/{U.REPO}/releases/download/v{V}/'


def release(**kw):
    rel = {'tag_name': 'v' + V, 'draft': False, 'prerelease': False,
           'body': 'New things.\n\n<!-- ellis-download -->\n## Download\nsteps',
           'assets': [{'name': f'Ellis-Setup-{V}.exe', 'browser_download_url': DL + f'Ellis-Setup-{V}.exe'},
                      {'name': 'SHA256.txt', 'browser_download_url': DL + 'SHA256.txt'}]}
    rel.update(kw)
    return rel


class FakeResp(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.headers = {'Content-Length': str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertTrue(U.is_newer('1.10.0', '1.9.9'))
        self.assertTrue(U.is_newer('v2.0.0', '1.3.0'))
        self.assertFalse(U.is_newer('1.3.0', '1.3.0'))
        self.assertFalse(U.is_newer('1.2.9', '1.3.0'))
        self.assertFalse(U.is_newer('1.3', '1.2.0'))           # not a full version: never "newer"
        self.assertFalse(U.is_newer('1.4.0-beta', '1.3.0'))


class Release(unittest.TestCase):
    def test_good_release(self):
        r = U.parse_release(release(), '1.3.0')
        self.assertTrue(r['newer'])
        self.assertEqual(r['latest'], V)
        self.assertEqual(r['setup']['url'], DL + f'Ellis-Setup-{V}.exe')
        self.assertEqual(r['notes'], 'New things.')               # download steps cut off
        self.assertTrue(r['page'].startswith(U.RELEASE_PAGE))

    def test_links_elsewhere_are_refused(self):
        for url in ('https://evil.example/Ellis-Setup-9.8.7.exe',
                    f'https://github.com/someone/Ellis/releases/download/v{V}/Ellis-Setup-{V}.exe',
                    f'https://github.com/{U.REPO}/releases/download/v1.0.0/Ellis-Setup-{V}.exe'):
            rel = release()
            rel['assets'][0]['browser_download_url'] = url
            with self.assertRaises(U.UpdateError):
                U.parse_release(rel, '1.3.0')

    def test_prerelease_and_odd_tags_are_refused(self):
        for kw in ({'prerelease': True}, {'draft': True}, {'tag_name': 'nightly'}):
            with self.assertRaises(U.UpdateError):
                U.parse_release(release(**kw), '1.3.0')

    def test_release_without_installer(self):
        r = U.parse_release(release(assets=[]), '1.3.0')
        self.assertIsNone(r['setup'])

    def test_offline(self):
        with mock.patch.object(U, '_get', side_effect=OSError('no network')):
            r = U.check('1.3.0')
        self.assertFalse(r['ok'])
        self.assertIn('connection', r['error'])

    def test_hash_lines(self):
        h = 'a' * 64
        txt = f'{"b" * 64}  Ellis-Setup.exe\r\n{h}  Ellis-Setup-{V}.exe\r\n'
        self.assertEqual(U.expected_hash(txt, f'Ellis-Setup-{V}.exe'), h)
        self.assertIsNone(U.expected_hash(txt, 'other.exe'))
        self.assertIsNone(U.expected_hash('nothex  x.exe', 'x.exe'))


class Download(unittest.TestCase):
    def setUp(self):
        self.root = _env.work_dir('updates')
        self.info = U.parse_release(release(), '1.3.0')

    def run_dl(self, payload, listed_hash):
        sums = f'{listed_hash}  Ellis-Setup-{V}.exe\n'.encode()
        with mock.patch.object(U, '_get', return_value=sums), \
                mock.patch.object(U, '_open', return_value=FakeResp(payload)):
            return U.download(self.info, self.root)

    def leftovers(self):
        return [n for n in os.listdir(self.root) if n.startswith('update-')]

    def test_matching_installer_is_kept(self):
        data = b'MZ' + b'x' * 5000
        path = self.run_dl(data, hashlib.sha256(data).hexdigest())
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), data)
        U.clean(self.root)
        self.assertEqual(self.leftovers(), [])

    def test_hash_mismatch_is_refused_and_deleted(self):
        with self.assertRaises(U.UpdateError) as cm:
            self.run_dl(b'MZ tampered', 'c' * 64)
        self.assertIn('SHA-256', str(cm.exception))
        self.assertEqual(self.leftovers(), [])

    def test_not_a_program_is_refused(self):
        data = b'<html>not an exe</html>'
        with self.assertRaises(U.UpdateError):
            self.run_dl(data, hashlib.sha256(data).hexdigest())
        self.assertEqual(self.leftovers(), [])

    def test_unlisted_installer_is_refused(self):
        with mock.patch.object(U, '_get', return_value=b'nothing useful'):
            with self.assertRaises(U.UpdateError):
                U.download(self.info, self.root)

    def test_too_large_is_refused(self):
        with mock.patch.object(U, 'MAX_SETUP', 10):
            with self.assertRaises(U.UpdateError):
                self.run_dl(b'MZ' + b'x' * 100, 'd' * 64)
        self.assertEqual(self.leftovers(), [])


class SetupUpdateFlag(unittest.TestCase):
    """--update installs silently only when this version's rules were already agreed on the PC."""

    def run_setup(self, agreed):
        from tests.test_installer import SETUP
        calls = {}
        inst = mock.MagicMock()
        inst.run.side_effect = lambda *a, **k: calls.setdefault('silent', True)
        with mock.patch.object(SETUP, 'rules_already_agreed', return_value=agreed), \
                mock.patch.object(SETUP, 'Installer', return_value=inst), \
                mock.patch.object(SETUP, 'run_wizard', side_effect=lambda i: calls.setdefault('wizard', True) and 0), \
                mock.patch.object(SETUP, 'record_rules') as rec, \
                mock.patch.object(SETUP.C, 'single_instance', return_value=True), \
                mock.patch.object(SETUP.C, 'launch_detached'), \
                mock.patch.object(SETUP.C, 'set_log'), mock.patch.object(SETUP.C, 'set_app_id'):
            code = SETUP.main(['--update', '--launch', '--dir', _env.work_dir('upd-install')])
        return code, calls, rec

    def test_agreed_before_installs_silently(self):
        code, calls, rec = self.run_setup(True)
        self.assertEqual(code, 0)
        self.assertEqual(calls, {'silent': True})
        rec.assert_not_called()                      # nobody agreed anything new

    def test_not_agreed_opens_the_wizard(self):
        code, calls, rec = self.run_setup(False)
        self.assertEqual(calls, {'wizard': True})

    def test_plain_silent_still_needs_accept_terms(self):
        from tests.test_installer import SETUP
        with mock.patch.object(SETUP.C, 'single_instance', return_value=True), \
                mock.patch.object(SETUP, 'Installer'), mock.patch.object(SETUP.C, 'set_log'), \
                mock.patch.object(SETUP.C, 'set_app_id'):
            self.assertEqual(SETUP.main(['--silent']), 2)


class AppUpdate(unittest.TestCase):
    def core(self, **state):
        import app
        c = app.Core.__new__(app.Core)
        c.lock = threading.Lock()
        c.state, c.settings = dict(state), dict(app.P.DEFAULTS)
        c.scan_busy = c.checking = c.daily_running = c.weekly_running = False
        c.emit = lambda *a, **k: None
        return app, c

    def test_off_by_default(self):
        import protect as P
        self.assertEqual(P.DEFAULTS['update_check'], 'off')
        self.assertTrue(P.valid_choice('update_check', 'auto'))
        self.assertFalse(P.valid_choice('update_check', 'always'))

    def test_off_never_contacts_github(self):
        app, c = self.core()
        with mock.patch('updater.check') as chk:
            c._auto_update()
        chk.assert_not_called()

    def test_install_needs_a_check_and_no_scan(self):
        app, c = self.core()
        self.assertFalse(c.update_install()['ok'])
        c.update_info = U.parse_release(release(), '1.3.0')
        c.scan_busy = True
        with mock.patch.object(app, 'FROZEN', True):
            r = c.update_install()
        self.assertFalse(r['ok'])
        self.assertIn('scan', r['error'])

    def test_bad_download_never_starts_setup(self):
        app, c = self.core()
        c.update_info = U.parse_release(release(), '1.3.0')
        with mock.patch.object(app, 'FROZEN', True), mock.patch.object(app.Core, 'UPDATE_DIR', _env.work_dir('upd-app')), \
                mock.patch('updater.download', side_effect=U.UpdateError('did not match')), \
                mock.patch.object(app.subprocess, 'Popen') as popen, mock.patch.object(app.P, 'log_event'):
            r = c.update_install()
        self.assertFalse(r['ok'])
        popen.assert_not_called()

    def test_automatic_mode_passes_update_flag(self):
        app, c = self.core()
        c.settings['update_check'] = 'auto'
        info = U.parse_release(release(), '1.3.0')
        with mock.patch.object(app, 'FROZEN', True), mock.patch.object(app.Core, 'UPDATE_DIR', _env.work_dir('upd-auto')), \
                mock.patch('updater.check', return_value=info), mock.patch('updater.download', return_value='C:/x/Setup.exe'), \
                mock.patch.object(app.P, 'quiet_now', return_value=False), mock.patch.object(app.P, 'battery_saver_on', return_value=False), \
                mock.patch.object(app.P, 'connection_state', return_value='ok'), mock.patch.object(app.P, 'log_event'), \
                mock.patch.object(app.Core, '_save_state'), mock.patch('updater.launch') as launch:
            info['sha256'] = 'ab' * 32                          # download() writes it there; it is replaced here
            c._auto_update()
        launch.assert_called_once_with('C:/x/Setup.exe', 'ab' * 32, ['--update', '--launch'])

    def test_metered_connection_waits(self):
        app, c = self.core()
        c.settings['update_check'] = 'notify'
        with mock.patch('updater.check') as chk, mock.patch.object(app.P, 'quiet_now', return_value=False), \
                mock.patch.object(app.P, 'battery_saver_on', return_value=False), \
                mock.patch.object(app.P, 'connection_state', return_value='metered'):
            c._auto_update()
        chk.assert_not_called()


class CheckUpdateFlag(unittest.TestCase):
    def test_reports_without_agreement(self):
        import ellis_scan
        o = io.StringIO()
        with contextlib.redirect_stdout(o), mock.patch('updater.check', return_value=U.parse_release(release(), '1.3.0')):
            code = ellis_scan.main(['--check-update'])
        self.assertEqual(code, 0)
        self.assertIn(V + ' is available', o.getvalue())


if __name__ == '__main__':
    unittest.main()

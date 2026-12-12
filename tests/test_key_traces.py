# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Traces of an API key left outside the encrypted setting: old error lines in the log and the threat-list file
(versions before 1.1.0 could write the abuse.ch key there), a plain-text settings file in an earlier-named data
folder, a redirect to another port, and a re-encryption that fails without a word. Fake keys, temporary folders."""
import json
import os
import unittest
import urllib.request
from unittest import mock

from tests import _env
import engine as E
import protect as P

VT, MB = 'TEST-VT-KEY-0123456789abcdef', 'TEST-MB-KEY-0123456789abcdef'


class StoredTraces(unittest.TestCase):
    def setUp(self):
        os.makedirs(E.APP_DIR, exist_ok=True)
        self.files = [P.LOG_FILE, P.LOG_FILE[:-4] + '.old.log', P.HISTORY_FILE, E.INTEL_FILE,
                      os.path.join(E.APP_DIR, 'state.json')]
        extra = [P.SETTINGS_FILE, P.SCRUB_MARK]
        for p in extra:
            if os.path.exists(p):
                os.remove(p)
        self.addCleanup(lambda: [os.remove(p) for p in self.files + extra if os.path.exists(p)])

    def test_old_lines_holding_a_key_are_cleaned_when_settings_load(self):
        line = f'2026-01-01 10:00:00  WARNING   list update failed: https://mb-api.abuse.ch/x/{MB}/ timed out\n'
        for p in self.files[:3]:
            with open(p, 'w', encoding='utf-8') as f:
                f.write('an ordinary line\n' + line)
        with open(E.INTEL_FILE, 'w', encoding='utf-8') as f:
            json.dump({'meta': {'error': 'failed ' + MB, 'feeds': {'URLhaus': {'error': MB}}}, 'sha256': {}}, f)
        with open(self.files[4], 'w', encoding='utf-8') as f:
            json.dump({'note': 'nothing secret'}, f)
        untouched = os.path.getmtime(self.files[4])
        P.save_settings(dict(P.DEFAULTS, vt_key=VT, mb_key=MB))
        s = P.load_settings()
        self.assertEqual(s['mb_key'], MB)                       # the key itself still works
        for p in self.files:
            with open(p, encoding='utf-8') as f:
                text = f.read()
            self.assertNotIn('TEST-', text, p)
        with open(P.LOG_FILE, encoding='utf-8') as f:
            text = f.read()
        self.assertIn('an ordinary line', text)
        self.assertIn('(key hidden)', text)
        with open(E.INTEL_FILE, encoding='utf-8') as f:
            json.load(f)                                        # still valid
        self.assertNotIn('TEST-', json.dumps(E.intel_status()))
        self.assertEqual(os.path.getmtime(self.files[4]), untouched)    # a file with no key in it is not rewritten

    def test_missing_files_do_not_stop_the_clean_up(self):
        with open(P.LOG_FILE[:-4] + '.old.log', 'w', encoding='utf-8') as f:
            f.write('failed ' + MB + '\n')                      # events.log itself does not exist
        P.save_settings(dict(P.DEFAULTS, mb_key=MB))
        P.load_settings()
        with open(P.LOG_FILE[:-4] + '.old.log', encoding='utf-8') as f:
            self.assertNotIn('TEST-', f.read())
        self.assertTrue(os.path.exists(P.SCRUB_MARK))

    def test_nothing_is_rewritten_when_no_key_is_set(self):
        with open(P.LOG_FILE, 'w', encoding='utf-8') as f:
            f.write('plain\n')
        P.save_settings(dict(P.DEFAULTS))
        with mock.patch.object(P, '_write_synced', side_effect=AssertionError('rewrote a file')):
            P.load_settings()

    def test_a_failed_re_encryption_is_reported_without_the_key(self):
        with open(P.SETTINGS_FILE, 'w', encoding='utf-8') as f:
            json.dump({'vt_key': VT}, f)
        said = []
        with mock.patch.object(P, 'save_settings', side_effect=OSError(28, 'disk full')), \
                mock.patch.object(P, 'log_event', lambda lvl, text: said.append((lvl, text))):
            s = P.load_settings()
        self.assertEqual(s['vt_key'], VT)
        self.assertTrue(any(lvl == 'warning' and 'plain text' in text for lvl, text in said), said)
        self.assertNotIn('TEST-', str(said))


class OldFolder(unittest.TestCase):
    def test_an_earlier_data_folder_with_a_plain_key_is_named(self):
        d = _env.work_dir('oldname')
        a, b, c = (os.path.join(d, n) for n in ('A', 'B', 'C'))
        for x in (a, b, c):
            os.makedirs(x)
        with open(os.path.join(a, 'settings.json'), 'w', encoding='utf-8') as f:
            json.dump({'vt_key': VT, 'mb_key': ''}, f)
        with open(os.path.join(b, 'settings.json'), 'w', encoding='utf-8') as f:
            json.dump({'vt_key': P.SECRET_PREFIX + 'AAAA', 'mb_key': ''}, f)
        with open(os.path.join(c, 'settings.json'), 'w', encoding='utf-8') as f:
            f.write('not json')
        with mock.patch.object(E, 'OLD_APP_DIRS', [a, b, c, os.path.join(d, 'missing')]):
            self.assertEqual(P.old_plain_key_folders(), [a])
        with open(os.path.join(a, 'settings.json'), encoding='utf-8') as f:
            self.assertIn(VT, f.read())                         # looking does not change it

    def test_the_plain_key_is_taken_out_and_nothing_else(self):
        d = _env.work_dir('oldblank')
        a, b = os.path.join(d, 'A'), os.path.join(d, 'B')
        for x in (a, b):
            os.makedirs(x)
        with open(os.path.join(a, 'settings.json'), 'w', encoding='utf-8') as f:
            json.dump({'vt_key': VT, 'mb_key': '', 'theme': 'dark', 'future': [1, 2]}, f)
        with open(os.path.join(a, 'events.log'), 'w', encoding='utf-8') as f:
            f.write('kept\n')
        enc = {'vt_key': P.SECRET_PREFIX + 'AAAA', 'mb_key': ''}
        with open(os.path.join(b, 'settings.json'), 'w', encoding='utf-8') as f:
            json.dump(enc, f)
        with mock.patch.object(E, 'OLD_APP_DIRS', [a, b, os.path.join(d, 'missing')]):
            self.assertEqual(P.blank_old_plain_keys(), ([a], []))
            self.assertEqual(P.old_plain_key_folders(), [])
            self.assertEqual(P.blank_old_plain_keys(), ([], []))          # nothing left to do the second time
        with open(os.path.join(a, 'settings.json'), encoding='utf-8') as f:
            text = f.read()
        self.assertNotIn(VT, text)
        self.assertEqual(json.loads(text), {'vt_key': '', 'mb_key': '', 'theme': 'dark', 'future': [1, 2]})
        with open(os.path.join(a, 'events.log'), encoding='utf-8') as f:
            self.assertEqual(f.read(), 'kept\n')
        with open(os.path.join(b, 'settings.json'), encoding='utf-8') as f:
            self.assertEqual(json.load(f), enc)                # an encrypted key is left alone

    def test_a_file_that_cannot_be_written_is_reported(self):
        d = _env.work_dir('oldstuck')
        os.makedirs(os.path.join(d, 'A'))
        with open(os.path.join(d, 'A', 'settings.json'), 'w', encoding='utf-8') as f:
            json.dump({'vt_key': VT}, f)
        with mock.patch.object(E, 'OLD_APP_DIRS', [os.path.join(d, 'A')]), \
                mock.patch.object(P, '_write_synced', side_effect=PermissionError()):
            self.assertEqual(P.blank_old_plain_keys(), ([], [os.path.join(d, 'A')]))


class Redirects(unittest.TestCase):
    def ask(self, same_host, old, new):
        h = E._SafeRedirect(same_host)
        req = urllib.request.Request(old, headers={'x-apikey': VT})
        return h.redirect_request(req, None, 302, 'Found', {}, new)

    def test_a_key_does_not_follow_a_redirect_to_another_port_or_host(self):
        base = 'https://www.virustotal.com/api/v3/files/00'
        self.assertIsNotNone(self.ask(True, base, 'https://www.virustotal.com/api/v3/other'))
        self.assertIsNotNone(self.ask(True, base, 'https://www.virustotal.com:443/api/v3/other'))
        for bad in ('https://www.virustotal.com:8443/x', 'https://evil.invalid/x', 'http://www.virustotal.com/x',
                    'https://www.virustotal.com:notaport/x', 'https://www.virustotal.com.evil.invalid/x'):
            self.assertIsNone(self.ask(True, base, bad), bad)

    def test_list_downloads_with_the_key_in_the_address_stay_on_their_host(self):
        used = []

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return b'ok'
        with mock.patch.object(E, '_open_same_host', lambda req, timeout=0: used.append('same') or Resp()), \
                mock.patch.object(E, '_open_https', lambda req, timeout=0: used.append('any') or Resp()):
            self.assertEqual(E._fetch('https://mb-api.abuse.ch/x'), b'ok')
        self.assertEqual(used, ['same'])


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The VirusTotal and abuse.ch keys must not leak: not to the page, the settings file, logs or error text, and not
through a TLS key log. Fake keys only; nothing here contacts VirusTotal or abuse.ch."""
import json
import os
import ssl
import threading
import unittest
from unittest import mock

from tests import _env
import engine as E
import protect as P
import app as A

VT, MB = 'TEST-VT-KEY-0123456789abcdef', 'TEST-MB-KEY-0123456789abcdef'


def core():
    c = object.__new__(A.Core)
    c.lock = threading.RLock()
    c.settings = dict(P.DEFAULTS)
    c._save_settings = mock.Mock()
    return c


class Page(unittest.TestCase):
    def test_a_saved_key_is_never_sent_back(self):
        c = core()
        for k, v in (('vt_key', VT), ('mb_key', MB)):
            r = c.set_setting(k, '  ' + v + ' ')
            self.assertTrue(r['ok'])
            self.assertNotIn(v, json.dumps(r))
            self.assertEqual(c.settings[k], v)
        pub = c.public_settings()
        self.assertNotIn('TEST-', json.dumps(pub))
        self.assertTrue(pub['has_vt_key'] and pub['has_mb_key'])
        self.assertEqual(c.set_setting('vt_key', '')['ok'], True)          # removing still works
        self.assertFalse(c.public_settings()['has_vt_key'])

    def test_things_that_are_not_keys_are_refused(self):
        c = core()
        for bad in ('abc def', 'abc\r\nHost: evil.example', 'k\x00ey', 'ключ', 'x' * 257):
            r = c.set_setting('vt_key', bad)
            self.assertFalse(r['ok'], repr(bad))
            self.assertNotIn(bad, json.dumps(r))
        self.assertEqual(c.settings['vt_key'], '')


class Storage(unittest.TestCase):
    def setUp(self):
        self.file = os.path.join(_env.work_dir('settings'), 'settings.json')
        p = mock.patch.object(P, 'SETTINGS_FILE', self.file)
        p.start()
        self.addCleanup(p.stop)

    def raw(self):
        with open(self.file, 'rb') as f:
            return f.read()

    def test_keys_are_encrypted_on_disk_and_read_back(self):
        P.save_settings(dict(P.DEFAULTS, vt_key=VT, mb_key=MB))
        raw = self.raw()
        self.assertNotIn(b'TEST-', raw)
        self.assertEqual(raw.count(P.SECRET_PREFIX.encode()), 2)
        s = P.load_settings()
        self.assertEqual((s['vt_key'], s['mb_key']), (VT, MB))
        self.assertEqual(os.listdir(os.path.dirname(self.file)), ['settings.json'])      # no temporary copy left

    def test_key_saved_in_plain_text_by_an_old_version_is_encrypted_on_first_load(self):
        with open(self.file, 'w', encoding='utf-8') as f:
            json.dump({'vt_key': VT}, f)
        self.assertEqual(P.load_settings()['vt_key'], VT)
        self.assertNotIn(b'TEST-', self.raw())

    def test_key_is_not_saved_when_windows_cannot_encrypt_it(self):
        with mock.patch.object(P, '_dpapi', side_effect=OSError(5, 'DPAPI failed')), mock.patch.object(P, 'log_event') as log:
            P.save_settings(dict(P.DEFAULTS, vt_key=VT))
        self.assertNotIn(b'TEST-', self.raw())
        self.assertNotIn('TEST-', str(log.call_args_list))

    def test_failed_save_keeps_the_previous_file(self):
        P.save_settings(dict(P.DEFAULTS, vt_key=VT, notify=False))
        before = self.raw()
        with mock.patch.object(P.os, 'fsync', side_effect=OSError(28, 'No space left on device')):
            with self.assertRaises(OSError):
                P.save_settings(dict(P.DEFAULTS, vt_key=VT, notify=True))
        self.assertEqual(self.raw(), before)
        self.assertEqual(P.load_settings()['vt_key'], VT)

    def test_key_from_another_account_reads_as_empty(self):
        with open(self.file, 'w', encoding='utf-8') as f:
            json.dump({'vt_key': P.SECRET_PREFIX + 'bm90IGEgcmVhbCBibG9i'}, f)
        self.assertEqual(P.load_settings()['vt_key'], '')


class Network(unittest.TestCase):
    def test_no_tls_key_log_and_certificates_are_checked(self):
        with mock.patch.dict(os.environ, {'SSLKEYLOGFILE': os.path.join(_env.TMP, 'tls-keys.log')}):
            self.assertIsNotNone(ssl.create_default_context().keylog_filename)      # what Python does by default
            ctx = E._tls_context()
        self.assertIsNone(ctx.keylog_filename)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreater(ctx.cert_store_stats()['x509_ca'], 0)

    def test_openers_use_that_context(self):
        for op in (E._opener(True), E._opener(False)):
            hs = [h for h in op.handlers if isinstance(h, E.urllib.request.HTTPSHandler)]
            self.assertEqual(len(hs), 1)
            self.assertIsNone(hs[0]._context.keylog_filename)
            self.assertEqual(hs[0]._context.verify_mode, ssl.CERT_REQUIRED)

    def test_vt_key_travels_in_a_header_not_the_address(self):
        seen = []
        with mock.patch.object(E, 'http_json', side_effect=lambda url, headers=None, *a, **kw: (seen.append((url, headers)), (0, None))[1]), \
                mock.patch.object(E.subprocess, 'run', side_effect=OSError):
            E.online_checks({'sha256': 'a' * 64, 'md5': 'b' * 32, 'kind': 'pe', 'reasons': [], 'score': 0},
                            {'vt_key': VT, 'mb_key': MB})
        self.assertTrue(any((h or {}).get('x-apikey') == VT for u, h in seen))
        self.assertTrue(any((h or {}).get('Auth-Key') == MB for u, h in seen))
        for url, headers in seen:
            self.assertNotIn('TEST-', url)
            self.assertTrue(url.startswith('https://'))
            if headers:
                host = E.urllib.parse.urlsplit(url).hostname
                self.assertIn(host, ('www.virustotal.com', 'mb-api.abuse.ch'))

    def test_scrub(self):
        k = 'ab/c+d=e_f-g123'
        q = E.urllib.parse.quote(k, safe='')
        self.assertEqual(E.scrub_secret(f'GET /exports/{q}/recent.csv failed for {k}', k),
                         'GET /exports/(key hidden)/recent.csv failed for (key hidden)')
        self.assertEqual(E.scrub_secret('nothing here', k, '', None), 'nothing here')

    def test_list_update_errors_never_contain_the_key(self):
        self.addCleanup(lambda: os.path.exists(E.INTEL_FILE) and os.remove(E.INTEL_FILE))       # later tests would find it
        def fetch(url, limit=0):
            self.assertIn(MB, url)                                   # abuse.ch puts the key in the address
            raise RuntimeError(f'could not open {url}')
        def threatfox(key, days):
            self.assertEqual(key, MB)
            raise RuntimeError(f'could not post to {E.THREATFOX_API} with {key}')
        with mock.patch.object(E, '_fetch', side_effect=fetch), mock.patch.object(E, '_threatfox', side_effect=threatfox):
            r = E.intel_update(MB, force=True)
        self.assertFalse(r['ok'])
        self.assertIn('(key hidden)', r['error'])
        blob = json.dumps(r) + json.dumps(E.intel_status())
        for root, dirs, files in os.walk(E.APP_DIR):
            for f in files:
                with open(os.path.join(root, f), 'rb') as fh:
                    blob += fh.read().decode('utf-8', 'replace')
        self.assertNotIn(MB, blob)


if __name__ == '__main__':
    unittest.main()

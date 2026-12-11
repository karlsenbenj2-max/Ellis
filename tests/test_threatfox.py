# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""ThreatFox and family names in the abuse.ch threat lists. Every download is replaced by fixed text here: nothing
goes online, and the "malware" entries are made-up hashes and reserved example addresses."""
import json
import os
import unittest
from unittest import mock

from tests import _env
import engine as E

KEY = 'TEST-abusech-key-0123456789'
H1, H2, H3 = 'a' * 64, 'b' * 64, 'c' * 64
MB_CSV = (b'# first_seen_utc,sha256_hash,...\n'
          b'"2026-12-11 01:00:00", "' + H1.encode() + b'", "md5", "sha1", "anon", "x.exe", "exe", '
          b'"application/x-dosexec", "AgentTesla", "n/a", "n/a", "n/a", "n/a", "n/a"\n'
          b'"2026-12-11 01:00:00", "' + H2.encode() + b'", "md5", "sha1", "anon", "y.exe", "exe", '
          b'"application/x-dosexec", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"\n')
TF = {'query_status': 'ok', 'data': [
    {'ioc': H3, 'ioc_type': 'sha256_hash', 'malware_printable': 'Lumma Stealer'},
    {'ioc': 'http://bad.example.test/pay.exe', 'ioc_type': 'url', 'malware_printable': 'Unknown malware'},
    {'ioc': 'c2.example.test', 'ioc_type': 'domain', 'malware_printable': 'Remcos'},
    {'ioc': '192.0.2.7:4444', 'ioc_type': 'ip:port', 'malware_printable': 'AsyncRAT'},
    {'ioc': 'not a hash', 'ioc_type': 'sha256_hash', 'malware_printable': 'x'},
    {'ioc': '192.0.2.8:80', 'ioc_type': 'ip:port', 'malware_printable': '<script>'},
]}


class Parsing(unittest.TestCase):
    def test_threatfox_rows(self):
        h, u, d, c = E.threatfox_rows(TF)
        self.assertEqual(h, {H3: 'Lumma Stealer'})
        self.assertEqual(u, {'http://bad.example.test/pay.exe'})
        self.assertEqual(d, {'c2.example.test': 'Remcos'})
        self.assertEqual(c, {'192.0.2.7:4444': 'AsyncRAT', '192.0.2.8:80': ''})     # odd family names are dropped

    def test_refusal_is_an_error(self):
        with self.assertRaises(ValueError):
            E.threatfox_rows({'query_status': 'unknown_auth_key'})
        self.assertEqual(E.threatfox_rows({'query_status': 'no_result', 'data': None}), ({}, set(), {}, {}))

    def test_malwarebazaar_family_column(self):
        fams = {}
        rows = E._intel_rows(MB_CSV, 'sha256', fams)
        self.assertEqual(rows, {H1, H2})
        self.assertEqual(fams, {H1: 'AgentTesla'})


class Update(unittest.TestCase):
    def setUp(self):
        try:
            os.remove(E.INTEL_FILE)
        except OSError:
            pass

    def tearDown(self):
        self.setUp()
        E.intel_reload()

    def update(self, tf=TF):
        def fetch(url, limit=0):
            return MB_CSV if 'mb-api' in url else b'"1","2026-12-11","http://other.example.test/a.exe"\n'
        with mock.patch.object(E, '_fetch', side_effect=fetch), \
                mock.patch.object(E, '_threatfox', side_effect=lambda k, d: E.threatfox_rows(tf)) as tfx:
            r = E.intel_update(KEY, force=True)
        return r, tfx

    def test_everything_lands_and_is_used(self):
        r, tfx = self.update()
        self.assertTrue(r['ok'], r)
        self.assertEqual(tfx.call_args[0][1], 7)                      # first time: the last 7 days
        st = E.intel_status()
        self.assertEqual((st['domains'], st['c2']), (1, 2))
        self.assertIn(H3, E.INTEL_HASHES)
        self.assertEqual(E.c2_family('192.0.2.7', 4444), 'AsyncRAT')
        self.assertIsNone(E.c2_family('192.0.2.7', 443))
        x = {'reasons': [], 'score': 0}
        with mock.patch.object(E, 'add', side_effect=lambda r, p, t, h=False: r['reasons'].append((p, t))):
            E.judge_url(x, 'https://cdn.c2.example.test/file.exe')
        self.assertTrue(any('ThreatFox' in t and 'Remcos' in t for p, t in x['reasons']), x)
        with open(E.INTEL_FILE, encoding='utf-8') as f:
            self.assertNotIn(KEY, f.read())

    def test_family_named_in_hash_reason(self):
        self.update()
        r = {'sha256': H1, 'sha1': '', 'md5': '', 'reasons': [], 'name': 'x.exe'}
        with mock.patch.object(E, 'add', side_effect=lambda r, p, t, h=False: r['reasons'].append((p, t))):
            E.ioc_checks(r, 'C:\\Program Files\\x.exe')
        self.assertIn((95, 'is on the abuse.ch list of malware samples (AgentTesla)'), r['reasons'])

    def test_threatfox_failure_keeps_the_other_lists(self):
        def fetch(url, limit=0):
            return MB_CSV if 'mb-api' in url else b''
        with mock.patch.object(E, '_fetch', side_effect=fetch), \
                mock.patch.object(E, '_threatfox', side_effect=OSError(f'no route ({KEY})')):
            r = E.intel_update(KEY, force=True)
        self.assertTrue(r['ok'])
        self.assertIn('ThreatFox', ' '.join(r['warnings']))
        self.assertNotIn(KEY, json.dumps(r))
        self.assertIn(H1, E.INTEL_HASHES)

    def test_old_list_file_still_reads(self):
        with open(E.INTEL_FILE, 'w', encoding='utf-8') as f:
            json.dump({'meta': {}, 'sha256': {H1: '2026-12-01'}, 'urls': {}}, f)   # written by Ellis 1.3.0
        E.intel_reload()
        self.assertIn(H1, E.INTEL_HASHES)
        self.assertEqual(E.intel_status()['c2'], 0)


class NetworkAlert(unittest.TestCase):
    def test_connection_to_listed_server_alerts(self):
        import protect as P
        mon = P.Monitor.__new__(P.Monitor)
        mon.net_seen, mon.checked_exes, mon.settings = set(), {}, {}
        said = []
        mon.say = lambda lvl, title, *a, **k: said.append((lvl, title))
        conn = {'pid': 42, 'remote': '192.0.2.7', 'rport': 4444, 'state': 'ESTABLISHED'}
        with mock.patch.object(P.S, 'tcp_table', return_value=[conn]), \
                mock.patch.object(P.S, 'is_private', return_value=False), \
                mock.patch.object(P.S, 'list_processes', return_value={42: {'name': 'odd.exe', 'path': ''}}), \
                mock.patch.object(E, 'c2_family', return_value='AsyncRAT'):
            mon.poll_network()
        self.assertTrue(any(l == 'high' and 'AsyncRAT' in t for l, t in said), said)


if __name__ == '__main__':
    unittest.main()

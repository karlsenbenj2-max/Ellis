# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The link checker, the online look-ups and the certificates used for Ellis's own connections. A listed link or site
has to be recognised however its address is spelled. Nothing goes online here: the lists hold made-up entries under
reserved example names, and every answer from outside is fixed text."""
import os
import ssl
import subprocess
import sys
import time
import unittest
import urllib.error
from unittest import mock

from tests import _env
import engine as E
import updater

LISTS = ('INTEL_HASHES', 'INTEL_URLS', 'INTEL_HOSTS', 'INTEL_DOMAINS', 'INTEL_C2', 'INTEL_FAMILY')
REPO_LINK = 'https://github.com/someone/repo/raw/main/tool.bin'
CYRILLIC_A = '\u0430'
LOOKALIKE = 'look-alike letters'


def texts(r):
    return ' | '.join(x[1] for x in r['reasons'])


class WithLists(unittest.TestCase):
    """Fills the threat lists the way Ellis does from its stored file, and empties them again afterwards."""
    def lists(self, urls=(), domains=(), c2=None):
        before = {n: getattr(E, n).copy() for n in LISTS}
        meta = E._intel['meta']

        def back():
            for n, v in before.items():
                getattr(E, n).clear()
                getattr(E, n).update(v)
            E._intel['meta'] = meta
        self.addCleanup(back)
        E._intel_apply({'meta': {}, 'sha256': {}, 'urls': dict.fromkeys(urls, ''), 'domains': dict.fromkeys(domains, ''),
                        'c2': dict.fromkeys(c2 or {}, ''), 'family': c2 or {}})


class ListedLinks(WithLists):
    def test_a_listed_link_is_found_however_it_is_spelled(self):
        self.lists(urls=[REPO_LINK])
        for link in (REPO_LINK, REPO_LINK[8:], REPO_LINK + '#x', REPO_LINK.replace('.com/', '.com:443/'),
                     REPO_LINK.replace('https', 'http'), REPO_LINK.replace('github.com', 'GitHub.com.'),
                     REPO_LINK.replace('https://', 'https:\\\\'), 'github.com:443' + REPO_LINK[18:]):
            r = E.check_link(link)
            self.assertEqual((r['level'], r['known_bad']), ('critical', True), link)

    def test_other_links_on_the_same_big_site_are_not_blamed(self):
        self.lists(urls=[REPO_LINK, 'https://github.com/a/b?file=1', 'https://github.com/#listed'])
        for link in ('https://github.com/someone/repo/raw/main/other.bin', REPO_LINK + '?raw=1', 'https://github.com/',
                     'https://github.com/a/b', 'https://github.com/a/b?file=2', 'https://github.com/#other',
                     REPO_LINK.replace('.com/', '.com:8443/'), REPO_LINK.replace('.com/', '.com:x/'),
                     REPO_LINK.replace('https', 'ftp')):
            self.assertFalse(E.check_link(link)['known_bad'], link)
        self.assertTrue(E.check_link('https://github.com/#listed')['known_bad'])

    def test_a_file_downloaded_from_such_a_link_is_flagged_too(self):
        self.lists(urls=[REPO_LINK])
        r = E.new_result('tool.bin')
        E.judge_url(r, REPO_LINK + '#top')
        self.assertTrue(r['known_malware'])

    def test_the_number_of_links_shown_is_the_number_on_the_list(self):
        self.lists(urls=[REPO_LINK, 'http://listed.example/a'])
        self.assertEqual(E.intel_status()['urls'], 2)


class ListedSites(WithLists):
    def setUp(self):
        self.lists(urls=['http://listed.example/a.bin'], domains=['c2.example'])

    def test_backslash_and_final_dot_do_not_hide_a_listed_site(self):
        for link in ('https://listed.example/x', 'https://listed.example\\.google.com/a', 'https://listed.example./x',
                     'https://listed.example\\@www.google.com/a', 'listed.example\\@www.google.com', 'https:\\\\listed.example\\x',
                     'https://listed%2eexample/x', 'https://listed\u3002example/x', 'https://li\u00adsted.example/x'):
            r = E.check_link(link)
            self.assertEqual(r['host'], 'listed.example', link)
            self.assertIn('abuse.ch lists of malware links', texts(r), link)
        for link in ('https://a.c2.example./x', 'https://c2.example\\.google.com/x'):
            self.assertIn('ThreatFox', texts(E.check_link(link)), link)

    def test_the_real_site_is_named_and_the_trick_is_a_reason(self):
        for link in ('https://plain.example\\@www.google.com/a', 'https://plain.example\\.google.com/a'):
            r = E.check_link(link)
            self.assertEqual((r['host'], r['level']), ('plain.example', 'medium'), link)
            self.assertIn('backslash', texts(r), link)

    def test_harmless_backslashes_are_not_a_trick(self):
        for link in ('https://plain.example/a?path=C:\\Temp\\.x.y@z', 'https://plain.example/#\\@b', 'https:\\\\plain.example\\page.html',
                     'https://plain.example/a\\b'):
            r = E.check_link(link)
            self.assertEqual((r['host'], r['level'], r['reasons']), ('plain.example', 'low', []), link)

    def test_an_at_sign_still_names_the_site_after_it(self):
        r = E.check_link('https://www.google.com@plain.example/a')
        self.assertEqual((r['host'], r['level']), ('plain.example', 'medium'))

    def test_a_domain_the_user_added_in_its_own_letters_still_counts(self):
        name = 'b\u00fccher.example'
        with mock.patch.dict(E.IOCS, {'domains': [name]}):
            for link in (f'https://{name}/a', 'https://www.xn--bcher-kva.example/a'):
                self.assertTrue(E.check_link(link)['known_bad'], link)
            self.assertFalse(E.check_link('https://bucher.example/a')['known_bad'])


class ControlServers(WithLists):
    def test_a_listed_control_server_is_named(self):
        self.lists(c2={'192.0.2.7:8080': 'AsyncRAT', '192.0.2.8:443': ''})
        r = E.check_link('http://192.0.2.7:8080/')
        self.assertIn(r['level'], ('high', 'critical'))
        self.assertIn('ThreatFox', texts(r))
        self.assertIn('AsyncRAT', texts(r))
        self.assertFalse(r['known_bad'])                            # as for a domain on the same list
        self.assertIn('ThreatFox', texts(E.check_link('https://192.0.2.8/x')))

    def test_only_the_exact_port_counts(self):
        self.lists(c2={'192.0.2.7:8080': 'AsyncRAT'})
        for link in ('http://192.0.2.7/', 'http://192.0.2.7:8081/', 'http://192.0.2.70:8080/', 'http://192.0.2.7:99999999/',
                     'http://192.0.2.7:x/'):
            r = E.check_link(link)
            self.assertEqual(r['level'], 'low', link)
            self.assertNotIn('ThreatFox', texts(r), link)


class ForeignLetters(WithLists):
    TRICKS = ('p' + CYRILLIC_A + 'yp' + CYRILLIC_A + 'l.com', CYRILLIC_A + 'pple.com',
              '\u0430\u0440\u0440\u04cf\u0435.com',                 # all Cyrillic, every letter looks Latin
              'g\u03bfogle.com', 'p\u00e0ypal.com', 'payp\u00e1l-login.com', 'paypa\u0131.com', 'm\u1ecbcrosoft.com',
              'ex\u0251mple.com', '\u1eb9xample.com', 'g\u1ecdogle.vn', 'google.com\u2215a.plain.example')
    GENUINE = ('m\u00fcnchen.de', 'k\u00fcnstliche-intelligenz.de', 'caf\u00e9.example', 'k\u0131rm\u0131z\u0131.example', 'stra\u00dfe.example',
               'vi\u1ec7t-nam.vn', 'th\u1edditi\u1ebft.vn', 'paral\u00b7lel.example', '\u043f\u043e\u0447\u0442\u0430.\u0440\u0444', '\u0440\u043e\u0441.\u0440\u0444',
               '\u30c6\u30b9\u30c8jp.example', '\u4f8b\u5b50.example', '\ud55c\uad6d.example', '\u05d3\u05d5\u05d2\u05de\u05d4.example')

    def test_pasted_look_alike_letters_are_noticed(self):
        for name in self.TRICKS:
            r = E.check_link(f'https://{name}/')
            self.assertEqual(r['level'], 'medium', name)
            self.assertIn(LOOKALIKE, texts(r), name)
            self.assertIn(name.split('.')[0], texts(r))             # shown as the user sees it
            self.assertTrue(r['host'].isascii(), r['host'])

    def test_both_spellings_get_the_same_answer(self):
        for name in self.TRICKS + self.GENUINE:
            shown = E.check_link(f'https://{name}/')
            coded = E.check_link(f'https://{shown["host"]}/')
            self.assertEqual((shown['level'], shown['reasons']), (coded['level'], coded['reasons']), name)

    def test_genuine_names_get_a_note_and_no_alarm(self):
        for name in self.GENUINE:
            r = E.check_link(f'https://{name}/')
            self.assertEqual(r['level'], 'low', (name, r['reasons']))
            self.assertIn('plain English', texts(r), name)

    def test_names_come_out_as_browsers_write_them(self):
        for name, want in (('m\u00fcnchen.de', 'xn--mnchen-3ya.de'), ('M\u00dcNCHEN.DE', 'xn--mnchen-3ya.de'),
                           ('stra\u00dfe.example', 'xn--strae-oqa.example'), ('\u0440\u0444', 'xn--p1ai'),
                           ('\uff47oogle.com', 'google.com'), ('\u00fc.a\u2024example', 'xn--tda.a.example'), ('Plain.Example.', 'plain.example'), ('::1', '::1')):
            self.assertEqual(E.site_name(name), want)

    def test_a_made_up_code_name_is_not_called_genuine(self):
        for host in ('xn--google-.com', 'xn--99999999999.com', 'xn--' + 'a' * 80 + '.com'):
            self.assertEqual(E.check_link(f'https://{host}/')['level'], 'medium', host)

    def test_a_hidden_sign_is_not_put_into_the_answer(self):
        for link in ('https://x\u202egpj.example/', 'https://' + E.site_name('x\u202egpj.example') + '/'):
            r = E.check_link(link)
            self.assertEqual(r['level'], 'medium')
            self.assertTrue(texts(r).isprintable(), ascii(texts(r)))

    def test_a_listed_site_pasted_in_its_own_letters_is_found(self):
        self.lists(domains=['xn--bcher-kva.example'])
        self.assertIn('ThreatFox', texts(E.check_link('https://b\u00fccher.example/')))

    def test_plain_names_get_no_note(self):
        self.assertEqual(E.check_link('https://www.example.com/a/\u0430')['reasons'], [])


class LongInput(WithLists):
    def test_huge_addresses_take_no_time(self):
        self.lists(urls=['http://listed.example/a'], domains=['c2.example'])
        n = 200000
        t = time.perf_counter()
        for s in ('a' * n, '\u0430' * n, '\\' * n, '/' * n, '\n' * n, ' ' * n, '[' * n, 'a.' * n, '\u0430.' * n, '%2e' * n, '@' * n, 'a\\' * n):
            for u in ('http://' + s, 'http://a.example/' + s, 'http:' + s, s):
                E.judge_url(E.new_result('x'), u)
                E.check_link(u[:4096])
        self.assertLess(time.perf_counter() - t, 12)                # 48 addresses, each judged and checked


class Lookups(unittest.TestCase):
    def look_up(self, record=None, dns=b'', soft=24):
        """online_checks with CIRCL's answer replaced, and nslookup replaced by a program that prints these bytes."""
        r = E.new_result('setup.exe')
        r['kind'], r['sha256'], r['md5'] = 'pe', 'a' * 64, 'b' * 32
        if soft:
            E.add(r, soft, 'a soft finding')
        self.asked = []

        def run(cmd, **kw):
            self.asked.append(cmd)
            kw.pop('creationflags', None)
            return subprocess_run([sys.executable, '-c', f'import sys; sys.stdout.buffer.write({dns!r})'], **kw)
        subprocess_run = subprocess.run
        with mock.patch.object(E, 'http_json', return_value=(200, record) if record is not None else (404, None)), \
                mock.patch.object(E.subprocess, 'run', side_effect=run), \
                mock.patch('threading.excepthook', lambda a: None):         # the old code failed in subprocess's own thread
            E.online_checks(r, {})
        return E.finalize(r)

    def test_a_record_marked_as_malicious_does_not_lower_the_risk(self):
        for doubt in ({'KnownMalicious': 'a source'}, {'hashlookup:trust': 0}, {'hashlookup:trust': '20'}):
            r = self.look_up(dict({'FileName': 'setup.exe'}, **doubt))
            self.assertEqual((r['score'], r['level']), (24, 'medium'), doubt)
            self.assertIn('does not lower the risk', r['details']['CIRCL hashlookup'])
            self.assertFalse(r['known_malware'])

    def test_an_ordinary_record_still_does(self):
        for more in ({}, {'hashlookup:trust': 50}, {'hashlookup:trust': '75'}, {'KnownMalicious': ''}, {'hashlookup:trust': 'odd'}):
            r = self.look_up(dict({'FileName': 'setup.exe'}, **more))
            self.assertEqual((r['score'], r['level']), (9, 'low'), more)

    def test_an_answer_of_another_shape_is_no_crash(self):
        self.assertEqual(self.look_up(['odd'])['score'], 24)

    def test_the_answer_survives_words_in_another_character_set(self):
        r = self.look_up(dns=b'\x91\xa5\xe0\x81\xff: 192.0.2.1\r\n"1700000000 62"\r\n')
        self.assertIn('62% of antivirus engines', texts(r))

    def test_the_name_is_asked_for_as_a_full_name(self):
        self.look_up()
        self.assertTrue(self.asked[0][-1].endswith('.cymru.com.'), self.asked)

    def test_defenders_answer_survives_any_file_name(self):
        out = 'Scanning C:\\x\\\u00c1rbol \U0001f333.exe found 1 threats.\nThreat                  : Test:Name\n'.encode() + b'\xff\n'
        real = subprocess.run

        def run(cmd, **kw):
            kw.pop('creationflags', None)
            return real([sys.executable, '-c', f'import sys; sys.stdout.buffer.write({out!r}); sys.stdout.flush(); sys.exit(2)'], **kw)
        with mock.patch.object(E, 'find_mpcmdrun', return_value='MpCmdRun.exe'), \
                mock.patch.object(E.subprocess, 'run', side_effect=run), mock.patch('threading.excepthook', lambda a: None):
            self.assertEqual(E.defender_scan('C:\\x\\a.exe'), ('threat', ['Test:Name']))


class DefenderWords(unittest.TestCase):
    """Defender is also asked about a file that only its name calls a program. The privacy page and both Settings pages
    left that case out."""
    def test_such_a_file_is_handed_to_defender(self):
        d = _env.work_dir('odd')
        paths = [os.path.join(d, n) for n in ('www.example.com', 'notes.txt')]
        for p in paths:
            with open(p, 'w', encoding='ascii') as f:
                f.write('some plain words\n' * 20)
        asked = []
        with mock.patch.object(E, 'defender_scan_cached', side_effect=lambda p: asked.append(os.path.basename(p)) or ('clean', [])):
            list(E.scan_files(paths, {'defender': True}, total=1000))
        self.assertEqual(asked, ['www.example.com'])

    def test_the_texts_say_so(self):
        for parts in (('PRIVACY.md',), ('ui', 'index.html'), ('native', 'EllisNative', 'Views', 'SettingsView.cs')):
            with open(os.path.join(_env.ROOT, *parts), encoding='utf-8') as f:
                self.assertRegex(f.read(), "named like a program but (has|have) content Ellis doesn't recognise", parts[-1])


class SystemRoots(unittest.TestCase):
    """The released ellis-scan looked for trusted roots only where the computer that built it keeps them."""
    def setUp(self):
        self.d = _env.work_dir('roots')
        self.bundle = os.path.join(self.d, 'bundle.pem')
        with open(self.bundle, 'w', encoding='ascii') as f:
            f.write(ROOT_PEM)
        self.broken = os.path.join(self.d, 'broken.pem')
        with open(self.broken, 'w', encoding='ascii') as f:
            f.write('nothing in here\n')

    def roots(self, places, cafile=None, capath=None, env=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        found = mock.Mock(cafile=cafile, capath=capath)
        with mock.patch.object(E, 'SYSTEM_ROOTS', places), mock.patch('ssl.get_default_verify_paths', return_value=found), \
                mock.patch.dict(os.environ, env or {}):
            for k in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):
                if not (env or {}).get(k):
                    os.environ.pop(k, None)
            E._system_roots(ctx)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        return ctx.cert_store_stats()['x509_ca']

    def test_the_systems_own_list_is_used_when_the_default_place_is_missing(self):
        gone = os.path.join(self.d, 'gone.pem')
        self.assertEqual(self.roots((gone, self.broken, self.bundle)), 1)
        self.assertEqual(self.roots((self.bundle,), capath=_env.work_dir('empty')), 1)
        self.assertEqual(self.roots((gone, self.broken)), 0)        # then nothing is trusted

    def test_a_default_place_or_the_users_choice_stands(self):
        self.assertEqual(self.roots((self.bundle,), cafile=self.bundle), 0)
        self.assertEqual(self.roots((self.bundle,), capath=self.d), 0)
        self.assertEqual(self.roots((self.bundle,), env={'SSL_CERT_FILE': self.bundle}), 0)

    def test_the_context_uses_it_except_on_windows(self):
        with mock.patch.object(E, '_system_roots') as f:
            E._tls_context()
        self.assertEqual(f.called, os.name != 'nt')

    def test_a_failed_certificate_check_is_not_called_a_connection_problem(self):
        cert = ssl.SSLCertVerificationError(1, 'certificate verify failed')
        cert.reason = 'CERTIFICATE_VERIFY_FAILED'                  # as OpenSSL sets it
        for bad in (urllib.error.URLError(cert), cert):
            with mock.patch.object(updater, '_get', side_effect=bad):
                r = updater.check('1.0.0')
            self.assertFalse(r['ok'])
            self.assertIn('certificate', r['error'])
            self.assertNotIn('Could not reach', r['error'])
        with mock.patch.object(updater, '_get', side_effect=urllib.error.URLError(OSError('no route'))):
            self.assertIn('Could not reach', updater.check('1.0.0')['error'])


# A certificate made for this test only, whose key was thrown away.
ROOT_PEM = """-----BEGIN CERTIFICATE-----
MIIBaTCCARCgAwIBAgIUc4CKq5hgof1z0NbvgIUsg93x/fcwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPRWxsaXMgdGVzdCByb290MCAXDTI2MTIyMzIwMDgyNloYDzIx
MjYxMTI5MjAwODI2WjAaMRgwFgYDVQQDDA9FbGxpcyB0ZXN0IHJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAQIYP/rzX4+OV27B3iGXL1bBje/zHzlRiyOdMRa
8rhHghNMkVt20NjZNUDC6ZtzEd/SBVgOcJPl3/pzzRIAlnhHozIwMDAdBgNVHQ4E
FgQUfAgEd0nDlbIIs2vgMoPjAiMz80cwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNHADBEAiAp09zVnMSl2S7zohYO4ekBHUk9yZji7kBx8G6fJ3L+FAIgELyg
dZcuZDM5rNv1qpN0/klfK40VquFY0U8baycAip4=
-----END CERTIFICATE-----
"""


if __name__ == '__main__':
    unittest.main()

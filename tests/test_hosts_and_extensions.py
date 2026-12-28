# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The System check: the hosts file and extensions that another program had the browser fetch. A check of a real PC called an untouched
hosts file and the extension of an antivirus program High. Texts and files made by the tests; nothing on this PC is read or changed."""
import json
import os
import unittest
from unittest import mock

from tests import _env
import syscheck as S
from tests.test_deep_system_check import write

HEAD = ('# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#      102.54.94.97     rhino.acme.com\n'
        '# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n')


def level(text):
    return [f['level'] for f in S.hosts_findings(text)]


class Hosts(unittest.TestCase):
    def test_untouched(self):
        for text in ('', HEAD, '\ufeff' + HEAD, HEAD.replace('\n', '\r\n'), '\ufeff'):
            self.assertEqual(level(text), [])

    def test_a_site_that_leads_somewhere_else(self):
        for line in ('203.0.113.9 www.google.com', '203.0.113.9\tpaypal.com', '203.0.113.9 example.com login.microsoftonline.com', '203.0.113.9 mybank.example', '2001:db8::1 discord.com',
                     '\ufeff203.0.113.9 github.com'):
            self.assertEqual(level(HEAD + line), ['high'], line)
            self.assertEqual(level(line + '\n' + HEAD), ['high'], line)

    def test_a_site_for_safety_that_is_blocked(self):
        for name in ('www.malwarebytes.com', 'virustotal.com', 'download.windowsupdate.com', 'update.microsoft.com', 'eu.kaspersky.com', 'wdcp.microsoft.com', 'www.eset.com.'):
            for nowhere in ('127.0.0.1', '0.0.0.0', '::1', '0', '::'):
                self.assertEqual(level(f'{HEAD}{nowhere} {name}'), ['high'], (nowhere, name))

    def test_ordinary_entries(self):
        for line in ('127.0.0.1 myapp.test', '192.168.1.20 nas.home printer', '0.0.0.0 ads.google.com', '0.0.0.0 pagead2.googlesyndication.com telemetry.microsoft.com', '127.0.0.1 localhost # microsoft',
                     '192.168.1.5 reset.example.com', '10.0.0.2 livestream.example'):
            self.assertEqual(level(HEAD + line), ['low'], line)

    def test_what_is_no_entry(self):
        self.assertEqual(level('google.com\nMicrosoft Corp.\n203.0.113.9\nhello google.com\n'), [])


class Fetched(unittest.TestCase):
    STORE = 'https://clients2.google.com/service/update2/crx'

    def found(self, eid, signed=True, stored=True, **change):
        local = _env.work_dir('fetched')
        prof = os.path.join(local, r'Google\Chrome\User Data\Default')
        man = {'name': 'Fixture', 'version': '1.0', 'permissions': ['nativeMessaging', 'tabs', 'downloads', 'webRequest'], 'host_permissions': ['<all_urls>'],
               'update_url': change.pop('upd', self.STORE)}
        folder = os.path.join(prof, 'Extensions', eid, '1.0_0')
        write(os.path.join(folder, 'manifest.json'), json.dumps(man))
        if signed:
            write(os.path.join(folder, '_metadata', 'verified_contents.json'), '[]')
        elif os.path.exists(os.path.join(folder, '_metadata', 'verified_contents.json')):
            os.remove(os.path.join(folder, '_metadata', 'verified_contents.json'))
        write(os.path.join(prof, 'Secure Preferences'), json.dumps({'extensions': {'settings': {eid: {'location': 6, 'from_webstore': True, **({'manifest': man} if stored else {}), **change}}}}))
        write(os.path.join(prof, 'Preferences'), '{}')
        with mock.patch.object(S, 'LOCAL', local), mock.patch.object(S, 'APPDATA', os.path.join(local, 'none')):
            (f,) = S.audit_extensions()
        return f

    def test_a_known_one_from_the_store(self):
        for eid in ('ihcjicgdanjaechkgeegckofjjedodee', 'ghbmnnjooekpmoecnnnilnnbdlolhkhi'):
            for change in ({}, {'stored': False}, {'was_installed_by_default': True}):
                f = self.found(eid, **change)
                self.assertEqual(f['level'], 'low', f['detail'])
                self.assertIn(S.GOOD_EXT[eid], f['title'])

    def test_what_only_has_the_name(self):
        eid = 'ihcjicgdanjaechkgeegckofjjedodee'
        for change in ({'signed': False}, {'upd': 'https://example.com/crx'}, {'upd': ''}, {'location': 3}, {'location': 2}, {'location': 8, 'path': 'x'}):
            f = self.found(eid, **change)
            self.assertNotEqual(f['level'], 'low', change)

    def test_an_unknown_one_still_counts(self):
        f = self.found('abcdefghijklmnopabcdefghijklmnop')
        self.assertEqual(f['level'], 'medium', f['detail'])
        self.assertIn('another program on this PC', f['detail'])


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Kinds of files that Windows, Visual Studio or LibreOffice open on a double-click and that Ellis did not know. All samples
are made here and only read."""
import os
import subprocess
import tempfile
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests import test_rarer_kinds as R
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped

RISKY = ('high', 'critical')


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


class Listed(unittest.TestCase):
    def test_a_folder_scan_opens_them(self):
        for x in 'vsix oxt themepack deskthemepack xar xht sxw sxc sxi stw odm oth xbap udl wcx osdx'.split():
            self.assertIn(x, E.INTERESTING_EXT)

    def test_no_kind_is_in_two_lists(self):
        lists = E.EXEC | E.SCRIPT, E.LAUNCHER, E.ARCHIVE, E.OFFICE, E.WEB, E.SHORTCUT
        for i, a in enumerate(lists):
            for b in lists[i + 1:]:
                self.assertEqual(a & b, set())


class Archives(unittest.TestCase):
    def test_extensions(self):
        for name in ('tool.vsix', 'tool.oxt', 'look.themepack'):
            with self.subTest(name):
                bad, ok = (rate(name, zipped({'manifest.xml': '<a/>', 'tools/run.ps1': x})) for x in (SCRIPT, CLEAN))
                self.assertIn(bad['level'], RISKY)
                self.assertEqual(ok['level'], 'low')

    @unittest.skipUnless(os.path.isfile(E.TAR_EXE or ''), 'needs tar.exe')
    def test_xar(self):
        with tempfile.TemporaryDirectory() as d:
            made = {}
            for name, x in (('bad', SCRIPT), ('ok', CLEAN)):
                with open(os.path.join(d, 'run.ps1'), 'wb') as f:
                    f.write(x)
                if subprocess.run([E.TAR_EXE, '--format', 'xar', '-cf', name + '.xar', 'run.ps1'], cwd=d, stderr=subprocess.DEVNULL).returncode:
                    self.skipTest('this tar.exe writes no xar')
                with open(os.path.join(d, name + '.xar'), 'rb') as f:
                    made[name] = f.read()
        self.assertIn(rate('a.xar', made['bad'])['level'], RISKY)
        self.assertIn(rate('a.bin', made['bad'])['level'], RISKY)
        self.assertIn(rate('a.zip', zipped({'a.xar': made['bad']}))['level'], RISKY)
        r = rate('a.xar', made['ok'])
        self.assertEqual((r['kind'], r['level'], r['incomplete']), ('xar', 'low', False))
        self.assertTrue(rate('a.xar', made['ok'][:90])['incomplete'])


class Documents(unittest.TestCase):
    def test_macros_in_the_older_forms(self):
        s = R.LibreOffice()
        for x in ('sxw', 'sxc', 'stw', 'odm', 'oth'):
            with self.subTest(x):
                self.assertGreater(rate('a.' + x, s.doc(s.bad()))['score'], 90)
                self.assertEqual(rate('a.' + x, s.doc(R.plain('Print "Good morning"')))['level'], 'low')


class Launchers(unittest.TestCase):
    def link(self, server, **more):
        rest = ''.join(f';{k.replace("_", " ")}={v}' for k, v in more.items())
        return ('\ufeff[oledb]\r\n; Everything after this line is an OLE DB initstring\r\nProvider=MSOLEDBSQL.1;Persist Security Info=False' + rest + ';Data Source=' + server + '\r\n').encode('utf-16-le')

    def test_a_database_on_the_internet(self):
        for server in ('files.example.com', '8.8.4.4,1433', 'tcp:db.example.net,1433'):
            with self.subTest(server):
                r = rate('Invoice.udl', self.link(server))
                self.assertGreaterEqual(r['score'], 20)
                self.assertIn('sign-in window', why(r))

    def test_a_database_at_home_or_at_work(self):
        for server in ('SERVER01\\SQLEXPRESS', 'localhost', '.', '(local)', '192.168.1.20', '127.0.0.1,1433', 'db01.corp.internal', '""', 'C:\\Data\\stock.mdb'):
            with self.subTest(server):
                self.assertEqual(rate('stock.udl', self.link(server, User_ID='sa'))['score'], 0)

    def test_remote_programs_and_searches(self):
        feed = '<?xml version="1.0"?><workspace name="Work" xmlns="http://schemas.microsoft.com/ts/2008/09/tswcx"><defaultFeed url="%s" /></workspace>'
        find = '<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/"><ShortName>Files</ShortName><Url type="application/rss+xml" template="%s"/></OpenSearchDescription>'
        for name, form, said in (('work.wcx', feed, 'start menu'), ('files.osdx', find, 'to Explorer')):
            with self.subTest(name):
                r = rate(name, (form % 'https://apps.example.com/feed').encode())
                self.assertIn(said, why(r))
                self.assertEqual(r['level'], 'low')
                self.assertGreater(rate(name, (form % 'http://8.8.4.4/feed').encode())['score'], r['score'])
                self.assertEqual(rate(name, (form % '').encode())['score'], 0)

    def test_programs_from_a_website(self):
        self.assertIn('from a website', why(rate('a.xbap', b'<assembly><deployment><deploymentProvider codebase="https://example.com/a.xbap"/></deployment></assembly>')))


if __name__ == '__main__':
    unittest.main()

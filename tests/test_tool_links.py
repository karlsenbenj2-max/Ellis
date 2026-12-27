# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Addresses that open a tool of Windows instead of a website, in internet shortcuts and web pages. The addresses are written
in pieces and only read, never opened."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate


def plain(t):
    return t.replace('~~', '')


FAR = '\\\\files.example.com\\share\\a'
TOOLS = [plain(x) for x in ('ms-ms~~dt:/id a', 'ms-appin~~staller:?source=https://files.example.com/a.msix', 'ms-off~~icecmd:{}')]
FAR_FILES = [plain(x) for x in (
    'sear~~ch:query=a&crumb=location:' + FAR, 'ms-pho~~tos:viewer?fileName=' + FAR + '.jpg', 'ms-screen~~sketch:edit?&filePath=' + FAR + '.png',
    'microsoft-ed~~ge:file://files.example.com/share/a.html', 'ms-pho~~tos:viewer?fileName=%5C%5Cfiles.example.com%5Cshare%5Ca.jpg')]
FINE = ['steam://rungameid/440', 'com.epicgames.launcher://apps/a?action=launch&silent=true', 'ms-settings:windowsupdate', 'https://www.example.com/',
        'ms-windows-store://pdp/?productid=9wzdncrfj3tj', 'mailto:someone', 'zoommtg://zoom.us/join?confno=1', 'calculator:', 'https://example.com/search:a',
        plain('microsoft-ed~~ge:https://www.example.com/'), plain('ms-wo~~rd:ofe|u|https://intranet.example.com/a.docx'),
        plain('ms-pho~~tos:viewer?fileName=C:\\Pictures\\a.jpg'), plain('ms-pho~~tos:viewer?fileName=\\\\nas\\photos\\a.jpg'),
        plain('ms-pho~~tos:viewer?fileName=\\\\192.168.1.5\\photos\\a.jpg'), plain('sear~~ch:query=report&crumb=location:C:\\Users\\Public')]


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def shortcut(u, name='a.url'):
    return rate(name, f'[InternetShortcut]\r\nURL={u}\r\nIconIndex=0\r\n'.encode())


def pages(u):
    link = u.replace('&', '&amp;').replace('"', '&quot;')
    code = u.replace('\\', '\\\\').replace('"', '\\"')
    return (rate('a.html', f'<!doctype html><html><body><p>Ready.</p><a href="{link}">Open</a></body></html>'.encode()),
            rate('b.html', f'<!doctype html><html><body><p>Ready.</p><script>window.location.href="{code}"</script></body></html>'.encode()))


class Shortcuts(unittest.TestCase):
    def test_tools_of_windows(self):
        for u in TOOLS + FAR_FILES:
            for name in ('a.url', 'a.website'):
                with self.subTest((u[:12], name)):
                    r = shortcut(u, name)
                    self.assertIn('opens a Windows tool', why(r))
                    self.assertGreaterEqual(r['score'], 30)

    def test_ordinary_addresses(self):
        for u in FINE:
            with self.subTest(u[:30]):
                self.assertEqual(shortcut(u)['score'], 0)

    def test_a_search_on_this_pc(self):
        self.assertEqual(shortcut(plain('sear~~ch-ms:query=report&crumb=location:C%3A%5CUsers%5CPublic'))['score'], 0)
        self.assertGreaterEqual(shortcut(plain('sear~~ch-ms:query=a&crumb=location:') + FAR)['score'], 30)

    def test_a_file_on_this_pc_is_no_network_share(self):
        for u in ('file:///C:/Games/readme.html', 'file://C:/Games/manual.pdf', 'file:///D|/a.txt', 'file://localhost/C:/a.txt'):
            with self.subTest(u):
                self.assertEqual(shortcut(u)['score'], 0)
        r = shortcut('file:///C:/Games/start.exe')
        self.assertEqual((r['score'], r['level']), (10, 'low'))
        self.assertNotIn('network share', why(r))

    def test_a_file_on_another_computer_still_is_one(self):
        for u in ('file://files.example.com/a.txt', 'file:////files.example.com/a.txt', '\\\\files.example.com\\a.txt', 'file://files.example.com@SSL/DavWWWRoot/a.exe'):
            with self.subTest(u):
                self.assertIn('network share', why(shortcut(u)))


class Pages(unittest.TestCase):
    def test_a_file_on_another_computer(self):
        for u in FAR_FILES:
            for r in pages(u):
                with self.subTest((u[:12], r['name'])):
                    self.assertIn('file on another computer', why(r))
                    self.assertGreaterEqual(r['score'], 20)

    def test_ordinary_links(self):
        for u in FINE:
            for r in pages(u):
                with self.subTest((u[:30], r['name'])):
                    self.assertEqual(r['score'], 0)

    def test_many_links_cost_no_time(self):
        for piece in ('href="search:' + 'a=' * 290 + '" ', 'search:=:=', 'href="ms-' + 'a' * 40 + ':', 'url=(ms-a:' + '%5c' * 90):
            t, t0 = piece * (400_000 // len(piece)), time.perf_counter()
            for m in E._PAGE_LINK.finditer(t):
                E.tool_link(m[1])
            self.assertLess(time.perf_counter() - t0, 4, piece[:12])


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Playlists, database queries for Excel and changes to installers: small files that make Windows or Excel fetch or run something.
All samples are made here and only read."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate

DDE = '=' + 'cm' + "d|' /c calc'!A0"


def points(name, text):
    r = rate(name, text.encode('utf-16') if name.startswith('wide') else text.encode())
    return sum(x[0] for x in r['reasons'])


class Playlists(unittest.TestCase):
    KINDS = 'm3u m3u8 asx wax wvx wpl zpl pls xspf'.split()

    def test_a_share_of_a_stranger(self):
        for line in (r'\\files.example.com\a\song.mp3', 'file://files.example.com/a/song.mp3', r'file:\\9.8.7.6\a\b.mp3', 'file:////files.example.com/a/b.mp3',
                     r'<ref href="\\files.example.com\a\b.wma"/>', r'File1=\\files.example.com@80\a\b.mp3', r'#EXTM3U' + '\n' * 3 + r'\\9.8.7.6\x\y.mp3'):
            for kind in self.KINDS:
                self.assertEqual(points('list.' + kind, '#EXTM3U\n' + line + '\n'), 20, (kind, line))
        self.assertEqual(points('wide.m3u', r'\\files.example.com\a\song.mp3'), 20)

    def test_ordinary_ones(self):
        for line in ('song.mp3', r'C:\Music\a.b\song.mp3', r'C:\\Music.old\\song.mp3', r'\\NAS\music\song.mp3', r'\\192.168.1.5\music\song.mp3', r'\\nas.local\music\a.mp3',
                     'https://radio.example.com/live/a', 'mms://radio.example.com/live/', '//cdn.example.com/seg/1.ts', 'file:///home.dir/a/song.mp3', 'file:///C:/Music/a.b/song.mp3',
                     '#EXTINF:-1 tvg-logo="http://example.com/a.png",News', r'Music\\Live.2020\\a.mp3'):
            for kind in self.KINDS:
                self.assertEqual(points('list.' + kind, '#EXTM3U\n' + line + '\n'), 0, (kind, line))

    def test_a_long_one_is_quick(self):
        for text in ('\\' * 3_000_000, 'file:' * 600_000, '\\\\a.b' * 600_000, r'\\nas\a.mp3' + '\n' * 3_000_000):
            start = time.perf_counter()
            points('list.m3u', text)
            self.assertLess(time.perf_counter() - start, 6)


class Queries(unittest.TestCase):
    def test_what_fetches_or_runs(self):
        for kind in ('oqy', 'dqy', 'rqy', 'odc'):
            self.assertGreaterEqual(points('a.' + kind, 'QueryType=OLEDB\nVersion=1\nCommandText=x\n' + DDE), 30, kind)
            self.assertEqual(points('a.' + kind, 'QueryType=OLEDB\nConnection=Provider=SQLOLEDB;Data Source=db.example.com;Initial Catalog=x\n'), 12, kind)
        self.assertEqual(points('a.odc', '<odc:ConnectionString>Provider=MSOLAP;Data Source=https://example.com/x</odc:ConnectionString>'), 0)

    def test_ordinary_ones(self):
        for kind in ('oqy', 'dqy', 'rqy', 'odc'):
            for server in ('SQL01', '10.0.0.5', 'localhost', 'db.lan'):
                self.assertEqual(points('a.' + kind, f'XLODBC\n1\nDRIVER=SQL Server;SERVER={server};DATABASE=x\nselect * from t\n'), 0, (kind, server))


class Listed(unittest.TestCase):
    def test_a_folder_scan_opens_them(self):
        for kind in (*Playlists.KINDS, 'oqy', 'dqy', 'rqy', 'odc', 'mst'):
            self.assertIn(kind, E.INTERESTING_EXT)


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Internet shortcuts (.url) as Windows reads them, and shortcuts that start a program in a folder on another computer. The
addresses lead nowhere, and nothing is opened."""
import struct
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import rate
from tests.test_shortcut_targets import NOTEPAD, shortcut

SHARE, LOCAL, START = 'fi' + 'le://files.example.org/a/b.exe', 'C:\\Windows\\System32\\notepad.exe', '[InternetShortcut]\r\n'
FAR = ('\\\\files.example.org\\a', '\\\\files.example.org@ssl\\dav\\', '//files.example.org/a')


def why(r):
    return ' | '.join(x[1] for x in r['reasons'])


def url(text, code='latin1'):
    return rate('a.url', (START + text).encode(code))


def with_folder(folder):
    """A shortcut to Notepad that starts in this folder."""
    b = shortcut('', plain=NOTEPAD)
    flags = struct.unpack_from('<I', b, 20)[0] | 16
    return b[:20] + struct.pack('<I', flags) + b[24:-4] + struct.pack('<H', len(folder)) + folder.encode('utf-16-le') + bytes(4)


class Url(unittest.TestCase):
    def test_all_that_windows_forgives(self):
        want = url('URL=' + SHARE)['score']
        self.assertGreaterEqual(want, 25)
        for text in ('URL="%s"', "URL='%s'", 'URL=\x01\x02%s', '\x0bURL=%s', '\tURL\t=\t%s', '  url =  %s  ', 'URL= "\x01%s"\r\nIconIndex=0'):
            self.assertEqual(url(text % SHARE)['score'], want, repr(text))
        self.assertEqual(url('URL=' + SHARE, 'utf-16')['score'], want)
        self.assertEqual(rate('a.url', (START + 'URL="%s"' % SHARE).replace('\r\n', '\r').encode())['score'], want)

    def test_a_program_on_this_pc(self):
        for text in (LOCAL, 'fi' + 'le:///' + LOCAL, '"C:\\Program Files\\a b\\c.exe"'):
            r = url('URL=' + text)
            self.assertEqual((r['score'], r['level']), (10, 'low'), (text, why(r)))

    def test_in_a_folder_on_another_computer(self):
        for folder in FAR:
            for line in ('WorkingDirectory=' + folder, ' workingdirectory = "%s"' % folder):
                r = url('URL=' + LOCAL + '\r\n' + line)
                self.assertIn(E.FAR_FOLDER, why(r))
                self.assertIn(r['level'], ('high', 'critical'))

    def test_ordinary_ones(self):
        for text in ('URL=http://www.example.org/', 'URL=https://www.example.org/a b?c="d"\r\nIconFile=C:\\Windows\\a.ico\r\nIconIndex=0', 'URL=C:\\notes.txt',
                     'URL=http://www.example.org/\r\nWorkingDirectory=C:\\Users\\Public', 'URL="steam' + '://rungameid/220"'):
            self.assertEqual(url(text)['score'], 0, text)
        self.assertNotIn(E.FAR_FOLDER, why(url('URL=' + LOCAL + '\r\nWorkingDirectory=\\\\server\\tools')))

    def test_large_files_stay_quick(self):
        for text in ('\r\n' * 1_000_000, ' ' * 2_000_000, 'url=' * 500_000, 'URL=C:\\' + 'a ' * 1_000_000, 'workingdirectory=\r\n' * 100_000):
            start = time.perf_counter()
            url(text)
            self.assertLess(time.perf_counter() - start, 6, text[:9])


class Lnk(unittest.TestCase):
    def test_in_a_folder_on_another_computer(self):
        for folder in FAR:
            r = rate('a.lnk', with_folder(folder))
            self.assertIn(E.FAR_FOLDER, why(r))
            self.assertIn(r['level'], ('high', 'critical'))

    def test_ordinary_ones(self):
        for folder in ('C:\\Windows', '%HOMEDRIVE%%HOMEPATH%', '\\\\server\\tools', '\\\\nas.local\\tools', '\\\\10.0.0.5\\tools', ''):
            self.assertEqual(rate('a.lnk', with_folder(folder))['score'], 0, folder)


if __name__ == '__main__':
    unittest.main()

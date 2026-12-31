# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Zip files that are put together to get a program past the user or an antivirus, and names that lie (wrapping.py, engine.name_checks).
Everything is built in memory; the "programs" are the words "not a program"."""
import io
import tarfile
import unittest
import zipfile

from tests import _env  # noqa: F401
import engine as E
import wrapping as W

X, JS, LNK = b'not a program, just words', b'var a=1;', b'L\0\0\0'
START = '../../../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/'


def packed(files, hidden=()):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as f:
        for n, d in files.items():
            i = zipfile.ZipInfo(n)
            i.external_attr = 2 if n in hidden else 0
            f.writestr(i, d)
    return b.getvalue()


def locked(files):
    """The same, marked as locked with a password."""
    raw = bytearray(packed(files))
    for sign, at in ((b'PK\x03\x04', 6), (b'PK\x01\x02', 8)):
        p = 0
        while (p := raw.find(sign, p)) >= 0:
            raw[p + at] |= 1
            p += 4
    return bytes(raw)


def nested(n, name='Holiday.js'):
    data = packed({name: JS})
    for k in range(n - 1):
        data = packed({'part%d.zip' % k: data})
    return data


def rate(name, data):
    r = E.new_result('')
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], [x[1] for x in r['reasons']]


class Wrapping(unittest.TestCase):
    def test_a_script_with_the_name_of_a_document(self):
        for name, inner in (('Invoice.zip', 'Invoice.js'), ('a.zip', 'Rechnung_2026.vbs'), ('Scan_0012.zip', 'open.hta')):
            with self.subTest(name):
                score, why = rate(name, packed({inner: JS}))
                self.assertIn(W.LONE, why)
                self.assertGreaterEqual(score, 20)
        for name, files in (('jquery.zip', {'jquery.min.js': JS}), ('Invoice.zip', {'Invoice.js': JS, 'package.json': b'{}'}), ('Invoice.zip', {'Invoice.pdf': X}), ('scanner.zip', {'scanner.js': JS})):
            with self.subTest(name, n=len(files)):
                self.assertNotIn(W.LONE, rate(name, packed(files))[1])

    def test_a_shortcut_next_to_hidden_programs(self):
        files = {'Photos.lnk': LNK, '_/run.dll': X, '_/a.bat': b'@echo off\r\n'}
        score, why = rate('a.zip', packed(files, ('_/run.dll', '_/a.bat')))
        self.assertIn(W.BESIDE, why)
        self.assertGreaterEqual(score, 45)
        self.assertNotIn(W.BESIDE, rate('a.zip', packed(files))[1])
        self.assertNotIn(W.BESIDE, rate('a.zip', packed({'App.lnk': LNK, 'Thumbs.db': X}, ('Thumbs.db',)))[1])

    def test_archives_in_archives(self):
        for n in (4, 5, 6):
            with self.subTest(n):
                score, why = rate('a.zip', nested(n))
                self.assertTrue(any(W.CHAIN in x for x in why), why)
                self.assertGreaterEqual(score, 20)
        self.assertFalse(any(W.CHAIN in x for x in rate('a.zip', nested(3))[1]))
        self.assertFalse(any(W.CHAIN in x for x in rate('a.zip', nested(5, 'holiday.jpg'))[1]))

    def test_notes(self):
        inner = locked({'setup.exe': X})
        off = b'1. Turn off your antivirus.\r\n2. Start setup.exe'
        self.assertIn(W.NOTE, rate('a.zip', packed({'setup.exe': X, 'readme.txt': off}))[1])
        for files in ({'setup.zip': inner, 'password.txt': b'1234'}, {'setup.zip': inner, 'read me.txt': b'Password: 1234'}, {'Setup_Pass_1234.zip': inner}):
            with self.subTest(list(files)):
                score, why = rate('a.zip', packed(files))
                self.assertIn(W.KEY, why)
                self.assertGreaterEqual(score, 45)
        for files in ({'setup.exe': X, 'readme.txt': b'Start setup.exe. Your antivirus may ask first.'}, {'photo.jpg': X, 'readme.txt': off},
                      {'photos.zip': locked({'a.jpg': X}), 'password.txt': b'1234'}, {'setup.zip': inner, 'readme.txt': b'Ask us for the key.'}):
            with self.subTest(list(files)):
                self.assertEqual({W.NOTE, W.KEY} & set(rate('a.zip', packed(files))[1]), set())

    def test_an_archive_that_unpacks_into_the_startup_folder(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w') as f:
            i = tarfile.TarInfo(START + 'a.bat')
            i.size = len(X)
            f.addfile(i, io.BytesIO(X))
        for name, data in (('a.zip', packed({START + 'a.bat': X})), ('a.tar', b.getvalue())):
            with self.subTest(name):
                self.assertGreaterEqual(rate(name, data)[0], 45)
        self.assertLess(rate('a.zip', packed({'docs/Startup/a.txt': X}))[0], 20)

    def test_names_with_letters_that_look_like_a_dot(self):
        for name in ('Invoice\u2024pdf.scr', 'Invoice\uff0epdf.exe', 'Invoice.pdf\u2024exe.scr', 'www.invoice-portal.com'):
            with self.subTest(ascii(name)):
                self.assertGreaterEqual(rate(name, X)[0], 20)
        for name in ('setup.1.2.exe', 'jquery.min.js', 'app.exe.config', 'more.com', 'www.example.com.html', 'index.d.ts'):
            with self.subTest(name):
                self.assertLess(rate(name, X)[0], 20)


if __name__ == '__main__':
    unittest.main()

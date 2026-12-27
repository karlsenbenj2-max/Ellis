# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""False alarms found by rating every program, setup, script and shortcut of an ordinary PC (9,554 files, 43 warnings): unsigned Electron
installers, games, Java's own library, archives without code, a shortcut of Visual Studio. Each with the harmful file that looks like
it. All samples are made here and only read."""
import io
import random
import struct
import unittest
import zipfile
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_fp_fixes import pe, scan
from tests.test_setups import FILES, PROG, nsis, rate

P = lambda x: x.replace('~~', '')  # noqa: E731
TYPES = ['ImmGetContext', 'ImmReleaseContext', 'ImmSetCompositionWindow', 'RegisterClassExW', 'CreateWindowExW']
KEYS = 'can record keystrokes'


def jar(*names, **more):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for n in names:
            z.writestr(n, b'\xca\xfe\xba\xbe' + bytes(20) if n.endswith('.class') else b'a')
        for n, data in more.items():
            z.writestr(n.replace('__', '/').replace('_dot_', '.'), data)
    return b.getvalue()


def points(r, start):
    return [x[0] for x in r['reasons'] if x[1].startswith(start)]


class Programs(unittest.TestCase):
    @staticmethod
    def built(when, kinds=(), size=None):
        """A program with a list of debugging details of these kinds."""
        b = bytearray(pe(['MessageBoxW'], dll=False))
        struct.pack_into('<I', b, 0x80 + 8, when)
        struct.pack_into('<II', b, 0x80 + 24 + 96 + 8 * 6, 0x4040, 28 * len(kinds) if size is None else size)
        for i, k in enumerate(kinds):
            struct.pack_into('<IIHHI', b, 0x2640 + 28 * i, 0, when, 0, 0, k)
        return bytes(b)

    def test_a_build_date_that_is_a_checksum(self):
        later = 0xF0000000
        for kinds, size, said in (((16,), None, False), ((2, 13, 16), None, False), ((2, 13), None, True), ((), None, True), ((2, 16), 28, True)):
            with self.subTest(kinds, size=size):
                self.assertEqual(points(scan('a.exe', self.built(later, kinds, size)), E.FUTURE_BUILD), [4] if said else [])
        for size in (0xFFFFFFFF, 5):
            scan('a.exe', self.built(later, (2,), size))                # (a list that ends nowhere)

    def test_games_and_editors(self):
        r = scan('game.exe', pe(['GetAsyncKeyState', 'SetWindowsHookExW'] + TYPES, dll=False))
        self.assertEqual(points(r, KEYS), [3], r['reasons'])

    def test_what_only_records(self):
        for names in ([], TYPES[:2] + TYPES[3:], TYPES[:3]):
            with self.subTest(names):
                self.assertEqual(points(scan('tool.exe', pe(['GetAsyncKeyState', 'SetWindowsHookExW'] + names, dll=False)), KEYS), [10])


class Setups(unittest.TestCase):
    BIG = ('$INSTDIR\\data.pak', random.Random(9).randbytes(1500 * 1024))
    CARRIES = 'carries '

    def test_what_was_opened_is_no_sign(self):
        r = rate(nsis(files=FILES + [self.BIG]))
        self.assertEqual(points(r, self.CARRIES), [0], r['reasons'])

    def test_what_was_not_opened_is(self):
        for how, data in {'more behind it': nsis(files=FILES + [self.BIG]) + random.Random(8).randbytes(1500 * 1024), 'no setup': PROG + random.Random(8).randbytes(1500 * 1024)}.items():
            with self.subTest(how):
                got = points(rate(data), self.CARRIES)
                self.assertEqual(got, [6])

    def test_a_very_large_program(self):
        """Every Electron app is 180 MB large, of which 64 are read inside an archive."""
        r = E.new_result('a.exe')
        E.incomplete(r, 'large', E.LARGE)
        self.assertEqual(sum(x[0] for x in r['reasons']), 4)
        E.incomplete(r, 'not opened at all')
        self.assertEqual(sum(x[0] for x in r['reasons']), 8)
        E.incomplete(r, 'one more')
        E.incomplete(r, 'large as well', E.LARGE)
        self.assertEqual((sum(x[0] for x in r['reasons']), r['incomplete']), (8, True))

    def test_and_the_archive_around_it(self):
        big = E.MB
        with mock.patch.object(E, 'MB', 1024):                          # (so that 64 KB are the limit)
            large = bytearray(pe(['MessageBoxW'], dll=False)) + bytes(big)
            b = io.BytesIO()
            with zipfile.ZipFile(b, 'w') as z:
                z.writestr('app.exe', bytes(large))
                z.writestr('b.txt', 'a')
            r = E.new_result('a.zip', len(b.getvalue()))
            ctx = E.new_ctx()
            ctx['aegis'] = False
            E.analyze_blob(r, 'a.zip', b.getvalue(), ctx, 0)
            E.finalize(r)
        self.assertTrue(r['incomplete'], r['reasons'])
        self.assertEqual(points(r, 'could not check all of'), [4], r['reasons'])


class Java(unittest.TestCase):
    BOTH = P('java/net/URLClass~~Loader\0define~~Class\0java/lang/Process~~Builder\0cmd.~~exe').encode()

    def whole(self, *more, n=10100):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr('java/lang/Object.class', b'\xca\xfe\xba\xbe' + self.BOTH)
            for i in range(n):
                z.writestr(f'sun/a/C{i}.class', b'')
            for x in more:
                z.writestr(x, b'\xca\xfe\xba\xbe' + self.BOTH)
        return b.getvalue()

    def test_java_itself(self):
        said = lambda r: [x[1] for x in r['reasons'] if x[1].startswith(('mod downloads', 'mod runs'))]  # noqa: E731
        self.assertEqual(said(scan('rt.jar', self.whole())), [])
        for how, b in {'one more class': self.whole('a/Main.class'), 'a mod': self.whole('net/fabricmc/A.class'), 'a small one': self.whole(n=50)}.items():
            with self.subTest(how):
                self.assertTrue(said(scan('rt.jar', b)))

    def test_a_store_of_files(self):
        carries = 'Java/Minecraft archive carries'
        self.assertFalse(points(scan('natives-windows.jar', jar('helper.exe', 'a.dll', 'META-INF/LICENSE')), carries))
        for code in ('a/Main.class', 'a/Main.class/', 'META-INF/jars/lib.jar'):
            with self.subTest(code):
                self.assertEqual(points(scan('mod.jar', jar('helper.exe', code)), carries), [25])

    def test_scripts_of_web_pages(self):
        self.assertFalse(points(scan('lib.jar', jar('a/Main.class', 'js/base.js')), 'contains 1 program/script'))
        for name in ('run.vbs', 'run.ps1', 'run.jse'):
            with self.subTest(name):
                self.assertTrue(points(scan('lib.jar', jar('a/Main.class', name)), 'contains 1 program/script'))
        self.assertTrue(points(scan('a.zip', jar('js/base.js', 'b.txt', 'c.txt', 'd.txt')), 'contains 1 program/script'))


class PackageManager(unittest.TestCase):
    """Visual Studio's "Debuggable Package Manager" in the Start menu."""
    ARGS = P('-NoExit -Command "& { Import-~~Module Appx; Import-~~Module .\\AppxDebug.dll; Show-AppxDebug}"')
    HOME = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\IDE'
    LINE = 'shortcut that runs a command line'

    def rate(self, args=None, home=HOME, note=''):
        def s(x):
            return struct.pack('<H', len(x)) + x.encode('utf-16-le')
        target = P('C:\\Windows\\SysWOW64\\Windows~~PowerShell\\v1.0\\power~~shell.exe')
        flags = 2 | 32 | 128 | (16 if home else 0) | (4 if note else 0)
        info = struct.pack('<IIIIIII', 0, 28, 1, 28, 45, 0, 0)
        disk = struct.pack('<IIII', 17, 3, 0, 16) + b'\0'
        info = info + disk + target.encode() + b'\0\0'
        info = struct.pack('<I', len(info)) + info[4:24] + struct.pack('<I', len(info) - 1) + info[28:]
        b = bytes.fromhex('4c0000000114020000000000c000000000000046') + struct.pack('<I', flags) + bytes(52) + info
        b += (s(note) if note else b'') + (s(home) if home else b'') + s(self.ARGS if args is None else args)
        self.assertEqual(E.lnk_parts(b, True), (target, self.ARGS if args is None else args, home))
        return scan('a.lnk', b)

    def test_it(self):
        self.assertEqual(self.rate()['level'], 'low')

    def test_anything_else(self):
        for how, more in {'a folder of the user': {'home': 'C:\\Users\\Public\\a'}, 'no folder': {'home': ''}, 'only named in the remark': {'home': 'C:\\a', 'note': self.HOME},
                          'out of the folder': {'home': self.HOME + '\\..\\..\\..\\..\\..\\Users\\Public'}, 'on another PC': {'home': '\\\\files.example.com\\Program Files\\a'},
                          'another library': {'args': self.ARGS.replace('AppxDebug.dll', 'Other.dll')}, 'one more command': {'args': self.ARGS.replace('}"', '; calc.exe}"')},
                          'hidden': {'args': '-w hidden ' + self.ARGS}}.items():
            with self.subTest(how):
                self.assertTrue(points(self.rate(**more), self.LINE))


if __name__ == '__main__':
    unittest.main()

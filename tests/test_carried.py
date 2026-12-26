# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts that carry a program in their own text, and scripts that carry a picture, a table or a template. The program is the harmless
one of test_aegis: headers, one 'ret', and random bytes behind it. Everything stays in memory, nothing is written or run, and '~~'
splits the telling words."""
import base64
import bz2
import gzip
import lzma
import os
import random
import sys
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env                                                  # noqa: F401  (sets the data folder)
import carried as K
import engine as E
from tests.test_aegis import tiny_pe
from tests.test_file_techniques import rate, why
from tests.test_running_code import plain

P = tiny_pe() + random.Random(1).randbytes(3000)
FROM = plain('[Convert]::From~~Base64~~String(')
START = plain('\n[IO.File]::Write~~AllBytes("a.exe",$d)\nStart-~~Process "a.exe"')


def b64(x):
    return base64.b64encode(x).decode()


def cut(s, n):
    return [s[i:i + n] for i in range(0, len(s), n)]


def raw(x):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(x) + c.flush()


def xor(x, key):
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(x))


def ps(data, before=''):
    return before + '$d=' + FROM + "'" + data + "')" + START


WAYS = {
    'base64': ('a.ps1', lambda p: ps(b64(p))),
    'lines': ('a.ps1', lambda p: "$s=@'\r\n" + '\r\n'.join(cut(b64(p), 76)) + "\r\n'@\r\n$d=" + FROM + '$s)' + START),
    'pieces': ('a.ps1', lambda p: '$s="' + '"+\n"'.join(cut(b64(p), 100)) + '"\n$d=' + FROM + '$s)' + START),
    'line by line': ('a.ps1', lambda p: '$s=""\n' + '\n'.join('$s+="' + x + '"' for x in cut(b64(p), 90)) + START),
    'gzip': ('a.ps1', lambda p: ps(b64(gzip.compress(p)))),
    'deflate': ('a.ps1', lambda p: ps(b64(raw(p)))),
    'numbers': ('a.ps1', lambda p: '[byte[]]$d=' + ','.join(map(str, p)) + START),
    'signed numbers': ('a.js', lambda p: 'var d=[' + ', '.join(str(x - 256 if x > 127 else x) for x in p) + '];'),
    '0x': ('a.ps1', lambda p: '[byte[]]$d=' + ','.join(f'0x{x:02x}' for x in p) + START),
    'hex': ('a.vbs', lambda p: 's="' + '" & _\n"'.join(cut(p.hex().upper(), 120)) + '"'),
    'hex with dashes': ('a.ps1', lambda p: "$h='" + '-'.join(f'{x:02X}' for x in p) + "'" + START),
    'registry': ('a.reg', lambda p: 'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Demo]\r\n"d"=hex:' +
                 ',\\\r\n  '.join(','.join(f'{x:02x}' for x in p[i:i + 25]) for i in range(0, len(p), 25)) + '\r\n'),
    'batch lines': ('a.bat', lambda p: '@echo off\r\n' + '\r\n'.join('echo ' + x + '>>a.txt' for x in cut(b64(p), 64)) + plain('\r\ncert~~util -dec~~ode a.txt a.exe\r\na.exe')),
    'behind the batch file': ('a.cmd', lambda p: plain('@echo off\r\ncert~~util -dec~~ode "%~f0" a.exe\r\na.exe\r\nexit /b\r\n-----BEGIN CERTIFICATE-----\r\n') +
                              '\r\n'.join(cut(b64(p), 64)) + '\r\n-----END CERTIFICATE-----'),
    'lines in one string': ('a.js', lambda p: 'var s="' + '\\r\\n'.join(cut(b64(p), 76)).replace('/', '\\/') + '";'),
    'python': ('a.py', lambda p: 'd=b64decode("' + b64(zlib.compress(p)) + '")'),
    'python lzma': ('a.py', lambda p: 'd=b64decode("' + b64(lzma.compress(p)) + '")'),
    'python bz2': ('a.py', lambda p: 'd=b64decode("' + b64(bz2.compress(p)) + '")'),
    'python bytes': ('a.py', lambda p: 'd=b"' + ''.join(f'\\x{x:02x}' for x in p) + '"'),
    'autohotkey': ('a.ahk', lambda p: 's := "' + b64(p) + '"'),
    'html application': ('a.hta', lambda p: '<html><script language="VBScript">s="' + b64(p) + '"</script></html>'),
}
HIDDEN = {
    'backwards': lambda p: ps(b64(p)[::-1], '$x="reverse";'),
    'letters swapped': lambda p: "$s='" + b64(p).replace('A', '@') + "'.Replace('@','A')" + START,
    'one key': lambda p: ps(b64(xor(p, b'K'))),
    'long key': lambda p: ps(b64(xor(p, b'example!'))),
    'key and gzip': lambda p: ps(b64(xor(gzip.compress(p), b'\x21'))),
}


def texts(r):
    return [t for _, t, _ in r['reasons']]


class Programs(unittest.TestCase):
    def test_every_way_gives_the_whole_program(self):
        for kind, (name, f) in WAYS.items():
            with self.subTest(kind):
                self.assertEqual([x[2] for x in K.files([f(P)])], [P])
                r = rate(name, f(P))
                self.assertTrue(any(t.startswith(E.CARRIES + ' (') for t in texts(r)), why(r))
                self.assertNotEqual(r['level'], 'low', why(r))
                self.assertEqual(len(r['members']), 1)

    def test_a_disguised_one(self):
        for kind, f in HIDDEN.items():
            with self.subTest(kind):
                self.assertEqual([x[2] for x in K.files([f(P)])], [P])
                r = rate('a.ps1', f(P))
                self.assertTrue(any(t.startswith(E.CARRIES_HIDDEN) for t in texts(r)), why(r))
                self.assertIn(r['level'], ('high', 'critical'), why(r))

    def test_in_a_second_layer(self):
        inner = ps(b64(P))
        r = rate('a.ps1', plain('i~~ex([Text.Encoding]::UTF8.GetString(') + FROM + "'" + b64(inner.encode()) + "')))")
        self.assertTrue(any(t.startswith(E.CARRIES) for t in texts(r)), why(r))

    def test_known_malware_inside(self):
        """What the script carries is looked up like any file: here the harmless program stands on the list of the test."""
        seen = []
        real = E.listed_hash
        try:
            E.listed_hash = lambda r, b: seen.append(bytes(b)) or real(r, b)
            rate('a.ps1', ps(b64(P)))
        finally:
            E.listed_hash = real
        self.assertIn(P, seen)

    def test_starting_it_counts_once(self):
        r = rate('a.py', 'import subprocess\nd="' + b64(P) + '"\nsubprocess.run("a.exe")')
        self.assertIn(E.STARTS_CARRIED, texts(r))
        self.assertNotIn(E.STARTS_CARRIED, texts(rate('a.py', 'd="' + b64(P) + '"')))


class Ordinary(unittest.TestCase):
    def test_other_data(self):
        rnd = random.Random(2)
        for kind, data in {'picture': b'\x89PNG\r\n\x1a\n' + rnd.randbytes(4000), 'font': b'wOF2' + rnd.randbytes(4000), 'compressed text': gzip.compress(rnd.randbytes(3000).hex().encode()),
                           'web assembly': b'\0asm\1\0\0\0' + rnd.randbytes(4000), 'starts with MZ': b'MZ' + rnd.randbytes(4000), 'zeros': bytes(4000),
                           'one byte again and again': b'\x55' * 4000, 'packed document': b'PK\3\4' + bytes(400)}.items():
            for name, text in {'a.py': 'd="' + b64(data) + '"', 'a.js': 'var d=[' + ','.join(map(str, data)) + '];', 'a.ps1': "$d='" + data.hex() + "'"}.items():
                with self.subTest(kind, name=name):
                    self.assertFalse([t for t in texts(rate(name, text)) if t.startswith(E.CARRIES)])

    def test_names_and_tables(self):
        for text in ('\n'.join(f'from package.module{i} import name_{i}' for i in range(900)), 'x = [' + ', '.join(str(i % 300) for i in range(5000)) + ']',
                     'MZ' * 3000, '\n'.join(random.Random(i).randbytes(32).hex() + '  file%d.txt' % i for i in range(300))):
            with self.subTest(text[:30]):
                self.assertEqual(K.files([text]), [])


class Limits(unittest.TestCase):
    def test_no_script_can_hold_it_up(self):
        rnd = random.Random(4)
        for piece in ('1,', '1, ' * 199 + 'x ', '-1,', '0x1,', '4d ', '4d,\\\n', '\\x4d', '4d ' * 199 + 'x', 'A' * 40 + '"+"', 'A' * 39 + ' ', 'TVqQ' + 'A' * 60 + '\n', 'H4sI' + 'A' * 60 + ' ',
                      'TVqQ' * 100 + ' ' * 130, '.replace("@","A")@@', 'A' * 1000 + '=', ' ', '1 ', '1-', b64(rnd.randbytes(3000)) + ' ' * 130):
            with self.subTest(piece[:20]):
                text = piece * (2_000_000 // len(piece))
                t = time.perf_counter()
                K.files([text])
                self.assertLess(time.perf_counter() - t, 5)

    def test_a_bomb(self):
        """Little text, a lot of bytes: no more than the size of one file is unpacked."""
        text = 'd="' + b64(gzip.compress(P + bytes(80 << 20))) + '"'
        t = time.perf_counter()
        found = K.files([text] * 3)
        self.assertLessEqual(sum(len(x[2]) for x in found), K.ROOM)
        self.assertLess(time.perf_counter() - t, 5)

    def test_scripts_in_scripts(self):
        many = '\n\n\n'.join('d="' + b64(P + bytes([i])) + '"' + ' ' * 200 for i in range(60))
        self.assertLessEqual(len(K.files([many])), K.MOST)

    def test_damaged(self):
        for f in (*(f for _, f in WAYS.values()), *HIDDEN.values()):
            text = f(P)
            for cut_at in range(0, len(text), len(text) // 12):
                K.files([text[:cut_at]])
                K.files([text[cut_at:]])


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Scripts and text files that carry a program in their own text, and those that carry a picture, a table or a template. The program is the harmless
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


def changed(f):
    """The program with each byte changed by f(byte, place, what came out before, what went in before)."""
    out, was = [], 0
    for i, c in enumerate(P):
        out.append(f(c, i, out[-1] if out else 77, was if i else 77))
        was = c
    return out


def grown(a, c, k=77):
    out = []
    for x in P:
        out.append(x ^ k)
        k = (k * a + c) % 256
    return out


LOOPED = {
    'less a number': lambda: changed(lambda c, i, o, w: c + 9 & 255), 'a number added, not cut off': lambda: changed(lambda c, i, o, w: c + 90),
    'crossed with the place': lambda: changed(lambda c, i, o, w: c ^ (i & 255)), 'with place and number': lambda: changed(lambda c, i, o, w: c ^ (i * 3 + 23 & 255)),
    'with the place added': lambda: changed(lambda c, i, o, w: c + i * 7 + 5 & 255), 'with the place taken off': lambda: changed(lambda c, i, o, w: c - i & 255),
    'a key that grows': lambda: grown(5, 3), 'another one': lambda: grown(77, 129, 200), 'the byte before, as it came out': lambda: changed(lambda c, i, o, w: c ^ o),
    'the byte before, as it was': lambda: changed(lambda c, i, o, w: c ^ w), 'added to the one before': lambda: changed(lambda c, i, o, w: c + o & 255),
    'less the one before': lambda: changed(lambda c, i, o, w: c - w & 255),
}


def frame(x, what='CERTIFICATE'):
    return f'-----BEGIN {what}-----\r\n' + '\r\n'.join(cut(b64(x), 64)) + f'\r\n-----END {what}-----\r\n'


def dump(p, kind='certutil'):
    """As certutil, xxd, hexdump and PowerShell write one."""
    out = []
    for i in range(0, len(p), 16):
        x = p[i:i + 16]
        letters = ''.join(chr(c) if 32 < c < 127 else '.' for c in x)
        out.append({'certutil': f'{i:04x}\t{x[:8].hex(" ")}  {x[8:].hex(" ")}   {letters}', 'xxd': f'{i:08x}: {x.hex(" ", 2)}  {letters}',
                    'hexdump': f'{i:08x}  {x[:8].hex(" ")}  {x[8:].hex(" ")}  |{letters}|', 'powershell': f'{i:016X} {x.hex(" ").upper()} {letters}'}[kind])
    return '\r\n'.join(out)


EVEN = P + bytes(-len(P) % 512)                             # programs end on a multiple of 512 bytes
AS_TEXT = {
    'base64': lambda p: b64(p),
    'lines': lambda p: '\r\n'.join(cut(b64(p), 76)),
    'with words before it': lambda p: 'Notes for the update\r\n\r\n' + b64(p),
    'hex': lambda p: p.hex(),
    'numbers': lambda p: ','.join(map(str, p)),
    **{x: lambda p, x=x: dump(p, x) for x in ('certutil', 'xxd', 'hexdump', 'powershell')},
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

    def test_a_loop_of_its_own(self):
        for how, f in LOOPED.items():
            n = f()
            for form, text in (('numbers', 'h=[' + ','.join(map(str, n)) + ']'), ('base64', max(n) < 256 and 'h="' + b64(bytes(n)) + '"'), ('hex', max(n) < 256 and 'h="' + bytes(n).hex() + '"')):
                if text:
                    with self.subTest(how=how, form=form):
                        self.assertEqual([(k, x) for _, k, x in K.files([text])], [('exe', P)])

    def test_a_loop_of_its_own_and_other_data(self):
        some = random.Random(4)
        for k in range(300):
            step = some.randrange(256)
            for b in (some.randbytes(400), bytes((i * step + k) & 255 for i in range(400)), bytes(400), b'MZ' + bytes(398), bytes([k & 255]) * 400):
                self.assertEqual(K._loop(b), b'')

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


class TextFiles(unittest.TestCase):
    """Files that are no scripts: nothing starts them, but one command makes the program of them again."""
    def test_a_program_as_text(self):
        for kind, f in AS_TEXT.items():
            for name in ('notes.txt', 'data.log', 'setup.dat', 'noending'):
                with self.subTest(kind, name=name):
                    self.assertEqual([x[2] for x in K.files([f(EVEN)])], [EVEN])
                    r = rate(name, f(EVEN))
                    self.assertTrue(any(t.startswith(E.IS_TEXT_OF + ' (') for t in texts(r)), why(r))
                    self.assertEqual(r['level'], 'medium', why(r))
                    self.assertEqual(len(r['members']), 1)

    def test_other_letters(self):
        for code in ('utf-16', 'utf-16-le', 'utf-8-sig'):
            with self.subTest(code):
                r = E.new_result('a.txt')
                E.analyze_blob(r, 'a.txt', b64(EVEN).encode(code), E.new_ctx(), 0)
                self.assertTrue(any(t.startswith(E.IS_TEXT_OF) for t in texts(r)), why(r))

    def test_a_disguised_one(self):
        for x in (b64(EVEN)[::-1], b64(xor(EVEN, b'example!')), b64(xor(gzip.compress(EVEN), b'\x21'))):
            r = rate('a.txt', x)
            self.assertTrue(any(t.startswith(E.IS_TEXT_OF) for t in texts(r)), why(r))
            self.assertGreaterEqual(r['score'], 35, why(r))

    def test_as_a_certificate(self):
        for what in ('CERTIFICATE', 'RSA PRIVATE KEY'):
            for name in ('a.crt', 'a.pem', 'a.cer', 'a.txt'):
                with self.subTest(what, name=name):
                    r = rate(name, frame(EVEN, what))
                    self.assertIn(E.NO_CERTIFICATE, texts(r), why(r))
                    self.assertGreaterEqual(r['score'], 40, why(r))
        self.assertIn(E.NO_CERTIFICATE, texts(rate('a.crt', frame(gzip.compress(EVEN)))))

    def test_in_a_large_file(self):
        line = '2026-12-27 10:15:01.250 service started, 14 items, all of them in order\r\n'
        text = line * 60_000 + frame(EVEN) + line * 60_000
        r = rate('a.log', text)
        self.assertIn(E.NO_CERTIFICATE, texts(r), why(r))
        self.assertTrue(any(t.startswith(E.IS_TEXT_OF) for t in texts(r)), why(r))
        parts = K.like_data(text)
        self.assertEqual(len(parts), 1)
        self.assertLess(len(parts[0]), 3 * len(EVEN))

    def test_a_full_scan_finds_them(self):
        d = _env.work_dir('as-text')
        want = set()
        for i, x in enumerate([f(EVEN).encode(c) for f in AS_TEXT.values() for c in ('utf-8', 'utf-16', 'utf-16-le')] + [frame(EVEN).encode(), b64(xor(EVEN, b'K')).encode(), b64(gzip.compress(EVEN)).encode()]):
            with open(os.path.join(d, f'{i}.txt'), 'wb') as f:
                f.write(x)
            want.add(f'{i}.txt')
        rnd = random.Random(6)
        for i, x in enumerate((frame(b'\x30\x82\x05\x01' + rnd.randbytes(2000)), b64(rnd.randbytes(4000)), dump(rnd.randbytes(4000)), 'words and more words ' * 300, '1,2,3\n' * 900)):
            with open(os.path.join(d, f'other{i}.txt'), 'w') as f:
                f.write(x)
        self.assertEqual({os.path.basename(p) for p in E.iter_files(d, only_interesting=E.BY_CONTENT)}, want)
        self.assertEqual(list(E.iter_files(d, only_interesting=True)), [])

    def test_real_certificates_and_other_texts(self):
        rnd = random.Random(5)
        der = b'\x30\x82\x05\x01' + rnd.randbytes(1277)
        for kind, text in {'certificates': frame(der) * 40, 'key': frame(der, 'PRIVATE KEY'), 'message': frame(b'\x85\x01\x0c' + rnd.randbytes(4000), 'PGP MESSAGE'),
                           'picture': b64(b'\x89PNG\r\n\x1a\n' + rnd.randbytes(9000)), 'checksums': '\n'.join(rnd.randbytes(32).hex() + f'  file{i}' for i in range(3000)),
                           'dump of a picture': dump(b'\x89PNG\r\n\x1a\n' + rnd.randbytes(9000)), 'dump of the start of a program': dump(P[:64]),
                           'table': '\n'.join(','.join(str(rnd.randrange(300)) for _ in range(20)) for _ in range(9000))}.items():
            with self.subTest(kind):
                r = rate('a.txt', text)
                self.assertEqual((r['score'], r['level']), (0, 'low'), why(r))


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

    def test_no_text_can_hold_it_up(self):
        for piece in ('0000 4d ', '0000\t4d 5a 90 00\n', '00000000: 4d5a 9000\n00000010: 4d5a\n', '-----BEGIN CERTIFICATE-----\n' + 'A' * 32, '-----BEGIN ', '0' * 16 + ' ', '\n        '):
            with self.subTest(piece[:20]):
                text = piece * (2_000_000 // len(piece))
                t = time.perf_counter()
                K.files(K.like_data(text))
                K.framed(text)
                self.assertLess(time.perf_counter() - t, 5)

    def test_a_large_log_costs_little(self):
        text = '2026-12-27 10:15:01.250 service started, 14 items, all of them in order\r\n' * 200_000
        t = time.perf_counter()
        self.assertEqual(K.like_data(text), [])
        self.assertLess(time.perf_counter() - t, 1)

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


class Speed(unittest.TestCase):
    def test_texts_are_collected_only_when_something_may_be_encrypted(self):
        asked = []
        was, K.U.strings = K.U.strings, lambda text, ext: asked.append(ext) or []
        try:
            self.assertEqual(K.encrypted('a = "some text" + "and more"\nprint(a)\n' * 50, 'py'), [])
            self.assertEqual(asked, [])
            K.encrypted('k = b % 256\n', 'py')
            self.assertEqual(asked, ['py'])
        finally:
            K.U.strings = was


if __name__ == '__main__':
    unittest.main()

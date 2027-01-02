# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Shortcuts that save time in large scripts must find exactly what the plain way finds."""
import io
import os
import random
import re
import sys
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import carried
import engine as E
import locked
import sentaway


class SameButQuicker(unittest.TestCase):
    def setUp(self):
        self.r = random.Random(5)

    def lists(self, seps, pieces, n):
        """Random text of number lists of all lengths, with other words between them."""
        r, out = self.r, []
        for _ in range(n):
            kind, sep = r.choice(pieces), r.choice(seps)
            out.append(r.choice(['', 'x', '.', ' ', '-', '&', '0', 'var a=[', '\n', 'é']) + sep.join(kind(r) for _ in range(r.choice([1, 5, 7, 8, 9, 30, 90, 130, 400]))) +
                       r.choice(['', ';', ']', 'z', '0x', '&h', ' ', '.5']))
        return ''.join(out)

    NUMBERS = [lambda r: str(r.randrange(300)), lambda r: '0x%x' % r.randrange(256), lambda r: '0X%02X' % r.randrange(256), lambda r: '&H%X' % r.randrange(256), lambda r: '&h%x&' % r.randrange(256),
               lambda r: '%02x' % r.randrange(256), lambda r: '\\x%02x' % r.randrange(256), lambda r: '%%%02X' % r.randrange(256), lambda r: str(-r.randrange(100)), lambda r: '٣']

    def test_lists_of_bytes(self):
        plain = re.compile(r'(?<![\w.])' + locked._ONE_BYTE + r'(?:\s{0,3},\s{0,5}' + locked._ONE_BYTE + '){7,}+', re.I)
        found = 0
        for _ in range(150):
            text = self.lists([',', ', ', ' ,\n  ', ',,', ';'], self.NUMBERS, 12)
            want = [m.span() for m in plain.finditer(text)]
            self.assertEqual([m.span() for m in locked._LIST.finditer(text)], want)
            found += len(want)
        self.assertGreater(found, 200)

    def test_long_lists_in_zones(self):
        found = 0
        for _ in range(150):
            text = self.lists([',', ' ', ', ', ':', '-', ',\n   ', '', ' , _\r\n', '|'], self.NUMBERS, 8)
            zones = carried._zones(text)
            for rx in (carried._LIST, carried._PAIRS):
                want = [m.span() for m in rx.finditer(text) if m.end() - m.start() >= 400]
                self.assertEqual([m.span() for z in zones for m in rx.finditer(text, *z) if m.end() - m.start() >= 400], want)
                found += len(want)
        self.assertGreater(found, 200)
        for n in (199, 200, 399, 400, 401, 1000):           # wherever a stretch begins
            for before in (0, 1, 199, 200, 201, 399):
                zones = carried._zones('z' * before + '1' * n + 'z' * 300)
                if n >= 400:
                    self.assertEqual(zones, [(before, before + n)])
                self.assertLessEqual(len(zones), 1)

    def test_what_is_known_of_a_script_is_never_taken_from_another(self):
        mail = "const s = new Session()\ns.post('https://a.example/x', body)\n"
        other = 'x = 1  # ' + 'a' * (len(mail) - 9)
        self.assertEqual(len(mail), len(other))
        for _ in range(2):
            self.assertTrue(sentaway._about(mail)[2])
            self.assertFalse(sentaway._about(other)[2])

    def test_copies_of_a_script_in_one_package_are_read_once(self):
        plain = 'function add(a, b) { return a + b }\n' * 100
        odd = plain + 'e~~val(a~~tob("aGVsbG8="));\n'.replace('~~', '')
        files = {'a/lib/x.js': plain, 'b/lib/x.js': plain, 'c/lib/y.js': plain, 'd/lib/x.js': odd, 'e/lib/x.js': odd, 'f/lib/x.js': plain + ' '}
        pack = io.BytesIO()
        with zipfile.ZipFile(pack, 'w') as z:
            for name, text in files.items():
                z.writestr(name, text)
        real, seen = E.analyze_script, []

        def counted(r, data, name, ctx=None):
            seen.append(name)
            return real(r, data, name, ctx)

        def rated():
            del seen[:]
            r = E.new_result('C:\\x\\pack.nupkg')
            E.analyze_blob(r, 'pack.nupkg', pack.getvalue(), E.new_ctx(), 0)
            return E.finalize(r)
        with mock.patch.object(E, 'analyze_script', counted):
            quick, read = rated(), sorted(seen)
            with mock.patch.object(E, '_script_key', return_value=None):
                slow = rated()
                self.assertEqual(len(seen), 6)
        self.assertEqual(len(read), 4, read)                    # x.js, the same as y.js, and the two others
        self.assertEqual(quick, slow)
        self.assertEqual(sum(m['name'].endswith(('d/lib/x.js', 'e/lib/x.js')) or m['score'] >= 20 for m in quick['members']), 2)


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""False alarms found with one real file of every type on a PC: 16-bit fonts, search rules for YARA, app packages without a signature."""
import io
import struct
import unittest
import zipfile

from tests import _env  # noqa: F401
import engine as E

P = lambda s: s.replace('~~', '')
DAMAGED = 'program header is damaged'
ODD = 'is a program with an unusual extension'
UNSIGNED = 'app package without a signature'


def old(names=0x60, size=2000, sign=b'NE'):
    """The head of a font of 16-bit Windows; the rest is empty."""
    b = bytearray(size)
    b[:2] = b'MZ'
    struct.pack_into('<I', b, 0x3c, 0x80)
    b[0x80:0x82] = sign
    struct.pack_into('<HHH', b, 0x80 + 0x22, 0x40, 0x40, names)
    return bytes(b)


def package(publisher='CN=A', manifest=True, inside='a.exe'):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        if manifest:
            z.writestr('AppxManifest.xml', '<Package><Identity Name="A" Publisher="%s" Version="1.0.0.0"/></Package>' % publisher)
        z.writestr(inside, 'text')
    return b.getvalue()


def rate(name, data):
    r = E.new_result('')
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], ' | '.join(x[1] for x in r['reasons'])


class EveryType(unittest.TestCase):
    def test_a_font_of_16_bit_windows(self):
        score, why = rate('small.fon', old())
        self.assertLess(score, 10, why)
        self.assertNotIn(DAMAGED, why)
        self.assertNotIn(ODD, why)

    def test_what_only_says_it_is_one(self):
        self.assertIn(DAMAGED, rate('small.fon', old(sign=b'XX'))[1])
        self.assertIn(DAMAGED, rate('small.fon', old(names=9000))[1])           # its tables lie outside the file
        self.assertIn(ODD, rate('small.abc', old())[1])
        self.assertIn('disguised', rate('small.jpg', old())[1])

    def test_an_app_package_without_a_signature(self):
        self.assertLess(rate('a.msix', package())[0], 20)
        self.assertIn(UNSIGNED, rate('a.msix', package())[1])
        self.assertGreaterEqual(rate('a.msix', package('CN=A, OID.2.25.311729368913984317654407730594956997722=1'))[0], 20)
        self.assertGreaterEqual(rate('a.msix', package(manifest=False))[0], 20)

    def test_a_web_app_of_office(self):
        self.assertLess(rate('a.msix', package('CN=outlook.office.com, OID.2.25.311729368913984317654407730594956997722=1', inside='Images/a.png'))[0], 20)

    def test_an_entry_that_is_the_folder_itself(self):
        def made(name):
            b = io.BytesIO()
            with zipfile.ZipFile(b, 'w') as z:
                z.writestr(zipfile.ZipInfo(name), '')
                z.writestr('a.js', 'var a = 1;')
            return b.getvalue()
        self.assertNotIn('outside', rate('login.spa', made('/'))[1])
        for way_out in ('/a.js', '../a.js', 'C:/a.js'):
            self.assertIn('outside', rate('login.spa', made(way_out))[1])

    def test_search_rules(self):
        rules = P('rule Loader {\n  strings:\n    $a = "power~~shell" nocase\n    $b = "Down~~loadString" nocase\n    $c = "IE~~X" nocase\n  condition:\n    all of them\n}\n').encode()
        self.assertTrue(E.rules_file('yar', 'other', rules))
        self.assertFalse(E.rules_file('ps1', 'script', rules))
        self.assertFalse(E.rules_file('yar', 'other', rules.replace(b'condition:', b'')))
        self.assertFalse(E.rules_file('yar', 'pe', b'MZ' + rules))
        self.assertLess(rate('a.yar', rules)[0], 20)


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""A harmful script behind tens of megabytes of remarks. Windows runs a script of any size, but Ellis read only the first 32 MB of one (16 MB
of a web page), so any script could be made Low that way. The rest is searched now, and what can start something is rated with all the
rules. The limits are made small here, so that the files can be small too. Files made here, in memory only."""
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
from tests.test_attached_files import eml, rate, seven, zipped
from tests.test_build_files import HARM
from tests.test_loginpage import HIGH, P
from tests.test_same_in_every_place import tgz
from tests.test_settle import HIDDEN, SCRIPTS

RUN = 'new Active' + 'XObject("WScr' + 'ipt.Shell").Run(' + repr(HARM) + ')'
SMALL = 4096                                                    # what stands for a megabyte: 32 of them are 128 KB
KINDS = {'a.js': ('// a note about nothing at all, really\n', RUN),
         'a.ps1': ('# a note about nothing at all, really\n', HARM),
         'a.bat': ('rem a note about nothing at all\n', HARM),
         'a.py': ('# a note about nothing at all\n', 'import os\nos.sys' + 'tem(' + repr(HARM) + ')'),
         'a.html': ('<p>a line about nothing at all</p>\n', '<script>' + RUN + '</script>')}


def small():
    return mock.patch.multiple(E, MB=SMALL, READ_CAPS={**E.READ_CAPS, 'script': 32 * SMALL, 'web': 16 * SMALL}, FAR_PIECE=1024, FAR_MAX=32 * 1024)


class BehindFiller(unittest.TestCase):
    def test_at_the_end_and_in_the_middle(self):
        for name, (line, bad) in KINDS.items():
            much = line * (600_000 // len(line))
            alone = rate(name, bad.encode())['score']
            self.assertGreaterEqual(alone, 80, name)
            for where, text in (('end', much + bad), ('middle', much + bad + '\n' + much)):
                with self.subTest(name=name, where=where), small():
                    r = rate(name, text.encode())
                    self.assertGreaterEqual(r['score'], 80)
                    self.assertTrue(r['incomplete'])

    def test_in_two_byte_letters(self):
        line, bad = KINDS['a.ps1']
        with small():
            self.assertGreaterEqual(rate('a.ps1', b'\xff\xfe' + (line * 9000 + bad).encode('utf-16-le'))['score'], 80)

    def test_inside_an_archive(self):
        line, bad = KINDS['a.ps1']
        long = (line * (600_000 // len(line)) + bad).encode()                  # more than is read of any other file in there (256 KB here)
        for kind, d in (('a.zip', zipped({'run.ps1': long})), ('a.tgz', tgz({'run.ps1': long})), ('a.7z', seven(long))):
            with self.subTest(kind), small():
                self.assertGreaterEqual(rate(kind, d)['score'], 60)
        self.assertEqual((E.read_most('a.ps1', E.GB), E.read_most('a.html', E.GB), E.read_most('a.exe', E.GB)), (256 * E.MB, 256 * E.MB, 64 * E.MB))

    def test_an_attachment_behind_a_long_mail(self):
        d = eml(HARM.encode())
        self.assertEqual(E.READ_CAPS['eml'], E.MAIL_READ)
        self.assertEqual(E.MAIL_READ, 64 * E.MB)
        self.assertGreaterEqual(rate('a.eml', d)['score'], 60)

    def test_harmless_ones_get_few_points(self):
        for name, (line, _) in KINDS.items():
            with self.subTest(name), small():
                r = rate(name, (line * (600_000 // len(line))).encode())
                self.assertEqual((r['level'], r['incomplete']), ('low', True))
                self.assertLessEqual(r['score'], E.LARGE + 5)           # (5 is what any small .js file gets)

    def test_rules_that_look_at_the_beginning_only(self):
        """Some rules read so many letters or lines and no more: 30,000 empty lines or a few megabytes in front were enough, and Ellis did not say so."""
        line = {'py': '# nothing at all in here\n', 'ps1': '# nothing at all in here\n', 'bat': 'rem nothing at all in here\n', 'vbs': "' nothing at all in here\n"}
        junk = {'py': 'v%d = "%d"\n', 'ps1': '$v%d = "%d"\n', 'bat': 'set v%d=%d\n', 'vbs': 'v%d = "%d"\n'}
        for name, bad in (HIDDEN['py attrib'], SCRIPTS['ps'], SCRIPTS['bat'], SCRIPTS['vbs']):
            ext, bad = E.ext_of(name), P(bad)
            alone = rate(name, bad.encode())['score']
            self.assertGreaterEqual(alone, 45, name)
            for what, front in (('empty lines', '\n' * 30_000), ('remarks', line[ext] * 50_000), ('code', ''.join(junk[ext] % (i, i * 7919) for i in range(25_000)))):
                with self.subTest(name=name, what=what):
                    self.assertGreaterEqual(rate(name, (front + bad).encode())['score'], 45)

    def test_a_login_page_behind_filler(self):
        name, text = HIGH['in the name of DHL'][0], P(HIGH['in the name of DHL'][1])
        self.assertGreaterEqual(rate(name, text.encode())['score'], 45)
        self.assertGreaterEqual(rate(name, ('<!-- nothing at all in here -->\n' * 160_000 + text).encode())['score'], 45)

    def test_without_filler(self):
        text = '# a\r\n\r\n   \r\nx = 1' + ' ' * 900 + '# b\r\n' + 'print("the same line once more")\r\n' * 50 + '#!y\r\n}\r\n}\r\n}\r\n}\r\n}'
        self.assertEqual(E.without_filler(text, 'py').split('\n'), ['x = 1 # b'] + ['print("the same line once more")'] * 3 + ['#!y'] + ['}'] * 5)
        self.assertEqual(E.without_filler('rem a\n@REM b\n:: c\nremove\n', 'bat'), 'remove\n')

    def test_long_harmless_ones_stay_low(self):
        for ext, one in (('py', 'def f%d(a):\n    return a + %d\n'), ('ps1', 'function F%d($a) {\n  return $a + %d\n}\n'), ('js', 'function f%d(a){\n  return a + %d\n}\n')):
            r = rate('a.' + ext, ''.join(one % (i, i) for i in range(12_000)).encode())
            self.assertEqual((r['level'], bool(r.get('incomplete'))), ('low', False), ext)

    def test_what_is_picked(self):
        fill = b'x = 1\n' * 200_000
        d = fill + b'start /b a.exe\n' + fill
        text, whole = E.far_text(d, 100_000)
        self.assertTrue(whole)
        self.assertIn(b'start /b', text)
        self.assertTrue(text.endswith(d[-1000:]))
        self.assertLess(len(text), 400_000)
        text, whole = E.far_text(b'start /b a.exe\n' * 1_000_000, 100_000)      # more than there is room for: the start and the end of it
        self.assertEqual((len(text) <= E.FAR_MAX, whole), (True, False))
        self.assertEqual(E.far_text(d, 100_000, ctx={**E.new_ctx(), 'deadline': 0})[1], False)

    def test_what_starts_something(self):
        for t in ('eval (x)', 'exec(x)', 'x; new func' + 'tion("a")', 'pop' + 'en', 'cmd /c'):
            self.assertTrue(E._starts_something(t.encode()), t)
        for t in ('evaluate(x)', 'pattern.exec(x)', 'medieval(', 'a function', ''):
            self.assertFalse(E._starts_something(t.encode()), t)


if __name__ == '__main__':
    unittest.main()

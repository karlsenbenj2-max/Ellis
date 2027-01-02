# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The four wrong warnings among 57,124 installed files of other makers (2 January 2027), and what has to stay a warning beside them.
The texts below are harmless pieces of scripts. They are only read, never started, and their telling words are split up."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import engine as E

PACKED = ((18, 'packed/encrypted with UPX to hide its code'), (12, 'has code sections that can rewrite themselves (UPX0, UPX1)'),
          (12, 'its code is compressed or encrypted (high entropy in UPX1)'), (15, 'imports almost nothing and hides its real code - typical of packed malware'))


def P(text):
    return text.replace('~~', '')


def program(path, looks, reasons=(), company=''):
    r = E.new_result(path)
    r['kind'], r['looks'], r['company'] = 'pe', looks, company
    for x in reasons:
        E.add(r, *x)
    return r


class LargerSample(unittest.TestCase):
    def test_a_packed_program_that_its_maker_signed(self):
        def rated(looks, status='Valid', more=()):
            r = program('C:\\apps\\x\\icudt.dll', looks, PACKED + tuple(more))
            E.apply_signature(r, status, 'Example Software Ltd' if status == 'Valid' else '', 'Authenticode', 'o')         # (o: whether it was withdrawn could not be checked)
            return E.finalize(r)['level']
        self.assertEqual(rated(0.03), 'low')
        self.assertEqual(rated(0.5), 'medium')                                          # it looks like something the model knows
        self.assertEqual(rated(0.03, more=[(20, 'does something else')]), 'medium')      # packing is not all there is
        self.assertEqual(rated(0.03, more=[(25, 'a fact that no signature takes away', True)]), 'high')
        self.assertIn(rated(0.03, 'NotSigned'), ('high', 'critical'))

    def test_an_unsigned_library_of_microsoft_in_the_folder_of_dotnet(self):
        gac = 'C:\\Windows\\Microsoft.NET\\assembly\\GAC_32\\Example.Framework\\v4.0_4.0.0.0__0000000000000000\\Example.Framework.dll'

        def rated(path, looks):
            r = program(path, looks, [(10, 'can record keystrokes')], 'Microsoft Corporation')
            E.apply_signature(r, 'NotSigned', '')
            return E.finalize(r)['level']
        self.assertEqual(rated(gac, 0.0009), 'low')
        self.assertEqual(rated(gac, 0.3), 'medium')
        self.assertEqual(rated('C:\\Users\\example\\Downloads\\Example.Framework.dll', 0.0009), 'medium')
        self.assertEqual(rated('C:\\Windows\\Temp\\Example.Framework.dll', 0.0009), 'medium')

    HIDDEN = 'runs hidden or encoded commands'

    def reasons(self, text):
        r = E.new_result('x')
        E.analyze_script_text(r, text.lower())
        return [t for _, t, _ in r['reasons']]

    def test_a_decoder_inside_a_module_that_is_kept_as_text(self):
        # webpack's builds for developers: every module is a text, and the text is run
        module = P('((module) => {\n"use strict";\ne~~val("\\n\\nfunction a~~tob(str) {\\n  return Buf~~fer.from(str, \'base64\').toString(\'binary\');\\n}\\n\\nmodule.exports = a~~tob;\\n");\n})')
        self.assertNotIn(self.HIDDEN, self.reasons(module))
        for text in ('e~~val(a~~tob("aGVsbG8="))', 'e~~val("" + a~~tob(x))', 'e~~val("var a = 1;" + a~~tob(x))', "e~~val('\\n' + a~~tob(x))",
                     'e~~val("\\n\\nvar a = 1; var b = 2; var c = 3; var d = 4; e~~val(a~~tob(x)); var e = 5; var f = 6; var g = 7;\\n")'):
            self.assertIn(self.HIDDEN, self.reasons(P(text)), text.replace('~~', '-'))

    def test_two_everyday_signs_in_a_program_of_megabytes(self):
        plain = ''.join(f'function f{i}(a,b){{return a*{i}+b}}\n' for i in range(12000))
        everyday = P('\nconst cp = require("child_~~process");\nfunction g(u) { return fetch(u).then(r => r.text()) }\nconst all = e~~val("this");\n'
                     'import urllib.request, subprocess\ndata = urllib.request.urlopen(URL).read()\nsub~~process.run(["sort", "x"])\n')

        def rated(more='', size=len(plain)):
            r = E.new_result('C:\\apps\\x\\main.js')
            E.analyze_script(r, (plain[:size] + everyday + more + plain[:size]).encode(), 'main.js')
            return E.finalize(r)
        r = rated()
        self.assertEqual(r['level'], 'low', [x[0] for x in r['reasons']])
        self.assertEqual({x[1]: x[0] for x in r['reasons']}[E.DOWNLOAD_AND_STARTS[1]], 5)
        self.assertNotEqual(rated(P('e~~val(a~~tob("aGVsbG8="));\n'))['level'], 'low')      # with something that is not in every large program
        self.assertEqual({x[1]: x[0] for x in rated(size=2000)['reasons']}[E.DOWNLOAD_AND_STARTS[1]], 10)      # a small script


if __name__ == '__main__':
    unittest.main()

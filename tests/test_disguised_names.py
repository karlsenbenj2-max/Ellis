# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The example of every rule for running code, disguised in the usual ways: names cut up, swapped, backwards or made of numbers, and
whole texts encoded once or twice. Everything stays text in memory and is only rated."""
import base64
import gzip
import random
import re
import time
import unittest

from tests import _env  # noqa: F401
from tests.test_running_code import BAD, plain
import coderules as C
import engine as E

NAME = re.compile(r'(?<![\w$.:\\/%"\'-])([A-Za-z]{3,}-[A-Za-z]{3,}|reg|sc|net|netsh|vssadmin|wbadmin|bcdedit|schtasks|certutil|wevtutil|attrib|cipher|taskkill|copy|del|rd|curl)(?:\.exe)?(?=\s)', re.I)
rnd = random.Random(7)


def names(f):
    return lambda t: NAME.sub(lambda m: f(m[0]), t)


def half(x, q="'"):
    k = len(x) // 2
    return f"({q}{x[:k]}{q}+{q}{x[k:]}{q})"


def order(x):
    k = len(x) // 3 or 1
    a = [x[:k], x[k:2 * k], x[2 * k:]]
    return "('{2}{0}{1}' -f '" + "','".join([a[1], a[2], a[0]]) + "')"


def quoted_path(t):
    return re.sub(r'(?<=\\)([A-Za-z]{4,})(?=\\)', lambda m: m[1][:2] + '`' + m[1][2:] if m[1][2] not in 'abefnrtuv0' else m[1], t)


def b64(t):
    return base64.b64encode(t.encode('utf-16-le')).decode()


TWISTS = {
    'as it is': lambda t: t,
    'other letters': lambda t: ''.join(rnd.choice((c.upper(), c.lower())) for c in t),
    'more blanks': names(lambda x: x + '   \t '),
    'backticks in names': names(lambda x: x[:2] + '`' + x[2:] if x[2:3].lower() not in 'abefnrtuv0' else x[0] + '`' + x[1:] if x[1:2].lower() not in 'abefnrtuv0' else x),
    'carets in names': names(lambda x: '^'.join(x)),
    'names in two halves': names(lambda x: '& ' + half(x)),
    'names out of order': names(lambda x: '& ' + order(x)),
    'names in a variable': lambda t: ''.join(f"$q{i} = '{x}'\n" for i, x in enumerate(dict.fromkeys(m[0] for m in NAME.finditer(t)))) + NAME.sub(lambda m: '& $q' + str(list(dict.fromkeys(x[0] for x in NAME.finditer(t))).index(m[0])), t),
    'names with Replace': names(lambda x: "& ('" + '#'.join(x) + "'.Replace('#',''))"),
    'names with -replace': names(lambda x: "& ('" + '#'.join(x) + "' -replace '#')"),
    'names from numbers': names(lambda x: '& ([char[]](' + ','.join(str(ord(c)) for c in x) + ") -join '')"),
    'names backwards': names(lambda x: "& (-join '" + x[::-1] + "'[" + '-1..-' + str(len(x)) + '])'),
    'backticks in paths': quoted_path,
    'comments between': names(lambda x: x + ' <# a #>'),
    'whole text encoded': lambda t: 'powershell -enc ' + b64(t),
    'encoded twice': lambda t: 'powershell -enc ' + b64('powershell -enc ' + b64(t)),
    'text from base64': lambda t: "$x = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(t.encode()).decode() + "'))\niex $x",
    'text packed': lambda t: "$s = New-Object IO.MemoryStream(,[Convert]::FromBase64String('" + base64.b64encode(gzip.compress(t.encode(), mtime=0)).decode() + "'))\niex (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream($s,[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()",
    'text backwards': lambda t: "$x = '" + t.replace("'", "''")[::-1] + "'\niex (-join $x[-1..-($x.Length)])",
    'text from numbers': lambda t: '$x = ' + ','.join(str(ord(c)) for c in t) + '\niex (-join ($x | % { [char]$_ }))',
    'text with -bxor': lambda t: '$x = ' + ','.join(str(ord(c) ^ 35) for c in t) + '\niex (-join ($x | % { [char]($_ -bxor 35) }))',
    'in a function': lambda t: 'function a1 {\n' + t + '\n}\na1',
    'in a script block': lambda t: '& {' + t + '}',
    'given to cmd': lambda t: 'cmd /c "' + t.replace('"', '""') + '"' if '\n' not in t else t,
    'started with Start-Process': lambda t: 'Start-Process powershell -ArgumentList \'-c "' + t.replace("'", "''").replace('"', '\\"') + '"\'' if '\n' not in t else t,
    'as a job': lambda t: 'Start-Job { ' + t + ' } | Out-Null',
    'try around it': lambda t: 'try { ' + t + ' } catch { }',
}


def file_level(t):
    r = E.new_result('x.ps1')
    E.analyze_script(r, t.encode('utf-8'), 'x.ps1', E.new_ctx(seconds=20))
    E.finalize(r)
    return r['level']


class Disguised(unittest.TestCase):
    def test_a_disguised_name_hides_no_act(self):
        for twist, f in TWISTS.items():
            if not twist.startswith(('names', 'backticks', 'carets', 'comments', 'other', 'more', 'in a', 'try')):
                continue
            for why, text in BAD.items():
                if why == 'deletes everything in your user folder' and twist in ('names in a variable', 'names from numbers'):
                    continue                                        # (a command of cmd that PowerShell does not know in this form)
                with self.subTest(twist=twist, why=why):
                    self.assertTrue(C.rate(f(plain(text))))

    def test_a_file_with_an_encoded_text(self):
        for twist in ('whole text encoded', 'encoded twice', 'text from base64', 'text packed', 'text from numbers', 'text with -bxor'):
            for why, text in BAD.items():
                with self.subTest(twist=twist, why=why):
                    self.assertNotEqual(file_level(TWISTS[twist](plain(text))), 'low')

    def test_words_put_right(self):
        for text, want in (("'a#b#c'.replace('#','')", "'abc'"), ("('a#b@c'.replace('#','').replace('@','x'))", "('abxc'"), ("'a.b' -replace '\\.','-'", "'a-b'"), ("'a1b2' -replace '[12]'", "'ab'"),
                           ("'abc' -replace '.*','x'", "'abc' -replace '.*','x'"), ("'abc' -replace '\\w'", "'abc' -replace '\\w'"), ("'cba'[-1..-3] -join ''", "'abc'"), ('strreverse("cba")', '"abc"'),
                           ('replace("a#b","#","")', '"ab"'), ('$x.replace("a", "b")', '$x.replace("a", "b")')):
            with self.subTest(text):
                self.assertTrue(E._put_right(text).startswith(want), E._put_right(text))
        for text, want in (("& ('reg') add x", '& reg add x'), ("&('sch'+'tasks') /create", '& schtasks /create'), ("& 'c:\\a b\\c.exe' x", "& 'c:\\a b\\c.exe' x")):
            with self.subTest(text):
                self.assertEqual(E.unbuild_strings(text), want)

    def test_encoded_in_layers(self):
        t = 'write-output "hello there"'
        for _ in range(3):
            t = 'powershell -enc ' + b64(t)
        self.assertEqual(E.hidden_commands(t, False)[-1], 'write-output "hello there"')

    def test_hostile_texts_take_no_time(self):
        for text in ("'a'.replace(" * 40000, "'" + 'a' * 390 + "'.replace('a','bbbbbbbbbbbbbbbbbbbb')" * 3000, "'a' -replace 'a'" * 30000, "'a'[-1..-" * 40000, "& ('a" * 60000, "&(((" * 90000, '"' * 300000,
                     'strreverse("' * 40000, 'replace("a","a","' * 30000):
            with self.subTest(text[:30]):
                a = time.perf_counter()
                E.unbuild_strings(text)
                self.assertLess(time.perf_counter() - a, 6)


if __name__ == '__main__':
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The commands of test_disguised_commands.py in scripts that put them right in a loop of their own (ownloop.py).
Everything stays text in memory and is only rated."""
import base64
import random
import time
import unittest

from tests import _env  # noqa: F401
import ownloop as O
import undisguise as U
from tests.test_disguised_commands import COMMANDS
from tests.test_disguised_scripts import level

P = lambda t: t.replace('~~', '')
FINE = ['echo hello to all of you out there', 'C:\\Program Files\\Example\\example.exe --version', 'The quick brown fox jumps over the lazy dog']
# name: (what the maker does to a letter, what the script does; V value, I place, X the operation, K a named number, Q a list of numbers)
K, Q = 23, [7, 91, 33, 18, 60]
WAYS = {
    'fixed number': (lambda c, i: c ^ K, 'V X 23', ''),
    'named number': (lambda c, i: c ^ K, 'V X K', 'K=23'),
    'number first': (lambda c, i: c ^ K, '23 X V', ''),
    'less a fixed one': (lambda c, i: c + 9, 'V - 9', ''),
    'less a named one': (lambda c, i: c + 9, 'V - K', 'K=9'),
    'from a number': (lambda c, i: 255 - c, '255 - V', ''),
    'place': (lambda c, i: c ^ (i & 255), 'V X I', ''),
    'place and number': (lambda c, i: c ^ (K + i & 255), 'V X (23 + I)', ''),
    'less the place': (lambda c, i: c + i, 'V - I', ''),
    'two steps': (lambda c, i: (c ^ K) + 5, '(V - 5) X 23', ''),
    'times': (lambda c, i: c * 3, 'V / 3', ''),
    'times and more': (lambda c, i: c * 3 + 7, '(V - 7) / 3', ''),
    'list of keys': (lambda c, i: c ^ Q[i % 5], 'V X Q', 'Q'),
    'less a list': (lambda c, i: c + Q[i % 5], 'V - Q', 'Q'),
}
TEXT = {
    'js': ('var h=@D;@Kvar r="";for(var i=0;i<h.length;i++){r+=String.from~~CharCode(@E)}new Active~~XObject("WScr~~ipt.Sh~~ell").Ru~~n(r,0)', 'h[i]', 'i', '^', 'k', 'q[i%q.length]', 'var k={};', 'var q=[{}];'),
    'vbs': ('h=@D\n@Kr=""\nFor i=0 To UBound(h)\nr=r & Ch~~r(@E)\nNext\nCreate~~Object("WScr~~ipt.Sh~~ell").Ru~~n r,0', 'h(i)', 'i', 'Xor', 'k', 'q(i Mod 5)', 'k={}\n', 'q=Array({})\n'),
    'ps1': ('$h=@D;@K$r="";for($i=0;$i -lt $h.Length;$i++){$r+=[ch~~ar](@E)};i~~ex $r', '$h[$i]', '$i', '-bx~~or', '$k', '$q[$i % 5]', '$k={};', '$q=@({});'),
    'py': ('import os\nh=@D\n@Kr=""\nfor i in range(len(h)):\n    r+=ch~~r(@E)\nos.sys~~tem(r)', 'h[i]', 'i', '^', 'k', 'q[i%5]', 'k={}\n', 'q=[{}]\n'),
}
DATA = {
    'numbers': {'js': lambda n: '[' + ','.join(map(str, n)) + ']', 'vbs': lambda n: 'Array(' + ','.join(map(str, n)) + ')', 'ps1': lambda n: '@(' + ','.join(map(str, n)) + ')', 'py': lambda n: '[' + ','.join(map(str, n)) + ']'},
    'split': {'js': lambda n: '"' + '-'.join(map(str, n)) + '".split("-")', 'vbs': lambda n: 'Split("' + '-'.join(map(str, n)) + '","-")', 'ps1': lambda n: '"' + '-'.join(map(str, n)) + '".Split("-")',
              'py': lambda n: '[int(x) for x in "' + '-'.join(map(str, n)) + '".split("-")]'},
    'hex': {'js': lambda n: '"' + bytes(n).hex() + '".match(/../g).map(x=>parseInt(x,16))', 'ps1': lambda n: '("' + bytes(n).hex() + '" -split "(..)" | ? {$_} | % {[convert]::ToInt32($_,16)})', 'py': lambda n: 'bytes.fromhex("' + bytes(n).hex() + '")'},
    'base64': {'js': lambda n: 'atob("' + base64.b64encode(bytes(n)).decode() + '").split("").map(x=>x.charCodeAt(0))', 'ps1': lambda n: '[convert]::FromBase64String("' + base64.b64encode(bytes(n)).decode() + '")',
               'py': lambda n: 'base64.b64decode("' + base64.b64encode(bytes(n)).decode() + '")'},
}


def script(ext, way, data, text):
    f, e, k = WAYS[way]
    t, V, I, X, KN, QN, setk, setq = TEXT[ext]
    n = [f(ord(c), i) for i, c in enumerate(text)]
    if data in ('hex', 'base64') and max(n) > 255 or ext not in DATA[data]:
        return None
    e = ''.join({'V': V, 'I': I, 'X': X, 'K': KN, 'Q': QN}.get(c, c) for c in e)
    pre = setq.format(','.join(map(str, Q))) if k == 'Q' else setk.format(k[2:]) if k else ''
    return P(t).replace('@D', DATA[data][ext](n)).replace('@K', P(pre)).replace('@E', P(e))


_any = random.Random(5)
AB = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:/\\-_"\'%$()&;,=+|<>{}[]@!?*'
MIX = ''.join(_any.sample(AB, len(AB)))
B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
B6M = ''.join(_any.sample(B64, 64))
jsrun, vbrun, pyrun = P('new Active~~XObject("WScr~~ipt.Sh~~ell").Ru~~n(r,0)'), P('Create~~Object("WScr~~ipt.Sh~~ell").Ru~~n r,0'), P('os.sys~~tem(r)')
nums = lambda n: ','.join(map(str, n))
q = lambda s: s.replace('\\', '\\\\').replace('"', '\\"')
raw = lambda n: ''.join('\\x%02x' % c for c in n)


def grow(x):
    k, out = 77, []
    for c in x:
        out.append(ord(c) ^ k); k = (k * 5 + 3) % 256
    return out


def prev(x):
    k, out = 77, []
    for c in x:
        k = ord(c) ^ k; out.append(k)
    return out


def own(x):
    k, out = 77, []
    for c in x:
        out.append(ord(c) ^ k); k = ord(c)
    return out


H = {
    'js key grows': ('js', lambda x: f'var h=[{nums(grow(x))}],k=77,r="";for(var i=0;i<h.length;i++){{r+=String.fromCharCode(h[i]^k);k=(k*5+3)%256}}{jsrun}'),
    'py changed by the one before': ('py', lambda x: f'h=[{nums(prev(x))}]\nk=77\nr=""\nfor c in h:\n    r+=chr(c^k)\n    k=c\n{pyrun}'),
    'js changed by the letter before': ('js', lambda x: f'var h=[{nums(own(x))}],k=77,r="";for(var i=0;i<h.length;i++){{k=h[i]^k;r+=String.fromCharCode(k)}}{jsrun}'),
    'vbs hex, place in twos': ('vbs', lambda x: 'h="' + ''.join('%02X' % (ord(c) ^ (2 * i + 1 & 255)) for i, c in enumerate(x)) + f'"\nFor i=1 To Len(h) Step 2\nr=r & Chr(CInt("&H" & Mid(h,i,2)) Xor (i And 255))\nNext\n{vbrun}'),
    'vbs letters from Asc, key text': ('vbs', lambda x: 'h=Array(' + nums(ord(c) ^ ord('Winter'[i % 6]) for i, c in enumerate(x)) + f')\nk="Winter"\nFor i=0 To UBound(h)\nr=r & Chr(h(i) Xor Asc(Mid(k,(i Mod Len(k))+1,1)))\nNext\n{vbrun}'),
    'js key text starts later': ('js', lambda x: f'var h=[{nums(ord(c) ^ ord("Winter"[(i + 2) % 6]) for i, c in enumerate(x))}],k="Winter",r="";for(var i=0;i<h.length;i++)r+=String.fromCharCode(h[i]^k.charCodeAt((i+2)%6));{jsrun}'),
    'js raw letters': ('js', lambda x: f'var h="{raw(ord(c) ^ 9 for c in x)}",k=9,r="";for(var i=0;i<h.length;i++)r+=String.fromCharCode(h.charCodeAt(i)^k);{jsrun}'),
    'vbs moved letters': ('vbs', lambda x: 'h="' + ''.join(chr(ord(c) + 1) for c in x).replace('"', '""') + f'"\nk=1\nFor i=1 To Len(h)\nr=r & Chr(Asc(Mid(h,i,1))-k)\nNext\n{vbrun}'),
    'js mixed alphabet': ('js', lambda x: f'var a="{q(AB)}",b="{q(MIX)}",h="{q(x.translate(str.maketrans(AB, MIX)))}",r="";for(var i=0;i<h.length;i++)r+=a.charAt(b.indexOf(h.charAt(i)));{jsrun}'),
    'py own base64': ('py', lambda x: f'a="{B64}"\nb="{B6M}"\nh="{base64.b64encode(x.encode()).decode().translate(str.maketrans(B64, B6M))}"\nr=base64.b64decode(h.translate(str.maketrans(b,a))).decode()\n{pyrun}'),
    'js backwards and changed': ('js', lambda x: f'var h=[{nums(ord(c) ^ 23 for c in x[::-1])}],k=23,r="";for(var i=h.length-1;i>=0;i--)r+=String.fromCharCode(h[i]^k);{jsrun}'),
    'ps1 two bytes a letter': ('ps1', lambda x: '$h=[convert]::FromBase64String("' + base64.b64encode(bytes(c ^ 41 for c in x.encode('utf-16-le'))).decode() + '");$k=41;for($i=0;$i -lt $h.Length;$i++){$h[$i]=$h[$i] ' + P('-bx~~or $k};i~~ex ([Text.Encoding]::Unicode.GetString($h))')),
    'js every number has letters around it': ('js', lambda x: 'var h="' + ''.join(_any.choice('ghjkmnpq') + str(ord(c) + 40) for c in x) + f'".match(/\\d+/g),k=40,r="";for(var i=0;i<h.length;i++)r+=String.fromCharCode(h[i]-k);{jsrun}'),
    'js numbers in 36': ('js', lambda x: 'var h="' + ' '.join(base(ord(c) * 7) for c in x) + f'".split(" "),r="";for(var i=0;i<h.length;i++)r+=String.fromCharCode(parseInt(h[i],36)/7);{jsrun}'),
    'lua named': ('lua', lambda x: f'local h={{{nums(ord(c) + 5 for c in x)}}}\nlocal k=5\nlocal r=""\nfor i=1,#h do r=r..string.char(h[i]-k) end\n' + P('os.exe~~cute(r)')),
    'php key text': ('php', lambda x: '<?php $h=base64_decode("' + base64.b64encode(bytes(ord(c) ^ ord('Winter'[i % 6]) for i, c in enumerate(x))).decode() + '");$k="Winter";$r="";for($i=0;$i<strlen($h);$i++)$r.=chr(ord($h[$i])^ord($k[$i%6]));' + P('sys~~tem($r);')),
    'au3 named': ('au3', lambda x: f'Local $h[{len(x)}]=[{nums(ord(c) ^ 19 for c in x)}]\n$k=19\nFor $i=0 To UBound($h)-1\n$r&=Chr(BitXOR($h[$i],$k))\nNext\n' + P('Ru~~n($r,"",@SW_HIDE)')),
    'hta': ('hta', lambda x: f'<script language="VBScript">\nh=Array({nums(ord(c) * 2 + 1 for c in x)})\nFor i=0 To UBound(h)\nr=r & Chr((h(i)-1)/2)\nNext\n{vbrun}\n</script>'),
}


def base(n):
    s = ''
    while n:
        s = '0123456789abcdefghijklmnopqrstuvwxyz'[n % 36] + s; n //= 36
    return s


class OwnLoops(unittest.TestCase):
    def test_no_way_of_changing_letters_hides_a_command(self):
        for ext in TEXT:
            for way in WAYS:
                for data in DATA:
                    for x in COMMANDS:
                        s = script(ext, way, data, x)
                        if s:
                            with self.subTest(ext=ext, way=way, data=data, command=x[:8]):
                                self.assertNotEqual(level(ext, s)[0], 'low')

    def test_nor_do_loops_of_other_kinds(self):
        for name, (ext, f) in H.items():
            for x in COMMANDS:
                with self.subTest(name, command=x[:8]):
                    self.assertNotEqual(level(ext, f(x))[0], 'low')

    def test_the_same_loops_with_harmless_texts(self):
        for ext in ('js', 'vbs', 'py'):                                  # (PowerShell that changes a text and runs it is told anyway)
            for way in WAYS:
                for data in DATA:
                    for x in FINE:
                        s = script(ext, way, data, x)
                        if s:
                            with self.subTest(ext=ext, way=way, data=data, text=x[:12]):
                                self.assertEqual(level(ext, s)[0], 'low', level(ext, s))

    def test_what_comes_out(self):
        for way in WAYS:
            with self.subTest(way):
                s = script('js', way, 'numbers', COMMANDS[0])
                self.assertIn(COMMANDS[0].lower(), [x.lower() for _, x in U.layers(s, 'js')])

    def test_a_long_script_is_read_whole(self):
        long = COMMANDS[0] + '\n' + 'echo this is only here to be long\n' * 200
        self.assertIn(long, [x for _, x in U.layers(script('js', 'place and number', 'numbers', long), 'js')])

    def test_ordinary_lists_and_texts_give_nothing(self):
        some = random.Random(3)
        for k in range(60):
            n = [some.randrange(256) for _ in range(300)]
            self.assertEqual(O.commands(script_of(n), []), [], k)
        for t in ('The shell of this program is described here: see https://www.example.com/', 'a,b;c(d)[e]{f}!?=' * 9):
            self.assertEqual(O.commands(script_of(list(range(40))), [t]), [], t[:20])

    def test_hostile_texts_take_no_time(self):
        go = ';r+=String.fromCharCode(h.charCodeAt(i)^k-1%7+3*5);'
        for text in ('1,' * 140000, '1 ' * 140000, '1-' * 140000, '"' * 280000, '"1,2,' * 60000, "'a" * 140000, 'chr(' * 70000, 'chr(1^2)' * 35000, '[1,2],' * 45000,
                     ''.join(f'"{i:x}q#;(z)!z{i * 7919:x}^^" ' for i in range(9000)), ''.join('[' + ','.join(str((i * j * 31 + j) % 256) for j in range(60)) + '],' for i in range(900)),
                     '"' + '1a' * 130000 + '"', '0x' * 140000, '1.' * 140000, '"' + 'g1' * 130000 + '"'):
            with self.subTest(text[:12]):
                a = time.perf_counter()
                O.commands(go + text + go, [s for s, _ in U.strings(text, 'js')][:20000])
                self.assertLess(time.perf_counter() - a, 6)


def script_of(n):
    return 'var h=[' + nums(n) + '],k=23,r="";for(var i=0;i<h.length;i++)r+=String.fromCharCode(h[i]^k);'


if __name__ == '__main__':
    unittest.main()

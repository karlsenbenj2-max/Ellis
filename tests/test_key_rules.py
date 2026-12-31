# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Commands hidden with a key that changes from letter to letter by a rule of the script's own (keyrule.py). The samples are put together
here from a harmless-looking list of numbers and a loop; nothing is run and nothing is written to a file."""
import time
import unittest

from tests import _env  # noqa: F401
import keyrule
import ownloop
from tests.test_disguised_commands import COMMANDS
from tests.test_disguised_scripts import level


def plain(t):
    return t.replace('~~', '')


def hidden(command, start, step, mix=lambda c, k, i: c ^ (k & 255), late=False):
    """The numbers: step(k, i, letter that stands there, letter that comes out) gives the next key."""
    out, k = [], start
    for i, p in enumerate(command.encode('latin1')):
        if late:
            k = step(k, i, 0, 0)
        x = mix(p, k, i) & 255
        out.append(x)
        if not late:
            k = step(k, i, x, p)
    return out


def js(rule, start, letter='d[i] ^ (k & 255)', before=''):
    return plain('var d = [%s];\nvar k = ' + str(start) + ', s = "";\n' + before + 'for (var i = 0; i < d.length; i++) {\n  s += String.from~~CharCode(' + letter + ');\n  '
                 + rule + ';\n}\nnew Active~~XObject("WScript.Sh~~ell").Run(s, 0);\n')


def _xorshift(k, i, c, p):
    k ^= k << 13 & 0xffffffff
    k ^= k >> 17
    return k ^ k << 5 & 0xffffffff


def _pair(a, b):
    """The rule in which each key is the sum of the two before it."""
    def step(k, i, c, p, two=[a, b]):
        if i == 0:
            two[:] = [a, b]
        two[:] = two[1], two[0] + two[1] & 255
        return two[0]
    return step


KINDS = {                                                                # name: (ending, script, numbers of a command)
    'grows with the place': ('js', js('k = (k * 5 + i) % 256', 77), lambda c: hidden(c, 77, lambda k, i, x, p: (k * 5 + i) % 256)),
    'xor and add': ('js', js('k = ((k ^ 91) + 13) & 255', 200), lambda c: hidden(c, 200, lambda k, i, x, p: ((k ^ 91) + 13) & 255)),
    'squares': ('js', js('k = (k * k + 7) % 65537', 1234), lambda c: hidden(c, 1234, lambda k, i, x, p: (k * k + 7) % 65537)),
    'turned bits': ('js', js('k = ((k << 3) | (k >> 5)) & 255 ^ i', 171), lambda c: hidden(c, 171, lambda k, i, x, p: (k << 3 | k >> 5) & 255 ^ i)),
    'xorshift': ('js', js('k ^= k << 13; k ^= k >>> 17; k ^= k << 5', 2463534242), lambda c: hidden(c, 2463534242, _xorshift)),
    'upper bits': ('js', js('k = (k * 214013 + 2531011) & 0x7fffffff', 4711, 'd[i] ^ ((k >> 16) & 255)'),
                   lambda c: hidden(c, 4711, lambda k, i, x, p: k * 214013 + 2531011 & 0x7fffffff, lambda p, k, i: p ^ k >> 16 & 255)),
    'the letter that stands there': ('js', js('k = (k + d[i] * 3) & 255', 59), lambda c: hidden(c, 59, lambda k, i, x, p: k + x * 3 & 255)),
    'vbscript': ('vbs', plain('d = Array(%s)\nk = 41\nFor i = 0 To UBound(d)\n  s = s & Ch~~r(d(i) Xor k)\n  k = (k * 3 + i + 17) Mod 251\nNext\nCreate~~Object("WScript.Sh~~ell").Run s, 0\n'),
                 lambda c: hidden(c, 41, lambda k, i, x, p: (k * 3 + i + 17) % 251)),
    'powershell': ('ps1', plain('$d = %s\n$k = 99\n$s = ""\nfor ($i = 0; $i -lt $d.Length; $i++) {\n  $s += [char]($d[$i] -bxor $k)\n  $k = (($k -bxor $i) + 29) -band 255\n}\nInvoke-Expr~~ession $s\n'),
                   lambda c: hidden(c, 99, lambda k, i, x, p: (k ^ i) + 29 & 255)),
    'python': ('py', plain('import os\nd = [%s]\nk = 66\ns = ""\nfor i, c in enumerate(d):\n    s += ch~~r((c - k) & 255)\n    k = (k * 7 ^ i) & 255\nos.sys~~tem(s)\n'),
               lambda c: hidden(c, 66, lambda k, i, x, p: (k * 7 ^ i) & 255, lambda p, k, i: p + k)),
    'python, the letter that came out': ('py', plain('import os\nd = [%s]\nk = 66\ns = ""\nfor c in d:\n    p = c ^ k\n    s += ch~~r(p)\n    k = (k + p * 5 + 1) & 255\nos.sys~~tem(s)\n'),
                                         lambda c: hidden(c, 66, lambda k, i, x, p: k + p * 5 + 1 & 255)),
    'two keys': ('py', plain('import os\nd = [%s]\na, b = 23, 91\ns = ""\nfor c in d:\n    s += ch~~r(c ^ a)\n    a, b = b, (a + b) & 255\nos.sys~~tem(s)\n'),
                 lambda c: hidden(c, 23, _pair(23, 91))),
}


class KeyRules(unittest.TestCase):
    def test_every_rule_is_read(self):
        missed = []
        for name, (ext, script, numbers) in KINDS.items():
            for i, command in enumerate(COMMANDS[:3]):
                command += ' ' * max(0, 24 - len(command))
                if level(ext, script.replace('%s', ', '.join(map(str, numbers(command)))))[0] not in ('high', 'critical'):
                    missed.append((name, i))
        self.assertEqual(missed, [])

    def test_harmless_text_stays_harmless(self):
        said = 'The quick brown fox jumps over the lazy dog, and then it goes home to sleep.'
        for name, (ext, script, numbers) in KINDS.items():
            if ext == 'py':                                              # (the loop alone, with nothing that is started)
                script = script.replace(plain('os.sys~~tem(s)'), 'print(s)')
                self.assertEqual(level(ext, script.replace('%s', ', '.join(map(str, numbers(said)))))[0], 'low', name)

    def test_only_arithmetic_is_read(self):
        for t in ('k = open(x) + 1; k = k.y(z)', 'k = __import__', 'k = k ** 9 ** 9 ** 9', 'k = 1 << 99999999', 'k = (((((', 'k = k +', 'k = -' * 500):
            found = keyrule.rules([t])
            if found:
                self.assertEqual(keyrule.text(list(range(200, 230)), found, [3, 5], ownloop._good, [500]), '')

    def test_every_try_counts(self):
        more = ''.join(f'n{i} = n{i} * 3 + 1; ' for i in range(20))
        found = keyrule.rules([more + plain('k = (k * q + w) % e; s += ch~~r(d[i] ^ k); ')])
        left = [9_000]
        self.assertEqual(keyrule.text([200] * 50, found, [3, 5], ownloop._good, left), '')
        self.assertLess(left[0], 0)
        self.assertIsNone(keyrule.rules([plain('k = (k * q + w) % e + r + t; s += ch~~r(d[i] ^ k); ')]))

    def test_made_to_be_slow(self):
        start = plain('d = [' + ', '.join(str(i * 7919 % 251) for i in range(5000)) + ']\n')
        for t in (plain('k = 7\ns += ch~~r(d[i] ^ k); ') + 'k = (k * a + b * c + e) % 65537; ' * 200,
                  plain('s += ch~~r(d[i] ^ k); ') + ''.join(f'x{i} = (x{i} * x{i + 1} + {i}) % 65537; ' for i in range(60)),
                  plain('k = 1; s += ch~~r(') + '(' * 3000 + 'k', plain('ch~~r(k ^ 3); k = ') + 'k * ' * 5000 + 'k'):
            a = time.monotonic()
            level('js', start + t)
            self.assertLess(time.monotonic() - a, 12)


if __name__ == '__main__':
    unittest.main()

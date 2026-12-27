# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The commands of test_disguised_commands.py, started by .NET programs that put them together when they run: with the text functions
of .NET, or with a decoding function of their own. The programs are put together in memory and only read (tests/_netprog.py)."""
import base64
import gzip
import struct
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import netcode as N
import nettext as X
from tests._netprog import program
from tests import test_net_code as CODE
from tests.test_disguised_commands import COMMANDS

cut = lambda x, n=4: [x[i:i + n] for i in range(0, len(x), n)]  # noqa: E731
b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
CONCAT = lambda ps: ps[0] if len(ps) == 1 else ('c', 'String.Concat', CONCAT(ps[:-1]), ps[-1])  # noqa: E731
UTF8, UNI, ASCII = (('c', 'Encoding.get_' + n) for n in ('UTF8', 'Unicode', 'ASCII'))
F64 = lambda x: ('c', 'Convert.FromBase64~~String', x)  # noqa: E731
CHARS = lambda x: ('row', *(ord(c) for c in x))  # noqa: E731
STR = {                                                                 # how a text is made
    'plain': lambda x: x,
    'cut up': lambda x: CONCAT(cut(x)),
    'an array joined': lambda x: ('c', 'String.Concat', ('row', *cut(x))),
    'base64': lambda x: ('m', 'Encoding.GetString', UTF8, F64(b64(x.encode()))),
    'base64, 16 bits': lambda x: ('m', 'Encoding.GetString', UNI, F64(b64(x.encode('utf-16-le')))),
    'base64 twice': lambda x: ('m', 'Encoding.GetString', UTF8, F64(('m', 'Encoding.GetString', UTF8, F64(b64(b64(x.encode()).encode()))))),
    'StrReverse': lambda x: ('c', 'Strings.StrReverse', x[::-1]),
    'base64 backwards': lambda x: ('m', 'Encoding.GetString', UTF8, F64(('c', 'Strings.StrReverse', b64(x.encode())[::-1]))),
    'Enumerable.Reverse': lambda x: ('n', 'String', ('c', 'Enumerable.ToArray', ('c', 'Enumerable.Reverse', x[::-1]))),
    'String.Concat of Reverse': lambda x: ('c', 'String.Concat', ('c', 'Enumerable.Reverse', x[::-1])),
    'new string, letters': lambda x: ('n', 'String', CHARS(x)),
    'numbers as bytes': lambda x: ('m', 'Encoding.GetString', ASCII, CHARS(x)),
    'Replace': lambda x: ('m', 'String.Replace', '#@'.join(cut(x)), '#@', ''),
    'Regex.Replace': lambda x: ('c', 'Regex.Replace', '#@'.join(cut(x)), '#@', ''),
    'Split and Join': lambda x: ('c', 'String.Join', '', ('m', 'String.Split', '\u00a4'.join(cut(x)), ('row', 0xA4))),
    'Split and Concat': lambda x: ('c', 'String.Concat', ('m', 'String.Split', '\u00a4'.join(cut(x)), ('row', 0xA4))),
    'Substring': lambda x: ('m', 'String.Substring', 'xyzxyz' + x, 6),
    'Substring, length': lambda x: ('m', 'String.Substring', 'xyzxyz' + x + 'xyz', 6, len(x)),
    'Remove': lambda x: ('m', 'String.Remove', x[:5] + 'xyz' + x[5:], 5, 3),
    'Insert': lambda x: ('m', 'String.Insert', x[:5] + x[9:], 5, x[5:9]),
    'Format': lambda x: ('c', 'String.Format', '{1}{0}', x[9:], x[:9]),
    'UrlDecode': lambda x: ('c', 'Uri.UnescapeDataString', ''.join(f'%{ord(c):02X}' for c in x)),
    'WebUtility': lambda x: ('c', 'WebUtility.UrlDecode', ''.join(f'%{ord(c):02X}' for c in x)),
    'Regex.Unescape': lambda x: ('c', 'Regex.Unescape', ''.join(f'\\u{ord(c):04x}' for c in x)),
    'hexadecimal': lambda x: ('m', 'Encoding.GetString', UTF8, ('c', 'Convert.FromHexString', x.encode().hex())),
    'ChrW': lambda x: CONCAT([('c', 'Strings.ChrW', ord(c)) for c in x]),
    'Convert.ToChar': lambda x: ('c', 'String.Concat', ('row', *(('c', 'Convert.ToChar', ord(c)) for c in x))),
}


def programs(x):
    """{how it is put together: the methods of the program}"""
    prog, _, args = x.partition(' ')
    out = {k: {'Main': [('c', 'Process.Start', 'cmd.exe', f('/c ' + x))]} for k, f in STR.items()}
    out |= {k + ', both': {'Main': [('c', 'Process.Start', f(prog), f(args))]} for k, f in STR.items() if len(prog) > 4 and args and k not in ('Format', 'Insert', 'Remove')}
    sb = [('let', 0, ('n', 'StringBuilder'))] + [('m', 'StringBuilder.Append', ('var', 0), p) for p in cut(x)]
    out['StringBuilder'] = {'Main': sb + [('c', 'Process.Start', 'cmd.exe', ('c', 'String.Concat', '/c ', ('m', 'Object.ToString', ('var', 0))))]}
    chain = ('n', 'StringBuilder')
    for p in cut('/c ' + x, 9):
        chain = ('m', 'StringBuilder.Append', chain, p)
    out['StringBuilder, a chain'] = {'Main': [('c', 'Process.Start', 'cmd.exe', ('m', 'Object.ToString', chain))]}
    out['Array.Reverse'] = {'Main': [('let', 0, ('m', 'String.ToCharArray', ('/c ' + x)[::-1])), ('c', 'Array.Reverse!', ('var', 0)), ('c', 'Process.Start', 'cmd.exe', ('n', 'String', ('var', 0)))]}
    out['Array.Reverse, a helper'] = {'Turn': [('let', 0, ('m', 'String.ToCharArray', ('a', 0))), ('c', 'Array.Reverse!', ('var', 0)), ('return', ('n', 'String', ('var', 0)))],
                                      'Main': [('c', 'Process.Start', 'cmd.exe', ('o', 'Turn', ('/c ' + x)[::-1]))]}
    out['Interaction.Shell'] = {'Main': [('c', 'Interaction.Shell', ('c', 'Strings.StrReverse', x[::-1]), 0, 0, -1)]}
    out['put together by dynamic'] = {'Main': [('c', 'Interaction.CreateObject', 'WSc~~ript.She~~ll', ''), ('c', 'NewLateBinding.LateCall', 0, 0, 'Run', ('row', x, 0), 0, 0, 0, 1)]}
    return out


V, A = lambda n: ('var', n), lambda n: ('a', n)  # noqa: E731
XOR, ADD, SUB, REM, MUL, DIV, CHAR, BYTE, LEN, GET, PUT, INT = b'\x61', b'\x58', b'\x59', b'\x5d', b'\x5a', b'\x5b', b'\xd1', b'\xd2', b'\x8e', b'\x91', b'\x9c', b'\x69'
RUN = lambda v: ('c', 'Process.Start', 'cmd.exe', v)  # noqa: E731
SB = lambda: ('let', 0, ('n', 'StringBuilder'))  # noqa: E731
OUT = ('return', ('m', 'StringBuilder.ToString', V(0)))
CH = lambda s, i: ('m', 'String.get_Chars', s, i)  # noqa: E731


def loop(i, end, *body, step=1, first=0):
    """for (int i = first; i < end; i += step) body"""
    return ('code', ('let', i, first), ('go', 0x38, 'test'), ('at', 'top'), *body, V(i), step, ADD, bytes([0x13, i]), ('at', 'test'), V(i), *(end if isinstance(end, list) else [end]), ('go', 0x3F, 'top'))


LENGTH = lambda s: ('m', 'String.get_Length', s)  # noqa: E731
xor = lambda x, k: ''.join(chr(ord(c) ^ k) for c in x)  # noqa: E731
KEY = b'S3cret!'
xk = lambda x: bytes(c ^ KEY[i % len(KEY)] for i, c in enumerate(x.encode()))  # noqa: E731
ABC = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 /:.\\-"_$=&!%,*|+@?();'
MIX = ABC[17:] + ABC[:17]


def appended(*what):
    """sb.Append((char)(what)); the object that it gives back is dropped."""
    return ('m', 'StringBuilder.Append#', V(0), ('code', *what, CHAR)), b'\x26'


LOOPS = {
    'xor, StringBuilder': lambda x: {'D': [SB(), loop(1, LENGTH(A(0)), *appended(CH(A(0), V(1)), A(1), XOR)), OUT], 'Main': [RUN(('o', 'D', xor(x, 23), 23))]},
    'minus 3, a += b': lambda x: {'D': [('let', 0, ''), loop(1, LENGTH(A(0)), ('let', 0, ('c', 'String.Concat', V(0), ('m', 'Char.ToString', ('code', CH(A(0), V(1)), 3, SUB, CHAR))))), ('return', V(0))],
                                  'Main': [RUN(('o', 'D', ''.join(chr(ord(c) + 3) for c in x)))]},
    'xor with a key, bytes': lambda x: {'D': [('let', 0, ('c', 'Convert.FromBase64~~String', A(0))), ('let', 2, ('m', 'Encoding.GetBytes', UTF8, A(1))),
                                              loop(1, [V(0), LEN, INT], V(0), V(1), V(0), V(1), GET, V(2), V(1), V(2), LEN, INT, REM, GET, XOR, BYTE, PUT), ('return', ('m', 'Encoding.GetString', UTF8, V(0)))],
                                        'Main': [RUN(('o', 'D', b64(xk(x)), KEY.decode()))]},
    'constants, letters moved': lambda x: {'Main': [('let', 0, ('data', 'Char', ''.join(chr(ord(c) + 1) for c in x).encode('utf-16-le'))),
                                                    loop(1, [V(0), LEN, INT], V(0), V(1), V(0), V(1), b'\x93', 1, SUB, CHAR, b'\x9d'), RUN(('n', 'String', V(0)))]},
    'constants, plain': lambda x: {'Main': [RUN(('m', 'Encoding.GetString', UTF8, ('data', 'Byte', x.encode())))]},
    'constants, 32 bits': lambda x: {'D': [SB(), loop(1, [A(0), LEN, INT], *appended(A(0), V(1), b'\x94', 1000, SUB)), OUT], 'Main': [RUN(('o', 'D', ('data', 'Int32', b''.join(struct.pack('<i', ord(c) + 1000) for c in x))))]},
    'hexadecimal': lambda x: {'D': [SB(), loop(1, LENGTH(A(0)), *appended(('c', 'Convert.ToByte', ('m', 'String.Substring', A(0), V(1), 2), 16)), step=2), OUT], 'Main': [RUN(('o', 'D', x.encode().hex()))]},
    'every second letter': lambda x: {'D': [SB(), loop(1, LENGTH(A(0)), *appended(CH(A(0), V(1))), step=2, first=1), OUT], 'Main': [RUN(('o', 'D', ''.join('q' + c for c in x)))]},
    'only some letters': lambda x: {'D': [SB(), loop(1, LENGTH(A(0)), V(1), 3, REM, ('go', 0x3A, 'no'), *appended(CH(A(0), V(1))), ('at', 'no')), OUT], 'Main': [RUN(('o', 'D', ''.join(c + 'zz' for c in x)))]},
    'another alphabet': lambda x: {'D': [SB(), loop(1, LENGTH(A(0)), *appended(CH(ABC, ('m', 'String.IndexOf#', MIX, CH(A(0), V(1)))))), OUT],
                                   'Main': [RUN(('o', 'D', ''.join(MIX[ABC.index(c)] if c in ABC else c for c in x)))]},
    'backwards': lambda x: {'D': [SB(), ('code', LENGTH(A(0)), 1, SUB, b'\x13\x01', ('go', 0x38, 'test'), ('at', 'top'), *appended(CH(A(0), V(1))), V(1), 1, SUB, b'\x13\x01', ('at', 'test'), V(1), 0, ('go', 0x3C, 'top')), OUT],
                            'Main': [RUN(('o', 'D', x[::-1]))]},
    'Select': lambda x: {'L': [('return', ('code', A(0), 9, XOR, CHAR))], 'Main': [RUN(('n', 'String', ('c', 'Enumerable.ToArray', ('c', 'Enumerable.Select', xor(x, 9), ('delegate', 'Func`2', 'L')))))]},
    'gzip': lambda x: {'D': [('let', 0, ('n', 'MemoryStream', ('c', 'Convert.FromBase64~~String', A(0)))), ('let', 1, ('n', 'GZipStream', V(0), 0)), ('let', 2, ('n', 'MemoryStream')), ('m', 'Stream.CopyTo!', V(1), V(2)),
                             ('return', ('m', 'Encoding.GetString', UTF8, ('m', 'MemoryStream.ToArray', V(2))))], 'Main': [RUN(('o', 'D', b64(gzip.compress(x.encode()))))]},
    'gzip, a reader': lambda x: {'Main': [RUN(('m', 'TextReader.ReadToEnd', ('n', 'StreamReader', ('n', 'GZipStream', ('n', 'MemoryStream', ('c', 'Convert.FromBase64~~String', b64(gzip.compress(x.encode())))), 0))))]},
    'in the middle of Main': lambda x: {'Main': [SB(), ('let', 2, xor(x, 7)), loop(1, LENGTH(V(2)), *appended(CH(V(2), V(1)), 7, XOR)), RUN(('m', 'StringBuilder.ToString', V(0)))]},
    'key in a field': lambda x: {'.cctor': [('set', 'Key', 77)], 'D': [SB(), loop(1, LENGTH(A(0)), *appended(CH(A(0), V(1)), ('get', 'Key'), XOR)), OUT], 'Main': [RUN(('o', 'D', xor(x, 77)))]},
    'two helpers': lambda x: {'E': [SB(), loop(1, LENGTH(A(0)), *appended(CH(A(0), V(1)), 5, XOR)), OUT], 'D': [('return', ('o', 'E', ('c', 'Strings.StrReverse', A(0))))], 'Main': [RUN(('o', 'D', xor(x, 5)[::-1]))]},
}


def hide(v, f):
    """The same statement with its texts disguised by f. Names of functions, fields and methods stay as they are."""
    if isinstance(v, str):
        x = v.replace('~~', '')
        return f(x) if len(x) > 3 else v
    if not isinstance(v, tuple) or v[0] in ('get', 'f', 'a', 'var', 'data'):
        return v
    n = 1 if v[0] in ('row', 'return', 'if', 'code') else 2
    return (*v[:n], *(hide(x, f) for x in v[n:]))


def in_pieces(x):
    """The text in pieces of four letters, joined one after the other when the program runs."""
    out, *rest = [x[i:i + 4] for i in range(0, len(x), 4)]
    for p in rest:
        out = ('c', 'String.Concat', out, p)
    return out


def level(methods):
    r = E.new_result('sample.exe')
    r['name'] = 'sample.exe'
    with mock.patch.object(E, 'aegis_check'):                           # (so small a program tells the learned model nothing)
        E.analyze_blob(r, r['name'], program(methods), E.new_ctx(), 0)
        E.finalize(r)
    return r['level'], [x[1] for x in r['reasons'] if x[0]]


class DisguisedInNet(unittest.TestCase):
    def test_functions_of_net(self):
        for x in COMMANDS:
            for k, p in programs(x).items():
                if k != 'plain, both' and not k.startswith(('Format', 'Insert', 'Remove')) or len(x) > 20:
                    with self.subTest(disguise=k, command=x[:12]):
                        self.assertNotEqual(level(p)[0], 'low')

    def test_a_function_of_its_own(self):
        for x in COMMANDS:
            for k, f in LOOPS.items():
                with self.subTest(disguise=k, command=x[:12]):
                    self.assertNotEqual(level(f('/c ' + x))[0], 'low')

    def test_every_text_disguised(self):
        """The programs of test_net_code.py with all their texts disguised: the harmful ones are still found, the honest ones still quiet."""
        dec = LOOPS['xor, StringBuilder']('x')['D']
        for how, f, more in (('backwards', lambda x: ('c', 'Strings.StrReverse', x[::-1]), {}), ('xor', lambda x: ('o', 'Dec', xor(x, 23), 23), {'Dec': dec}),
                             ('pieces', in_pieces, {})):
            for name, p in CODE.BAD.items():
                with self.subTest(how=how, harmful=name):
                    self.assertNotEqual(CODE.rate({**more, **{m: [hide(s, f) for s in body] for m, body in p.items()}})['level'], 'low')
            for name, p in CODE.OK.items():
                with self.subTest(how=how, honest=name):
                    self.assertEqual(CODE.rate({**more, **{m: [hide(s, f) for s in body] for m, body in p.items()}})['level'], 'low')

    def test_honest_programs_decode_too(self):
        for x in ('echo hello', 'dir /b "C:\\Program Files\\App"', 'git status --short', 'start "" https://example.org/help', 'ping -n 2 localhost > nul & del "%temp%\\app.log"'):
            for k, p in [*programs(x).items(), *((k, f('/c ' + x)) for k, f in LOOPS.items())]:
                with self.subTest(way=k, command=x[:12]):
                    self.assertEqual(level(p)[0], 'low')

    def test_the_calculator(self):
        """It works like the instructions of .NET, also where numbers do not fit."""
        for c, a, b, want in ((0x58, 2147483647, 1, -2147483648), (0x59, 5, 7, -2), (0x5A, 65536, 65536, 0), (0x5B, -7, 2, -3), (0x5D, -7, 2, -1), (0x5C, -2, 2, 2147483647), (0x61, 23, 65, 86),
                              (0x62, 1, 33, 2), (0x63, -8, 1, -4), (0x64, -8, 1, 2147483644), (0x5B, 1, 0, X.UNKNOWN), (0x58, X.UNKNOWN, 1, X.UNKNOWN)):
            with self.subTest(code=c, a=a, b=b):
                self.assertEqual(N._sum(c, a, b), want)
        self.assertEqual([N._CONV[c](300) for c in (0x67, 0xD2, 0x68, 0xD1)], [44, 44, 300, 300])

    def test_text_functions(self):
        for name, args, want in (('string.substring', ['abcdef', 2, 3], 'cde'), ('string.substring', [X.UNKNOWN, 2], X.UNKNOWN), ('string.remove', ['abcdef', 1, 2], 'adef'), ('string.insert', ['ad', 1, 'bc'], 'abcd'),
                                 ('strings.mid', ['abcdef', 2, 2], 'bc'), ('strings.right', ['abcdef', 2], 'ef'), ('strings.strreverse', ['abc'], 'cba'), ('string..ctor', [120, 3], 'xxx'),
                                 ('regex.replace', ['a.b.c', r'\.', ''], 'abc'), ('regex.replace', ['aaaa', '(a+)+$', ''], X.UNKNOWN), ('string.format', ['{1}{0}{7}', 'a', 'b'], 'ba' + X.UNKNOWN),
                                 ('uri.unescapedatastring', ['%41%62'], 'Ab'), ('regex.unescape', [r'\x41\u0062'], 'Ab'), ('convert.toint32', ['ff', 16], 255), ('string.substring', ['a'], X.UNKNOWN)):
            with self.subTest(name=name, args=args):
                self.assertEqual(X.answer(name, args), want)
        self.assertIs(X.answer('file.delete', ['a']), X.NOT_HERE)

    def test_it_never_takes_long(self):
        big, for_ever = 'ab' * 1990, lambda *body: loop(1, 1 << 30, *body)
        array = ('let', 0, ('new', 'Byte', 16000))
        for name, p in {'nothing': {'Main': [for_ever(), RUN('x')]}, 'arrays': {'Main': [array, for_ever(('let', 2, ('c', 'String.Concat', V(0)))), RUN('x')]},
                        'new arrays': {'Main': [for_ever(array), RUN('x')]}, 'formats': {'Main': [for_ever(('let', 0, ('c', 'String.Format', '{0}' * 1300, big))), RUN('x')]},
                        'a growing text': {'Main': [('let', 0, big), for_ever(('let', 0, ('c', 'String.Concat', V(0), V(0)))), RUN('x')]},
                        'packed': {'Main': [for_ever(('let', 0, ('n', 'GZipStream', ('n', 'MemoryStream', ('c', 'Convert.FromBase64String', b64(gzip.compress(b'a' * 9_000_000))[:3900])), 0))), RUN('x')]},
                        'calls itself': {'D': [('return', ('c', 'String.Concat', *(('o', 'D', ('c', 'String.Concat', A(0), y)) for y in 'xy')))], 'Main': [RUN(('o', 'D', 'a'))]},
                        'many helpers': {**{f'D{i}': [array, for_ever(('c', 'Array.Reverse!', V(0))), ('return', A(0))] for i in range(100)}, 'Main': [RUN(('o', f'D{i}', 'a')) for i in range(100)]},
                        'arrays in arrays': {'Main': [('let', 0, 'x')] + [('let', 0, ('row', *[V(0)] * 40)) for _ in range(9)] + [RUN(V(0))]},
                        'functions in functions': {'L': [('return', ('n', 'String', ('c', 'Enumerable.Select', big, ('delegate', 'Func`2', 'L'))))],
                                                   'Main': [RUN(('n', 'String', ('c', 'Enumerable.Select', big, ('delegate', 'Func`2', 'L'))))]}}.items():
            with self.subTest(name):
                data = program(p)
                start = time.process_time()
                self.assertIsNotNone(N.read(data))
                self.assertLess(time.process_time() - start, 5)

    def test_broken_programs(self):
        """Every byte of a program changed once: nothing but a result comes out."""
        data = program(LOOPS['xor with a key, bytes']('/c echo hello'))
        for i in range(512, len(data), 3):
            for x in (0, 255, data[i] ^ 1):
                N.read(data[:i] + bytes([x]) + data[i + 1:])


if __name__ == '__main__':
    unittest.main()

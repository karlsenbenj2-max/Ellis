# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The script in programs made with AutoIt and in .a3x files (autoitfile.py). The containers are made here in memory, by a writer that shares no code
with the reader; what both could have misunderstood alike is held against values published by others (test_published_values)."""
import random
import re
import struct
import time
import unittest
import zlib

from tests import _env  # noqa: F401
import autoitfile as A
import engine as E
from tests.test_addins import program
from tests.test_disguised_commands import COMMANDS
from tests.test_disguised_scripts import AU3

FAR = 1e12
MARK = bytes.fromhex('A3484BBE986C4AA9994C530A86D6487D')
SIGNS = {x: 0x40 + k for k, x in enumerate(', = > < <> >= <= ( ) + - / * & [ ] == ^ += -= /= *= &= ? :'.split())}
WORDS = re.compile(r'"(?:[^"]|"")*"|\'(?:[^\']|\'\')*\'|[$@.]?[A-Za-z_]\w*|\$\w+|0x[0-9A-Fa-f]+|\d+\.\d+|\d+|#\w.*|<>|[<>=+\-/*&]=|[-,=><()+/*&\[\]^?:]')
HARMLESS = ('#NoTrayIcon\nGlobal $n = 3, $title = "My ""small"" tool"\nFunc Show($text)\nIf $n > 2 And Not @error Then\nMsgBox(0, $title, $text & " " & $n * 1.5)\n'
            'Return -1\nEndIf\nEndFunc\nShow("hello")\n$a[1] = StringLen(@ScriptName)\n')


def twister(seed, n):
    """The generator as its authors describe it, one number at a time."""
    mt = [seed]
    for i in range(1, 624):
        mt.append((1812433253 * (mt[i - 1] ^ (mt[i - 1] >> 30)) + i) & 0xFFFFFFFF)
    out, i = bytearray(), 624
    for _ in range(n):
        if i == 624:
            for k in range(624):
                y = (mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7FFFFFFF)
                mt[k] = mt[(k + 397) % 624] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
            i = 0
        y = mt[i]
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        out.append((y >> 1) & 0xFF)
        i += 1
    return bytes(out)


def rotator(seed, n):
    """Seventeen numbers in a ring with two hands that go backwards; the result as a fraction between 0 and 1."""
    ring = []
    for _ in range(17):
        seed = (1 - seed * 0x53A9B4FB) % 2 ** 32
        ring.append(seed)
    turn = lambda x, k: (x << k | x >> 32 - k) % 2 ** 32
    a, b, out = 0, 10, bytearray()
    for k in range(9 + 2 * n):
        ring[a] = x = (turn(ring[a], 9) + turn(ring[b], 13)) % 2 ** 32
        a, b = (a - 1) % 17, (b - 1) % 17
        if k >= 9 and k % 2 == 0:
            out.append(int((struct.unpack('<d', struct.pack('<II', x << 20 & 0xFFFFFFFF, x >> 12 | 0x3FF00000))[0] - 1.0) * 256.0))
    return bytes(out)


def scrambled(new, seed, raw):
    return bytes(x ^ y for x, y in zip(raw, (rotator if new else twister)(seed, len(raw))))


def packed(raw, new=True):
    """Packed with repeats where the last 3 characters stood before."""
    bits, at, seen = [], 0, {}
    put = lambda value, width: bits.append(format(value, f'0{width}b'))
    while at < len(raw):
        was, n = seen.get(raw[at:at + 3], -1), 0
        if was >= 0 and at - was < 0x8000:
            while at + n < len(raw) and raw[was + n] == raw[at + n]:
                n += 1
        if n >= 3:
            put(not new, 1)
            put(at - was, 15)
            left = n
            for width, base, last in ((2, 3, 5), (3, 6, 12), (5, 13, 43), (8, 44, 298)):
                if left <= last:
                    put(left - base, width)
                    break
                put((1 << width) - 1, width)
            else:
                left -= 299
                while left >= 255:
                    put(255, 8)
                    left -= 255
                put(left, 8)
        else:
            n = 1
            put(new, 1)
            put(raw[at], 8)
        for k in range(at, at + n):
            seen[raw[k:k + 3]] = k
        at += n
    line = ''.join(bits)
    line += '0' * (-len(line) % 16)
    return (b'EA06' if new else b'EA05') + struct.pack('>I', len(raw)) + int(line or '0', 2).to_bytes(len(line) // 8, 'big')


def tokens(text, numbers=False):
    """An AutoIt script as tokens. numbers: keywords and AutoIt's own functions by their number, as new versions store them."""
    def said(kind, x):
        u = x.encode('utf-16-le')
        n = len(u) // 2
        return bytes([kind]) + struct.pack('<I', n) + b''.join(struct.pack('<H', c ^ n & 0xFFFF) for c in struct.unpack(f'<{n}H', u))
    keys, own = ({x.lower(): k for k, x in enumerate(names)} for names in (A._KEYWORDS, A._FUNCTIONS))
    lines, out = text.strip('\n').split('\n'), []
    for line in lines:
        for w in WORDS.findall(line):
            low = w.lower()
            if w[0] in '"\'':
                out.append(said(0x36, w[1:-1].replace(w[0] * 2, w[0])))
            elif w in SIGNS:
                out.append(bytes([SIGNS[w]]))
            elif w[0] in '$@':
                out.append(said(0x33 if w[0] == '$' else 0x32, w[1:]))
            elif w[0] == '.':
                out.append(said(0x35, w[1:]))
            elif w[0] == '#':
                out.append(said(0x37, w))
            elif w[0].isdigit():
                out.append(b'\x20' + struct.pack('<d', float(w)) if '.' in w else b'\5' + struct.pack('<I', int(w, 0)))
            elif low in keys:
                out.append(b'\0' + struct.pack('<I', keys[low]) if numbers else said(0x30, w))
            elif low in own:
                out.append(b'\1' + struct.pack('<I', own[low]) if numbers else said(0x31, w))
            else:
                out.append(said(0x34, w))
        out.append(b'\x7f')
    return struct.pack('<I', len(lines)) + b''.join(out)


def container(records, new=True, key=None, check=0):
    """The mark, the version, 16 bytes and then the records: [(kind, contents, packed?)]."""
    salt = bytes(range(100, 116))
    mark, kind_n, kind_s, name_n, name_s, size_x, sum_x, body = (
        (0x18EE, 0xADBC, 0xB33F, 0xF820, 0xF479, 0x87BC, 0xA685, 0x2477) if new
        else (0x16FA, 0x29BC, 0xA25E, 0x29AC, 0xF25E, 0x45AA, 0xC3D2, 0x22AF + sum(salt)))
    out = MARK + b'AU3!' + (b'EA06' if new else b'EA05') + salt
    for kind, raw, pack in records:
        whole = len(raw)
        raw = packed(raw, new) if pack else raw
        kind, name = (x.encode('utf-16-le' if new else 'ascii') for x in (kind, 'C:\\a\\b.tmp'))
        n, m = (len(x) // (2 if new else 1) for x in (kind, name))
        out += scrambled(new, key or mark, b'FILE') + struct.pack('<I', n ^ kind_n) + scrambled(new, kind_s + n, kind)
        out += struct.pack('<I', m ^ name_n) + scrambled(new, name_s + m, name)
        out += struct.pack('<BIII', pack, len(raw) ^ size_x, whole ^ size_x, (zlib.adler32(raw) + check) % 2 ** 32 ^ sum_x) + bytes(16)
        out += scrambled(new, body, raw)
    return out + b'AU3!' + (b'EA06' if new else b'EA05')


def made(text, numbers=False, **kw):
    return container([('>>>AUTOIT NO CMDEXECUTE<<<', b'', False), ('>>>AUTOIT SCRIPT<<<', tokens(text, numbers), True)], **kw)


def old(text, **kw):
    return container([('>AUTOIT SCRIPT<', text.encode(), True)], new=False, **kw)


def rate(name, data):
    r = E.new_result('C:\\x\\' + name)
    r['name'] = name
    E.analyze_blob(r, name, data, E.new_ctx(), 0, path=None)
    E.finalize(r)
    return r


def read(data, **kw):
    return A.read(data, [(0, len(data))], **kw)


class AutoIt(unittest.TestCase):
    def test_published_values(self):
        # the scrambled word FILE as ClamAV looks for it; the numbers it is scrambled with, as AutoIt-Ripper and myAut2Exe name them
        self.assertEqual(A._rotator(0x18EE, bytes.fromhex('6B43CA52'), FAR), b'FILE')
        self.assertEqual(A._twister(0x16FA, struct.pack('<I', 0xCEB06DFF), FAR), b'FILE')
        # the examples in the documentation of the Rust library autoit-rs
        for raw, out in (('4541303600000003A0D0A860', (b'ABC', True)), ('4541303500000002241240', (b'HI', True)),
                         ('4541303600000005A0D0800080', (b'ABABA', True)), ('4541303600000003000000', (b'', False)), ('454130360000000180', (b'', False))):
            self.assertEqual(A.unpack(bytes.fromhex(raw), FAR), out)
        self.assertEqual(A.source(bytes.fromhex('0100000033010000007900' '4105010000007F'), FAR), ('$x = 1\n', True))
        self.assertEqual([A._KEYWORDS[k] for k in (4, 5, 8, 37, 38)], ['If', 'Then', 'EndIf', 'With', 'EndWith'])

    def test_the_list_of_functions(self):
        self.assertEqual(len(A._FUNCTIONS), 406)
        self.assertEqual(A._FUNCTIONS, sorted(set(A._FUNCTIONS), key=str.lower))
        self.assertEqual([A._FUNCTIONS[k] for k in (0, 12, 17, 27, 57, 405)], ['Abs', 'Beep', 'BitAND', 'Ceiling', 'DirRemove', 'WinWaitNotActive'])

    def test_reader_and_writer_agree_on_the_generators(self):
        for n in (0, 1, 5, 1300, 66000):
            self.assertEqual(A._rotator(77, bytes(n), FAR), rotator(77, n))
            self.assertEqual(A._twister(77, bytes(n), FAR), twister(77, n))

    def test_all_lengths_of_repeats(self):
        for n in (3, 5, 6, 12, 13, 43, 44, 298, 299, 553, 554, 555, 809, 5000):
            raw = b'abc' + b'x' * (n + 1) + bytes(range(200)) * 3
            for new in (True, False):
                self.assertEqual(A.unpack(packed(raw, new), FAR), (raw, True), n)

    def test_the_text_comes_back(self):
        self.assertEqual(read(made(HARMLESS, True)), ([HARMLESS.encode()], True, 0))
        self.assertEqual(read(made(HARMLESS)), ([HARMLESS.encode()], True, 0))
        self.assertEqual(read(old(HARMLESS)), ([HARMLESS.encode()], True, 0))
        self.assertEqual(read(container([('>AUTOIT SCRIPT<', b'x = 1', False)]))[0], [b'x = 1'])
        self.assertEqual(read(container([('a.dat', b'1234', False), ('>>>AUTOIT SCRIPT<<<', tokens('$a = 1'), False)])), ([b'$a = 1\n'], True, 1))
        text = 'If Not ($a = -1) Then $o.Name($b[2 - 1], -2) = "x"'
        self.assertEqual(read(made(text))[0], [text.encode() + b'\n'])

    def test_rated_like_the_script_itself(self):
        for command in COMMANDS[2:3]:
            for how, write in AU3.items():
                text = write(command)
                plain = rate('a.au3', text.encode())
                self.assertGreaterEqual(plain['score'], 45, how)
                for data in (made(text), made(text, True), old(text)):
                    self.assertEqual(rate('a.a3x', data)['score'], plain['score'], how)
                    self.assertGreaterEqual(rate('a.dat', b'junk' * 500 + data)['score'], 45, how)
                for data in (program([(10, 'SCRIPT', made(text))]), program([(10, 'SCR1PT', made(text))]), program([(10, 'A', b'1')]) + old(text)):
                    self.assertGreaterEqual(rate('a.exe', data)['score'], 45, how)

    def test_harmless_ones_stay_quiet(self):
        r = rate('a.a3x', made(HARMLESS, True))
        self.assertEqual((r['score'], r['incomplete'], r.get('unread_code')), (0, False, None))
        bare = rate('a.exe', program([(10, 'SCRIPT', b'1' * 60)]))
        for data in (made(HARMLESS), old(HARMLESS)):
            self.assertEqual(rate('a.exe', program([(10, 'SCRIPT', data)]))['score'], bare['score'])

    def test_what_is_not_all_read_is_not_called_clean(self):
        text, good = HARMLESS, made(HARMLESS)
        for data in (made(text, key=0x1234), made(text, check=1), good[:-60], good + made(text, key=0x1234),
                     container([('a.exe', b'12', False), ('>>>AUTOIT SCRIPT<<<', tokens(text), True)]),
                     container([('>>>AUTOIT SCRIPT<<<', tokens(text)[:-1] + b'\x66', True)]),
                     container([('>>>AUTOIT SCRIPT<<<', struct.pack('<I', 1) + b'\1' + struct.pack('<I', 5000) + b'\x7f', True)]),
                     bytes(500)):
            self.assertEqual(rate('a.a3x', data).get('unread_code'), 'a.a3x')

    def test_damage_hides_nothing_that_was_read(self):
        text = AU3['as it is'](COMMANDS[2]) + '\n' + HARMLESS * 20
        whole = rate('a.a3x', made(text))['score']
        for data in (made(text, check=1), made(text)[:-60]):
            self.assertGreaterEqual(rate('a.a3x', data)['score'], whole)

    def test_hostile_ones(self):
        rnd, good, start = random.Random(3), made(HARMLESS, True), time.time()
        for _ in range(400):
            b = bytearray(good)
            for _ in range(rnd.randrange(1, 9)):
                b[rnd.randrange(24, len(b))] = rnd.randrange(256)
            read(bytes(b[:rnd.randrange(20, len(b) + 1)]), seconds=1)
            raw = bytearray(tokens(HARMLESS, True))
            raw[rnd.randrange(4, len(raw))] = rnd.randrange(256)
            A.source(bytes(raw), FAR)
            A.unpack(b'EA06\0\1\0\0' + rnd.randbytes(50), FAR)
        self.assertEqual(A.source(b'\xff\xff\xff\xff\x33\xff\xff\xff\xff', FAR)[1], False)
        self.assertEqual(A.source(b'', FAR), ('', False))
        self.assertLess(time.time() - start, 30)
        # one short text that asks to be repeated for ever, and very many marks with nothing behind them
        start = time.time()
        out, whole = A.unpack(b'EA06\xff\xff\xff\xff' + bytes.fromhex('A0') + b'\x80\0' + b'\xff' * 200000, time.time() + 2)
        self.assertFalse(whole)
        self.assertLessEqual(len(out), A.MOST_OUT)
        self.assertEqual(read((MARK + b'AU3!EA06') * 100000, seconds=2)[0], [])
        self.assertEqual(read(container([('x', b'', False)] * 3000)[:3000 * 49], seconds=2)[0], [])
        self.assertLess(time.time() - start, 9)


if __name__ == '__main__':
    unittest.main()

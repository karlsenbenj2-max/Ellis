# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Windows images packed with LZX (lzx.py). All samples are made here and only read: with a small packer of our own, and with
Windows' makecab, which writes the same codes with other block headers."""
import os
import random
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import lzx as L
import wimfile as W
from tests import test_rarer_kinds as R
from tests.test_attached_files import CLEAN, SCRIPT, rate

MAKECAB = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'makecab.exe')
_rnd = random.Random(7)
_words = [bytes(_rnd.choices(b'abcdefghijklmnopqrstuvwxyz', k=_rnd.randrange(2, 9))) for _ in range(300)]
TEXT = b' '.join(_rnd.choice(_words) for _ in range(30000))


class _Out:
    def __init__(self):
        self.bits = []

    def put(self, x, n):
        self.bits += [x >> k & 1 for k in range(n - 1, -1, -1)]

    def done(self):
        self.bits += [0] * (-len(self.bits) % 16)
        return b''.join(struct.pack('<H', int(''.join(map(str, self.bits[i:i + 16])), 2)) for i in range(0, len(self.bits), 16))


def _codes(lengths):
    code, out = 0, {}
    for n in range(1, 17):
        for s, m in enumerate(lengths):
            if m == n:
                out[s] = code, n
                code += 1
        code <<= 1
    return out


def _even(n):
    """Lengths of n codes that fill the room and differ by one at most."""
    k = n.bit_length()
    return [k - 1] * (2 ** k - n) + [k] * (2 * n - 2 ** k)


def _calls(d):
    d, i = bytearray(d), 0
    while (i := d.find(0xE8, i, max(len(d) - 10, 0))) >= 0:
        x = struct.unpack_from('<i', d, i + 1)[0]
        if -i <= x < 12_000_000 - i:
            struct.pack_into('<i', d, i + 1, x + i)
        elif 12_000_000 - i <= x < 12_000_000:
            struct.pack_into('<i', d, i + 1, x - 12_000_000)
        i += 5
    return bytes(d)


def pack(d, window=15, kinds=(1, 2, 3), block=9000):
    """Packs one piece as Windows images hold it: blocks of the kinds in turn."""
    d, out, slots = _calls(d), _Out(), L._SLOTS[window]
    main, longer, recent = [0] * (256 + 8 * slots), [0] * 249, [1, 1, 1]
    seen, i, turn = {}, 0, 0

    def lengths(old, new):
        diff = [(a - b) % 17 for a, b in zip(old, new)]
        used = sorted(set(diff)) + [x for x in range(20) if x not in diff][:2 - min(2, len(set(diff)))]
        used = {s: n for s, n in zip(used, _even(len(used)))}
        for s in range(20):
            out.put(used.get(s, 0), 4)
        codes = _codes([used.get(s, 0) for s in range(20)])
        for x in diff:
            out.put(*codes[x])
        old[:] = new
    while i < len(d):
        kind, n = kinds[turn % len(kinds)], min(block, len(d) - i)
        turn += 1
        out.put(kind, 3)
        if n == 32768:
            out.put(1, 1)
        else:
            out.put(0, 1)
            out.put(n, 24 if window >= 16 else 16)
        if kind == 3:
            out.put(0, 16 - len(out.bits) % 16)
            raw = struct.pack('<3I', *recent) + d[i:i + n] + b'\0' * (n & 1)
            for k in range(0, len(raw), 2):
                out.put(raw[k] | raw[k + 1] << 8, 16)
            i += n
            continue
        if kind == 2:
            for _ in range(8):
                out.put(3, 3)
        new = _even(len(main))
        both, old = [0] * len(main), main[:]
        both[:] = new
        first, second = old[:256], old[256:]
        lengths(first, both[:256])
        lengths(second, both[256:])
        main[:] = both
        lengths(longer, _even(249))
        a, b, end = _codes(main), _codes(longer), i + n
        while i < end:
            key = d[i:i + 3]
            at = seen.get(key, -1) if len(key) == 3 else -1
            seen[key] = i
            m = 0
            while 0 <= at and i + m < end and m < 257 and d[at + m] == d[i + m]:
                m += 1
            if m < 3:
                out.put(*a[d[i]])
                i += 1
                continue
            back = i - at
            if back in recent:
                slot, extra, x = recent.index(back), 0, 0
                recent[0], recent[slot] = recent[slot], recent[0]
            else:
                slot = max(k for k in range(slots) if L._BASE[k] <= back + 2)
                extra, x = L._EXTRA[slot], back + 2 - L._BASE[slot]
                recent[:] = back, recent[0], recent[1]
            out.put(*a[256 + slot * 8 + min(m - 2, 7)])
            if m >= 9:
                out.put(*b[m - 9])
            if extra and kind == 2 and extra >= 3:
                out.put(x >> 3, extra - 3)
                out.put(x & 7, 3)
            elif extra:
                out.put(x, extra)
            i += m
    return out.done()


def cabinet(b):
    """What a cabinet with one file holds, by the functions of lzx.py. (Its pieces share one window and the codes.)"""
    at, (start, blocks, how) = 0, struct.unpack_from('<IHH', b, 36)
    out, whole, recent, left, calls = bytearray(), bytearray(), [1, 1, 1], 0, 0
    main, longer, kinds, i = [0] * (256 + L._SLOTS[how >> 8 & 31] * 8), [0] * 249, set(), start
    for k in range(blocks):
        size, full = struct.unpack_from('<HH', b, i + 4)
        bits, end = L._Bits(b[i + 8:i + 8 + size]), len(out) + full
        i += 8 + size
        if not k and bits.take(1):
            calls = bits.take(16) << 16 | bits.take(16)
        while len(out) < end:
            if not left:
                kind, left = bits.take(3), bits.take(24)
                kinds.add(kind)
                trees = None if kind == 3 else L._trees(bits, kind, main, longer)
            n = min(left, end - len(out))
            left -= n
            if kind == 3:
                L._stored(bits, out, n, recent)
            else:
                L._copies(bits, out, n, trees, recent)
        piece = out[end - full:end]
        if calls:
            L._undo_calls(piece, end - full, calls)
        whole += piece
    return bytes(whole), kinds, calls


class Unpacked(unittest.TestCase):
    def test_our_own_packer(self):
        calls = b''.join(b'\xe8' + struct.pack('<i', x) + b'abcdefg' for x in (5, -3, -100, 11_999_990, 12_000_000, -2_000_000_000, 70000)) * 40
        for what, d in {'text': TEXT[:32768], 'one byte': b'x', 'two': b'ab', 'noise': _rnd.randbytes(5001), 'zeros': bytes(32768), 'calls': calls, 'only calls': b'\xe8' * 500}.items():
            for kinds in ((1,), (2,), (3,), (1, 2, 3), (3, 1), (2, 3)):
                with self.subTest(what, kinds=kinds):
                    self.assertEqual(L.unpack(pack(d, kinds=kinds, block=1999), len(d)), d)

    def test_larger_pieces(self):
        for window in (16, 17, 18, 21):
            with self.subTest(window):
                d = TEXT[:min(1 << window, 150000)]
                self.assertEqual(L.unpack(pack(d, window, (1, 2), 50000), len(d), window), d)

    def test_a_block_of_the_usual_size(self):
        self.assertEqual(L.unpack(pack(TEXT[:32768], block=32768, kinds=(1,)), 32768), TEXT[:32768])

    @unittest.skipUnless(os.path.isfile(MAKECAB), 'needs makecab')
    def test_what_microsofts_packer_writes(self):
        with tempfile.TemporaryDirectory() as d:
            for name, b in {'text': TEXT, 'noise': _rnd.randbytes(70000), 'mixed': TEXT[:40000] + bytes(50000) + _rnd.randbytes(9000) + TEXT[:30000],
                            'calls': b''.join(b'\x8b\xe8\xe8' + struct.pack('<i', x) + b'\x90' * (x % 5) for x in (_rnd.randrange(-90000, 90000) for _ in range(9000))),
                            'numbers': b''.join(struct.pack('<IHBB', k * 40, k & 0xFFF0, 7, k & 15) for k in range(20000))}.items():
                with self.subTest(name):
                    a, z = os.path.join(d, name), os.path.join(d, name + '.cab')
                    with open(a, 'wb') as f:
                        f.write(b)
                    subprocess.run([MAKECAB, '/D', 'CompressionType=LZX', '/D', 'CompressionMemory=15', a, z], check=True, stdout=subprocess.DEVNULL, cwd=d)
                    with open(z, 'rb') as f:
                        got, kinds, calls = cabinet(f.read())
                    self.assertTrue(kinds)
                    self.assertEqual(calls, 12_000_000)
                    self.assertEqual(got, b)

    def test_damaged(self):
        """Whatever the bytes are: ValueError or as many bytes as asked for, soon."""
        good, t = pack(TEXT[:12000], block=4000), time.process_time()
        for k in range(1500):
            b = bytearray(good)
            for _ in range(_rnd.randrange(1, 6)):
                b[_rnd.randrange(len(b) if k % 2 else 300)] = _rnd.randrange(256)
            if k % 5 == 0:
                b = b[:_rnd.randrange(len(b))]
            if k % 7 == 0:
                b = _rnd.randbytes(3000)
            try:
                self.assertEqual(len(L.unpack(bytes(b), 12000)), 12000)
            except ValueError:
                pass
        self.assertLess(time.process_time() - t, 60)

    def test_what_cannot_be(self):
        for size, window in ((0, 15), (32769, 15), (5, 14), (5, 22)):
            self.assertRaises(ValueError, L.unpack, b'\0' * 100, size, window)
        self.assertRaises(ValueError, L.unpack, b'', 10)


class Images(unittest.TestCase):
    def image(self, tree, **k):
        with mock.patch.object(R, 'pack_xpress', pack):
            return R.wim(tree, True, flags=0x40002, **k)

    def test_everything_is_listed_and_read(self):
        tree = {'readme.txt': TEXT[:90000], 'a': {'b': {'run.ps1': CLEAN}}, 'noise.bin': _rnd.randbytes(40000)}
        files, notes = W.files_in(self.image(tree))
        self.assertEqual(notes, [])
        self.assertEqual({n: rd(None) for n, _, _, rd in files}, {'readme.txt': tree['readme.txt'], 'a/b/run.ps1': CLEAN, 'noise.bin': tree['noise.bin']})
        self.assertEqual([rd(20) for n, _, _, rd in files if n == 'readme.txt'], [TEXT[:20]])

    def test_rated(self):
        bad, ok = (rate('a.wim', self.image({'a': {'run.ps1': t}, 'n.txt': TEXT[:50000]})) for t in (SCRIPT, CLEAN))
        self.assertIn(bad['level'], ('high', 'critical'))
        self.assertEqual((ok['score'], ok['incomplete']), (0, False))

    def test_damaged_is_never_taken_for_read(self):
        good = self.image({'run.ps1': SCRIPT, 'n.txt': TEXT[:9000]})
        for n in range(210, len(good), 211):
            b = bytearray(good)
            b[n] ^= 0x55
            for name, _, _, rd in W.files_in(bytes(b))[0]:
                try:
                    got = rd(None)
                except (W.Unread, struct.error):
                    continue
                self.assertIn(got, (SCRIPT, TEXT[:9000]), name)


if __name__ == '__main__':
    unittest.main()

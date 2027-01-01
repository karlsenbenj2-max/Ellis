# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Shortcuts for speed in aegis.py, locked.py, fetchrun.py and undisguise.py: each gives the same answer as the long way."""
import collections
import hashlib
import os
import random
import re
import struct
import sys
import time
import unittest
import zlib
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import _env  # noqa: E402,F401
import aegis as A  # noqa: E402
import carried  # noqa: E402
import fetchrun as F  # noqa: E402
import locked as L  # noqa: E402
import undisguise as U  # noqa: E402


class Counting(unittest.TestCase):
    def test_the_same_with_and_without_pillow(self):
        rng = random.Random(1)
        for n in (0, 1, 1023, 1024, 5000, 300_001):
            for b in (rng.randbytes(n), bytes(n), b'a' * n):
                want = [collections.Counter(b).get(i, 0) for i in range(256)]
                for image in (None, False):
                    with mock.patch.object(A, '_image', image):
                        self.assertEqual(A._histogram(b), want)

    def test_an_error_in_pillow_changes_nothing(self):
        class Broken:
            def frombuffer(self, *a):
                raise OSError('no')
        b = random.Random(2).randbytes(5000)
        with mock.patch.object(A, '_image', Broken()):
            self.assertEqual(A._histogram(b), [b.count(i) for i in range(256)])

    def test_no_empty_entries(self):
        self.assertEqual(dict(A.tally(b'ab' * 4000)), {97: 4000, 98: 4000})


class Patterns(unittest.TestCase):
    """aegis._ALWAYS: a string is looked at only when it has the piece that every match has."""

    def test_the_same_number_of_strings(self):
        rng, hit = random.Random(3), set()
        parts = ['1', '255', '9', '.', ':', '::', '-', 'aF', '0', 'C:/', 'KHLM', 'KHEY_', 'HKCU', 'http', 'ftp', 'https', '://', 'x', '\n', ' ', '_', 'ab:', '12-', '1.', '/']
        slow = [x for x in A._STR_RX if x[0] in A._ALWAYS]
        self.assertEqual(len(slow), len(A._ALWAYS))
        for _ in range(6000):
            b = ''.join(rng.choices(rng.sample(parts, rng.randint(2, 9)), k=rng.randint(5, 90))).encode()
            rows = [x.decode() for x in re.findall(rb'[\x20-\x7f]{5,}', b)]
            got = A.string_features(b)
            self.assertEqual(got['numstrings'], len(rows))
            for k, _, _, rx in slow:
                n = sum(rx.search(x) is not None for x in rows)
                self.assertEqual(got['string_counts'].get(k, 0), n, k)
                hit |= {k} if n else set()
        self.assertEqual(hit, set(A._ALWAYS))


class Decrypting(unittest.TestCase):
    def test_what_zlib_refuses(self):
        """locked._file() leaves out what zlib would refuse at its first byte."""
        rng = random.Random(4)
        for _ in range(40000):
            b = bytes([rng.randrange(256)]) + rng.choice((rng.randbytes(4), struct.pack('<HH', 40, 40 ^ 0xffff))) + b'a plain text to be found here' * 3
            if b[0] & 6 == 6 or b[0] & 6 == 0 and (b[1] ^ b[3] != 255 or b[2] ^ b[4] != 255):
                with self.assertRaises(zlib.error):
                    zlib.decompressobj(-15).decompress(b, 1 << 16)

    def test_the_first_counters_are_made_once(self):
        key, starts = bytes(range(32)), [bytes([i]) * 16 for i in range(1, 9)]
        L._STREAMS.clear()
        self.addCleanup(L._STREAMS.clear)
        with mock.patch.object(L, '_eax', side_effect=L._eax) as eax:
            for i in range(12):
                L._streamed(key, random.Random(i).randbytes(400), starts)
        self.assertEqual(eax.call_count, len(starts) + 12)               # (one more for each text: the start may be in front of it)

    def test_found_as_before(self):
        text, key, iv = b'function start() { return "a plain text"; }\n' * 5, bytes(range(16)), bytes(range(50, 66))
        for first in (iv, L._eax(key, iv), L._gcm(key, iv)):
            d = L._counted(key, first, text)
            self.assertEqual(L._streamed(key, d, [iv]), [text])
            self.assertEqual(L._streamed(key, iv + d, []), [text])
        self.assertEqual(L._streamed(key, random.Random(5).randbytes(300), [iv]), [])
        cfb = b''
        for i in range(len(text)):                                       # a block for every byte
            cfb += bytes([text[i] ^ L.blocks(key, (iv + cfb)[i:i + 16], False)[0]])
        self.assertEqual(L._streamed(key, cfb, [iv]), [text])

    def test_keys_from_a_word(self):
        self.assertEqual(L._pbkdf2('sha256', b'a word', b'salt', 1000), hashlib.pbkdf2_hmac('sha256', b'a word', b'salt', 1000, 48))
        self.assertEqual(L._scrypt(b'a word', b'salt'), hashlib.scrypt(b'a word', salt=b'salt', n=16384, r=8, p=1, dklen=48))


class Kept(unittest.TestCase):
    def setUp(self):
        F.forget()
        self.addCleanup(F.forget)

    def test_another_text_gets_its_own_answer(self):
        a, b = 'x["get"](1)', 'x["post"](1)'
        for text in (a, b, a, a, b):
            self.assertEqual(F._plain_names('js', text), text.replace('["', '.').replace('"]', ''))
        self.assertEqual(F._plain_names('py', a), a)                     # (and for another language)

    def test_an_answer_without_time_is_not_kept(self):
        text = 'const jobs = {a: 1, b: 2};\n' + 'run(jobs[name]);\n' * 200
        with mock.patch.object(F.time, 'monotonic', side_effect=iter(range(0, 10 ** 9, 1000)).__next__):
            F.own_tables(text)
        self.assertEqual(F.own_tables(text), (F.forget(), F.own_tables(text))[1])

    def test_a_long_script_is_read_once_and_let_go(self):
        text = '# decrypt with aes\n' + 'value = "some words that say nothing"\n' * 4000
        self.assertGreater(len(text), U.SMALL // 3)
        U._LARGE.clear()
        with mock.patch.object(U, 'strings', side_effect=U.strings) as read:
            U.opened(text, 'py')
            carried.encrypted(text, 'py')
            self.assertEqual(read.call_count, 1)
        self.assertEqual(U._LARGE, {})


if __name__ == '__main__':
    unittest.main()

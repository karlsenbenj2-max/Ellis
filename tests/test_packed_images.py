# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Windows images packed with LZMS, and those whose files are packed together (.esd). The samples are made here with
Windows' own packer (cabinet.dll) and only read."""
import ctypes
import hashlib
import os
import random
import struct
import sys
import time
import unittest
from unittest import mock

from tests import _env  # noqa: F401
import engine as E
import wimfile as W
from tests import test_rarer_kinds as R
from tests.test_attached_files import CLEAN, SCRIPT, rate, zipped

WINDOWS = sys.platform == 'win32'
NOTE = b'A plain note, line by line, and then some more.\r\n' * 3000
_rnd = random.Random(11)


def pack_lzms(d):
    c, h, n = ctypes.WinDLL('cabinet'), ctypes.c_void_p(), ctypes.c_size_t()
    c.CreateCompressor.argtypes = (ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    c.Compress.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
    c.SetCompressorInformation.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
    c.CloseCompressor.argtypes = (ctypes.c_void_p,)
    assert c.CreateCompressor(5 | 1 << 29, None, ctypes.byref(h))
    c.SetCompressorInformation(h, 1, ctypes.byref(ctypes.c_ulong(1 << 26)), 4)
    out = ctypes.create_string_buffer(len(d) + 65536)
    ok = c.Compress(h, d, len(d), out, len(out), ctypes.byref(n))
    c.CloseCompressor(h)
    return out.raw[:n.value] if ok and n.value < len(d) else d


def single(tree, **k):
    """An image whose files are packed one by one."""
    with mock.patch.object(R, 'pack_xpress', pack_lzms):
        return R.wim(tree, True, flags=0x80002, **k)


def together(tree, chunk=1 << 26, split=1, kind=3):
    """An image like Windows' .esd: all files packed together, in `split` packs."""
    plain = bytearray(R.wim(tree))
    size, at, _ = struct.unpack_from('<QQQ', plain, 48)
    table = bytes(plain[at:at + (size & (1 << 56) - 1)])
    lines = [table[i:i + 50] for i in range(0, len(table), 50)]
    body, new = bytearray(208), b''
    files = [x for x in lines if not x[7] & 2]
    groups = [files[i::split] for i in range(split)]
    packs, logical, rows = [], 0, []
    for g in groups:
        text, row = b'', []
        for x in g:
            n, a, _ = struct.unpack_from('<QQQ', x)
            row.append(struct.pack('<QQQ', (n & (1 << 56) - 1) | 16 << 56, logical + len(text), 0) + x[24:])
            text += plain[a:a + (n & (1 << 56) - 1)]
        pieces = [text[i:i + chunk] if not kind else pack_lzms(text[i:i + chunk]) for i in range(0, len(text), chunk)]
        raw = struct.pack('<QII', len(text), chunk, kind) + struct.pack(f'<{len(pieces)}I', *map(len, pieces)) + b''.join(pieces)
        packs.append(struct.pack('<QQQ', len(raw) | 16 << 56, len(body), 1 << 32) + struct.pack('<HI', 1, 1) + bytes(20))
        body += raw
        rows += row
        logical += len(text)
    new = b''.join(packs + rows)
    for x in lines:
        if x[7] & 2:
            n, a, full = struct.unpack_from('<QQQ', x)
            raw = plain[a:a + (n & (1 << 56) - 1)]
            new += struct.pack('<QQQ', len(raw) | 2 << 56, len(body), full) + x[24:]
            body += raw
    at = len(body)
    body += new
    body[:208] = plain[:208]
    struct.pack_into('<II', body, 12, 0xE00, 0x80002)
    struct.pack_into('<QQQ', body, 48, len(new) | 2 << 56, at, len(new))
    return bytes(body)


@unittest.skipUnless(WINDOWS, 'Windows packs the samples')
class PackedImages(unittest.TestCase):
    TREE = {'readme.txt': NOTE, 'docs': {'more': {'run.ps1': CLEAN}, 'pic.png': _rnd.randbytes(70000)}, 'z.bin': bytes(300000)}
    FILES = {'readme.txt': NOTE, 'docs/more/run.ps1': CLEAN, 'docs/pic.png': TREE['docs']['pic.png'], 'z.bin': bytes(300000)}

    def forms(self, tree):
        yield 'single', single(tree)
        yield 'together', together(tree)
        yield 'small pieces', together(tree, 1 << 15)
        yield 'two packs', together(tree, 1 << 17, 2)
        yield 'not packed', together(tree, 1 << 17, 1, 0)

    def test_everything_is_listed_and_read(self):
        for how, b in self.forms(self.TREE):
            with self.subTest(how):
                files, notes = W.files_in(b)
                self.assertEqual(notes, [])
                self.assertEqual({n: (size, rd(None)) for n, size, _, rd in files}, {n: (len(d), d) for n, d in self.FILES.items()})
                self.assertEqual({n: rd(20) for n, _, _, rd in files}, {n: d[:20] for n, d in self.FILES.items()})

    def test_a_script_in_it_counts(self):
        for how, bad in self.forms({'a': {'run.ps1': SCRIPT}, 'n.txt': NOTE}):
            for name, d in (('a.esd', bad), ('a.wim', bad), ('a.zip', zipped({'b.esd': bad}))):
                self.assertIn(rate(name, d)['level'], ('high', 'critical'), (how, name))
        for how, ok in self.forms({'a': {'run.ps1': CLEAN}, 'n.txt': NOTE}):
            r = rate('a.esd', ok)
            self.assertEqual((r['score'], bool(r['incomplete'])), (0, False), how)

    def test_a_folder_scan_looks_at_them(self):
        for x in ('esd', 'swm'):
            self.assertIn(x, E.INTERESTING_EXT)

    def test_each_piece_is_unpacked_once(self):
        """The names stand in another order than the contents: one piece can be 64 MB."""
        tree = {f'{(k * 37) % 60:02}.txt': _rnd.randbytes(3000) for k in range(60)}
        real, count = W.unpack, []
        with mock.patch.object(W, 'unpack', lambda b, size, kind, chunk: (count.append(size), real(b, size, kind, chunk))[1]):
            for name, _, _, rd in W.files_in(together(tree, 1 << 15))[0]:
                self.assertEqual(rd(None), tree[name])
        self.assertEqual(len(count), -(-180000 // (1 << 15)))

    def test_what_cannot_be_read_is_said(self):
        tree = {'n.txt': NOTE, 'run.ps1': SCRIPT}
        good = together(tree)
        self.assertTrue(rate('a.esd', good[:200000 if len(good) > 200000 else len(good) - 60])['incomplete'])
        for kind in (4, 1 << 31):
            b = bytearray(good)
            struct.pack_into('<I', b, 208 + 12, kind)
            self.assertTrue(rate('a.esd', bytes(b))['incomplete'], kind)
        with mock.patch.object(sys, 'platform', 'linux'):
            files, _ = W.files_in(single(tree))
            for _, _, _, rd in files:
                self.assertRaises(W.Unread, rd, None)

    def test_damaged_is_never_taken_for_read(self):
        t = time.process_time()
        for good in (single({'run.ps1': SCRIPT, 'n.txt': NOTE[:9000]}), together({'run.ps1': SCRIPT, 'n.txt': NOTE[:9000]}, 1 << 15)):
            for n in range(8, len(good), 3):
                b = bytearray(good)
                b[n] ^= _rnd.randrange(1, 256)
                try:
                    files, _ = W.files_in(bytes(b))
                except (ValueError, struct.error):
                    continue
                for _, _, _, rd in files:
                    try:
                        got = rd(None)
                    except (W.Unread, struct.error):
                        continue
                    self.assertTrue(got in (SCRIPT, NOTE[:9000]) or n > len(good) - 700, n)      # (the table itself holds the checksums)
        self.assertLess(time.process_time() - t, 60)

    def test_claims_without_contents_cost_nothing(self):
        """A pack that says it holds a million million bytes, and a table that names a hundred thousand packs."""
        head = b'MSWIM\0\0\0' + struct.pack('<IIII', 208, 0xE00, 0x80002, 1 << 17) + b'\1' * 16 + struct.pack('<HHI', 1, 1, 1)
        line = struct.pack('<QQQ', 40 | 16 << 56, 208, 1 << 32) + struct.pack('<HI', 1, 1) + bytes(20)
        for full in (1 << 60, 1 << 40, 1 << 26, 0):
            pack = struct.pack('<QII', full, 1 << 26, 3) + bytes(24)
            table = line * 50000 + b''.join(struct.pack('<QQQ', 10 | 16 << 56, k * 1000, 0) + struct.pack('<HI', 1, 1)
                                            + hashlib.sha1(b'%d' % k).digest() for k in range(50000))
            b = (head + struct.pack('<QQQ', len(table) | 2 << 56, 248, len(table))).ljust(208, b'\0') + pack + table
            t = time.process_time()
            files, notes = W.files_in(b)
            self.assertEqual((files, bool(notes)), ([], True))
            self.assertLess(time.process_time() - t, 5)


if __name__ == '__main__':
    unittest.main()

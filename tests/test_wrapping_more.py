# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""The packaging tricks of wrapping.py in 7z and TAR archives. Everything is built in memory; the "programs" are the words "not a program"."""
import gzip
import io
import os
import struct
import tarfile
import unittest
import zlib

from tests import _env  # noqa: F401
import engine as E
import wrapping as W

X, JS, LNK = b'not a program, just words', b'var a=1;', b'L\0\0\0'
OFF = b'Please turn off your antivirus before you start the setup.'


def number(n):
    return bytes([n]) if n < 128 else bytes([0x80 | n >> 8, n & 255])


def seven(files, hidden=()):
    """A 7z archive as 7-Zip writes it without packing, with the attributes of Windows."""
    data, n = b''.join(files.values()), len(files)
    names = b'\0' + b''.join(x.encode('utf-16-le') + b'\0\0' for x in files)
    flags = b'\1\0' + b''.join(struct.pack('<I', 0x22 if x in hidden else 0x20) for x in files)
    sizes = b'\x09' + b''.join(number(len(b)) for b in list(files.values())[:-1]) if n > 1 else b''
    head = (b'\x01\x04\x06' + number(0) + number(1) + b'\x09' + number(len(data)) + b'\0'
            + b'\x07\x0b' + number(1) + b'\0\x01\x01\0\x0c' + number(len(data)) + b'\0'
            + b'\x08\x0d' + number(n) + sizes + b'\x0a\x01' + b''.join(struct.pack('<I', zlib.crc32(b)) for b in files.values()) + b'\0\0'
            + b'\x05' + number(n) + b'\x11' + number(len(names)) + names + b'\x15' + number(len(flags)) + flags + b'\0\0')
    start = struct.pack('<QQI', len(data), len(head), zlib.crc32(head))
    return b"7z\xbc\xaf'\x1c\0\x04" + struct.pack('<I', zlib.crc32(start)) + start + data + head


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w') as t:
        for n, d in files.items():
            i = tarfile.TarInfo(n)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    return b.getvalue()


def rate(name, data):
    r = E.new_result('')
    E.analyze_blob(r, name, data, E.new_ctx(), 0)
    E.finalize(r)
    return [x[1] for x in r['reasons']]


KINDS = {'tar': tar, 'tar.gz': lambda f: gzip.compress(tar(f))}
if E.TAR_EXE and os.path.isfile(E.TAR_EXE):
    KINDS['7z'] = seven


class WrappingMore(unittest.TestCase):
    def test_a_script_with_the_name_of_a_document(self):
        for kind, make in KINDS.items():
            with self.subTest(kind):
                self.assertIn(W.LONE, rate('a.' + kind, make({'Invoice.js': JS})))
                self.assertNotIn(W.LONE, rate('a.' + kind, make({'Invoice.js': JS, 'package.json': b'{}'})))
                self.assertNotIn(W.LONE, rate('jquery.' + kind, make({'jquery.min.js': JS})))

    def test_a_note_against_the_protection(self):
        for kind, make in KINDS.items():
            with self.subTest(kind):
                self.assertIn(W.NOTE, rate('a.' + kind, make({'setup.exe': X, 'readme.txt': OFF})))
                self.assertNotIn(W.NOTE, rate('a.' + kind, make({'setup.exe': X, 'readme.txt': b'It works with your antivirus turned on.'})))
                self.assertNotIn(W.NOTE, rate('a.' + kind, make({'picture.png': X, 'readme.txt': OFF})))

    def test_archives_in_archives(self):
        for kind, make in KINDS.items():
            if kind == 'tar.gz':
                continue
            with self.subTest(kind):
                data = make({'Holiday.js': JS})
                for _ in range(2):
                    data = make({'part.' + kind: data})
                self.assertNotIn(W.CHAIN, rate('a.' + kind, data))
                self.assertIn(W.CHAIN, rate('a.' + kind, make({'part.' + kind: data})))

    @unittest.skipUnless('7z' in KINDS, 'needs the tar.exe of Windows')
    def test_a_shortcut_next_to_hidden_programs(self):
        files = {'open.lnk': LNK, 'a.dll': X}
        self.assertIn(W.BESIDE, rate('a.7z', seven(files, ('a.dll',))))
        self.assertNotIn(W.BESIDE, rate('a.7z', seven(files)))


if __name__ == '__main__':
    unittest.main()
